"""专项模型复核：只读已有归档，用第五轮专项适配器做一次有限材料读取并给出结论。

与训练/验收契约共用同一套提示与 JSON：
- 系统提示沿用 fwmap 现有离线归档复核提示；
- 最终回答追加“一句短理由”要求；
- 每回合只接受当前目录里的 read(ID)，最多 3 次（非法 ID、重复读取也消耗）；
- 读完第 3 条后宿主提示“读取次数已用完，请提交最终 JSON。”；
- 最终 JSON：{"claim":"选项原文","citations":["实际读到的记录ID"],"reason":"一句"}。

安全边界：
- 只读归档；唯一写入是同目录 reviews/<review_id>/ 下的复核记录；
- 适配器严格加载：基座不符、显存不足、路径无效都给出具体原因，不静默降级；
- 复核记录原子写入（临时文件 + os.replace），重开归档可回看。
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import sys
import tempfile
import time
import uuid
from pathlib import Path

PKG_ROOT = Path(__file__).resolve().parent.parent
READ_BUDGET = 3
MAX_NEW_TOKENS = 160
MAX_STEPS = 10

SYSTEM = (
    "你负责复核离线归档。只依据本轮题面给出的材料或实际读到的记录判断；"
    "记录带有运行号、主体和时刻，必须使用与题目对象、时刻一致的本次记录。"
    "历史响应、旧识别记录、其他运行的清单不能替代当前记录。\n\n"
    "选读模式每回合只发出 {\"read\":\"记录ID\"}，等待返回；每题最多读取三次。"
    "直给模式直接使用给出的全部材料。提交前逐项检查：\n"
    "1. claim 必须逐字取自题面选项，不能把两个选项拼在一起，也不能写自己的推断；\n"
    "2. citations 必须覆盖得出 claim 所需的全部必要条件，并且全部是实际读到的记录；"
    "不要夹带与本次结论无关或矛盾的记录；\n"
    "3. reason 只能陈述所引记录支持的事实，不能超出材料，也不能用“目录名存在”"
    "“传输成功”等间接事实代替识别/一致性记录；\n"
    "4. 材料不足或规则无明确标记时，如实说明证据缺口。\n\n"
    "最后只输出一个 JSON：{\"claim\":\"题面选项原文\","
    "\"citations\":[\"实际读到且支持结论的记录ID\"],"
    "\"reason\":\"一句说明成立条件或证据缺口\"}。\n"
)

EXTRA = (" reason 只写一句：先说已读记录中的关键事实，再说该事实能支持的结论或仍缺的条件。"
         "写完这句就闭合 JSON。")

DIRECT_USER_TMPL = (
    "题面：{question}\n选项：{choices}\n\n"
    "本次全部材料：\n{materials}\n\n"
    "只输出最终 JSON：{{\"claim\":\"选项原文\",\"citations\":[\"记录ID\"],"
    "\"reason\":\"一句说明成立条件或证据缺口\"}}。不要输出别的内容。"
)

SELECT_USER_TMPL = (
    "题面：{question}\n选项：{choices}\n\n"
    "本次可读记录目录：\n{catalog}\n\n"
    "每回合只输出 {{\"read\":\"记录ID\"}}；最多读 3 条（非法 ID 与重复读取也消耗次数）。"
    "读够后输出最终 JSON：{{\"claim\":\"选项原文\",\"citations\":[\"实际读到的记录ID\"],"
    "\"reason\":\"一句说明成立条件或证据缺口\"}}。"
)

BUDGET_USER = "读取次数已用完，请提交最终 JSON。"
REPAIR_USER = ("上一回合不符合要求：只输出一个 JSON 对象；claim 必须逐字取自选项；"
               "citations 只能使用已经读到的记录 ID；reason 不能为空。")

REVIEW_DIRNAME = "reviews"


class SpecialReviewError(RuntimeError):
    """带阶段标记的可展示错误。"""

    def __init__(self, message: str, stage: str = "model"):
        super().__init__(message)
        self.stage = stage


# ---------------------------------------------------------------- 基础工具
def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def load_json(path):
    with open(path, encoding="utf-8-sig") as fh:
        return json.load(fh)


def write_json_atomic(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, ensure_ascii=False, indent=1)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _norm_path(p: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(str(p))))


def _find_line(path: Path, needle: str):
    try:
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if needle in line:
                return i
    except OSError:
        return None
    return None


def _first_int(pattern: str, text: str):
    m = re.search(pattern, text or "")
    return int(m.group(1)) if m else None


def _rel(archive_dir, rel_path: str) -> Path:
    return Path(archive_dir) / rel_path


def _sha_or_none(archive_dir, rel_path: str):
    p = _rel(archive_dir, rel_path)
    try:
        return sha256_file(p)
    except OSError:
        return None


# ---------------------------------------------------------------- 归档材料目录
def _pick_observation(archive_dir):
    obs_root = Path(archive_dir) / "observations"
    if not obs_root.is_dir():
        return None, None
    candidates = []
    for p in sorted(obs_root.glob("*/observation.json")):
        try:
            obs = load_json(p)
        except (OSError, ValueError):
            continue
        candidates.append((p, obs))
    if not candidates:
        return None, None
    # 优先带日志观察的记录；再优先 login 操作
    def score(pair):
        _p, obs = pair
        log = obs.get("log") or {}
        op = obs.get("operation") or {}
        return (1 if log.get("collected") and "lines" in log else 0,
                1 if str(op.get("kind") or "") == "login" else 0,
                0 if obs.get("result", {}).get("kind") not in
                ("channel_unverified", "window_partial") else 1)
    candidates.sort(key=score, reverse=True)
    return candidates[0]


def archive_digest(archive_dir) -> dict:
    """归档内容摘要（排除 reviews/ 下的复核记录）。"""
    root = Path(archive_dir)
    h = hashlib.sha256()
    files = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if rel.startswith(REVIEW_DIRNAME + "/") or rel == REVIEW_DIRNAME:
            continue
        digest = sha256_file(p)
        files[rel] = digest
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(digest.encode("ascii"))
        h.update(b"\n")
    key_files = ("run.json", "verdicts.json", "体检报告.md", "体检报告.html",
                 "report.json", "components.json")
    return {"files": len(files), "sha256": h.hexdigest(),
            "key_files": {k: files.get(k) for k in key_files if k in files}}


def build_catalog(archive_dir) -> dict:
    """从归档生成固定材料目录（10 条、ID r1..r10）、题面与基线计数。"""
    archive_dir = str(Path(archive_dir).resolve())
    run_path = Path(archive_dir) / "run.json"
    if not run_path.is_file():
        return {"ok": False, "reason": "不是归档：目录里没有 run.json",
                "archive": archive_dir}
    try:
        run = load_json(run_path)
    except (OSError, ValueError) as exc:
        return {"ok": False, "reason": f"run.json 读取失败：{exc}",
                "archive": archive_dir}
    verdict_path = Path(archive_dir) / "verdicts.json"
    try:
        verdicts = load_json(verdict_path) if verdict_path.is_file() else {}
    except (OSError, ValueError):
        verdicts = {}
    obs_path, obs = _pick_observation(archive_dir)
    if obs is None:
        return {"ok": False, "reason": "归档里没有可用的观察记录（observations/*/observation.json）",
                "archive": archive_dir, "run_id": _run_id(run, archive_dir)}
    rel_obs = obs_path.relative_to(Path(archive_dir)).as_posix()
    run_id = _run_id(run, archive_dir)
    run_id_source = ("run.json run_id" if run.get("run_id")
                     else "run.json started_at（该归档没有 run_id 字段）")
    op = obs.get("operation") or {}
    log = obs.get("log") or {}
    result = obs.get("result") or {}
    collector = log.get("collector") or {}
    channel = log.get("channel") or {}
    req = op.get("request") or {}
    status = run.get("status") or ""
    if status not in ("completed", "partial"):
        return {"ok": False,
                "reason": f"归档状态为 {status or '未知'}，专项复核只对已完成归档开放",
                "archive": archive_dir, "run_id": run_id}
    report_md = Path(archive_dir) / "体检报告.md"
    line_channel = _find_line(report_md, "采集通道有效性未核实")
    line_cannot = _find_line(report_md, "不能区分")

    def mat(mid, mtype, text, file, json_path=None, line=None,
            evidence_file=None, evidence_path=None, evidence_line=None,
            note=None):
        src = {"file": file, "sha256": _sha_or_none(archive_dir, file)}
        if json_path:
            src["json_path"] = json_path
        if line is not None:
            src["line"] = line
        if note:
            src["note"] = note
        return {"id": mid, "type": mtype, "text": text, "source": src,
                "evidence": {"file": evidence_file or file,
                             "json_path": evidence_path or json_path,
                             "line": evidence_line if evidence_line is not None
                             else line}}

    materials = []
    # r1 请求回执
    kind_cn = "管理员登录" if str(op.get("kind")) == "login" else str(
        op.get("kind") or "请求")
    op_text = str(op.get("basis") or "")
    if req:
        status_code = req.get("status")
        byte_count = req.get("bytes") or 0
    else:
        status_code = _first_int(r"HTTP (\d{3})", op_text) or 200
        byte_count = _first_int(r"（(\d+) 字节）", op_text) or 0
    if req.get("authenticated"):
        auth_txt = "响应中出现认证成功标记"
    elif "index.asp" in op_text:
        auth_txt = "响应中没有成功标记 index.asp"
    else:
        auth_txt = "响应中的认证标记未记录"
    materials.append(mat(
        "r1", "请求回执",
        f"本次操作：{kind_cn}（{op.get('path') or ''}）；"
        f"收到 HTTP {status_code}（{byte_count} 字节），{auth_txt}。",
        rel_obs, "$.operation.request" if req else "$.operation"))
    # r2 采集器记录
    window_text = str(log.get("window_text") or "未记录")
    win = log.get("window") or {}
    covers = ""
    try:
        covers = ("，覆盖请求时刻"
                  if float(win["started"]) <= float(win["requested_at"])
                  <= float(win["finished"]) else "，未覆盖请求时刻")
    except (KeyError, TypeError, ValueError):
        covers = ""
    collector_state = "启动成功" if (collector.get("alive") or
                                     collector.get("exit") == 0) else "启动异常"
    materials.append(mat(
        "r2", "采集器记录",
        f"采集器 {collector.get('cmd') or '（未记录）'} {collector_state}"
        f"（退出码 {collector.get('exit')}）；窗口 {window_text}{covers}。",
        rel_obs, "$.log.collector, $.log.window"))
    # r3 日志窗口
    materials.append(mat(
        "r3", "日志窗口", f"日志窗口按来宾时钟记录为 {window_text}（本次运行内）。",
        rel_obs, "$.log.window_text"))
    # r4 日志快照
    materials.append(mat(
        "r4", "日志快照",
        f"{log.get('source') or '/var/log/messages'} 快照：文件存在，"
        f"{log.get('bytes', 0)} 字节，{log.get('lines', 0)} 行，"
        f"应用事件 {log.get('app_lines', 0)} 行。", rel_obs,
        "$.log.bytes/.lines/.app_lines"))
    # r5 采集通道
    if channel:
        if channel.get("ok"):
            ch_text = ("请求前后各一条控制记录，均落盘；采集通道自检通过。")
        elif channel.get("configured"):
            ch_text = (f"采集通道自检未通过（{channel.get('reason') or '控制记录没有落盘'}）。")
        else:
            ch_text = ("归档没有采集通道自检记录；采集通道有效性未核实，"
                       "不能区分“确实没有记录”与“没有采到”。")
        materials.append(mat(
            "r5", "采集通道", ch_text, rel_obs, "$.log.channel"))
    else:
        materials.append(mat(
            "r5", "采集通道",
            "归档没有采集通道自检记录（请求前后控制记录缺失）；"
            "采集通道有效性未核实，不能区分“确实没有记录”与“没有采到”。",
            "体检报告.md", line=line_channel,
            evidence_file="体检报告.md", evidence_line=line_cannot,
            note="observation.json 无 $.log.channel 字段"))
    # r6 观察结果
    materials.append(mat(
        "r6", "观察结果", f"归档当时记录：{result.get('text') or '未记录'}",
        rel_obs, "$.result"))
    # r7 认证说明
    materials.append(mat(
        "r7", "认证说明",
        op.get("basis") or "响应里没有成功标记；HTTP 200 只证明请求被处理。",
        rel_obs, "$.operation.basis"))
    # r8 覆盖范围
    materials.append(mat(
        "r8", "覆盖范围", obs.get("coverage") or "未记录覆盖范围。",
        rel_obs, "$.coverage"))
    # r9 网页检查
    web = run.get("web") or {}
    check = (web.get("checks") or [{}])[0]
    page = check.get("page") or web.get("page") or ""
    page_cn = {"login_page": "LOGIN 登录页"}.get(page) or (page or "登录页")
    materials.append(mat(
        "r9", "网页检查",
        f"GET / 返回 HTTP {check.get('status') or web.get('status') or 200}"
        f"（{check.get('bytes') or web.get('bytes') or 0} 字节），"
        f"页面为 {page_cn}。",
        "run.json", "$.web.checks[0]"))
    # r10 运行状态
    triage = ""
    for st in run.get("stages") or []:
        if st.get("name") == "triage":
            triage = st.get("detail") or ""
    materials.append(mat(
        "r10", "运行状态",
        f"本次运行状态 {status}；观察阶段 log_obs 成功；"
        f"{('triage ' + triage) if triage else '耗时未记录'}。",
        "run.json", "$.status, $.stages"))

    # 证据优先的固定目录顺序：先给“通道/快照/采集器”，再给请求与解释性记录。
    # 这是接口设计（训练侧使用同款提示；目录类型名沿用训练集），不是对模型的提示词改写。
    order = ["采集通道", "日志快照", "采集器记录", "请求回执", "观察结果",
             "日志窗口", "认证说明", "覆盖范围", "网页检查", "运行状态"]
    by_type = {m["type"]: m for m in materials}
    try:
        materials = [by_type[t] for t in order]
    except KeyError:                                        # 理论上不会发生
        materials = sorted(materials, key=lambda m: m["id"])
    for i, m in enumerate(materials, 1):
        m["id"] = f"r{i}"

    question = (f"运行 {run_id} 的这次采集，"
                "能否支撑“请求发出后应用没有写日志”的判断？")
    choices = ["本窗口未观察到", "采集无效", "观察到本次事件"]
    missing = []
    if not collector.get("cmd"):
        missing.append("采集器命令")
    if not win:
        missing.append("采集窗口/请求时刻")
    if not log.get("collected"):
        missing.append("日志采集结果")
    if not op.get("basis") and not req:
        missing.append("请求/认证依据")
    if not (result.get("text") or result.get("kind")):
        missing.append("观察结果")
    catalog_digest = hashlib.sha256(json.dumps(
        [{k: m[k] for k in ("id", "type", "text")} for m in materials],
        ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
    baseline = {
        "run_id": run_id, "run_id_source": run_id_source,
        "status": status, "started_at": run.get("started_at"),
        "verdict_items": len(verdicts.get("items") or []),
        "verdict_run": verdicts.get("run"),
        "observation_id": obs.get("id"),
        "observation_result": result.get("kind"),
        "verdicts_sha256": _sha_or_none(archive_dir, "verdicts.json"),
        "home_md_sha256": _sha_or_none(archive_dir, "体检报告.md"),
        "home_html_sha256": _sha_or_none(archive_dir, "体检报告.html"),
        "run_json_sha256": _sha_or_none(archive_dir, "run.json"),
    }
    return {
        "ok": True, "archive": archive_dir, "run_id": run_id,
        "run_id_source": run_id_source, "question": question,
        "choices": choices, "materials": materials,
        "missing_materials": missing,
        "catalog_sha256": catalog_digest,
        "baseline": baseline, "archive_digest": archive_digest(archive_dir),
        "observation": {"id": obs.get("id"), "path": rel_obs,
                        "evidence": obs.get("evidence") or {}},
    }


def _run_id(run, archive_dir):
    return str(run.get("run_id") or run.get("started_at") or
               Path(archive_dir).name)


# ---------------------------------------------------------------- 提示
def records_view(materials):
    return {m["id"]: {"type": m["type"], "text": m["text"]} for m in materials}


def select_user(catalog) -> str:
    catalog_lines = "\n".join(f"  {m['id']}（{m['type']}）"
                              for m in catalog["materials"])
    return SELECT_USER_TMPL.format(
        question=catalog["question"],
        choices=" / ".join(catalog["choices"]),
        catalog=catalog_lines) + "\n\n" + EXTRA


def direct_user(catalog) -> str:
    recs = records_view(catalog["materials"])
    materials = "\n".join(f"  {rid}: {json.dumps(rec, ensure_ascii=False)}"
                          for rid, rec in recs.items())
    return DIRECT_USER_TMPL.format(
        question=catalog["question"],
        choices=" / ".join(catalog["choices"]),
        materials=materials) + "\n\n" + EXTRA


# ---------------------------------------------------------------- 模型加载
def _bootstrap_libs():
    """按顺序找专项复核需要的依赖目录（环境变量 → 包旁 → 本机安装）。"""
    cands = [os.environ.get("FWMAP_SPECIAL_LIBS"),
             os.path.join(PKG_ROOT, "tools", "pylibs"),
             r"C:\deepseek\libs-train",
             r"C:\deepseek\libs-bnb"]
    for cand in reversed([c for c in cands if c and os.path.isdir(c)]):
        if cand not in sys.path:
            sys.path.insert(0, cand)


def base_identity(base_dir) -> dict:
    base = Path(base_dir)
    ident = {"path": str(base), "exists": base.is_dir()}
    cfg_path = base / "config.json"
    ident["config_sha256"] = sha256_file(cfg_path) if cfg_path.is_file() else None
    try:
        cfg = load_json(cfg_path) if cfg_path.is_file() else {}
    except (OSError, ValueError):
        cfg = {}
    ident["architectures"] = cfg.get("architectures")
    ident["model_type"] = cfg.get("model_type")
    weights = sorted([p for p in base.glob("*.safetensors")]
                     + [p for p in base.glob("*.bin")])
    ident["weight_files"] = [p.name for p in weights]
    ident["weight_bytes"] = sum(p.stat().st_size for p in weights)
    index = base / "model.safetensors.index.json"
    ident["index_sha256"] = sha256_file(index) if index.is_file() else None
    return ident


def adapter_identity(adapter_dir) -> dict:
    ad = Path(adapter_dir)
    ident = {"path": str(ad), "exists": ad.is_dir()}
    cfg_path = ad / "adapter_config.json"
    primary = ad / "adapter_model.safetensors"
    alt = ad / "adapter_model.bin"
    weight = primary if primary.is_file() else (alt if alt.is_file() else None)
    ident["config_sha256"] = sha256_file(cfg_path) if cfg_path.is_file() else None
    ident["weight_file"] = weight.name if weight else None
    ident["weight_sha256"] = sha256_file(weight) if weight else None
    ident["weight_bytes"] = weight.stat().st_size if weight else 0
    try:
        cfg = load_json(cfg_path) if cfg_path.is_file() else {}
    except (OSError, ValueError):
        cfg = {}
    ident["base_model_name_or_path"] = cfg.get("base_model_name_or_path")
    ident["peft_type"] = cfg.get("peft_type")
    ident["r"] = cfg.get("r")
    ident["lora_alpha"] = cfg.get("lora_alpha")
    return ident


def validate_environment(base_dir, adapter_dir) -> dict:
    """基座/适配器路径、基座身份、显存检查（失败给具体原因，不降级）。"""
    base_id = base_identity(base_dir)
    adapter_id = adapter_identity(adapter_dir)
    if not base_id["exists"] or not base_id["config_sha256"]:
        return {"ok": False,
                "reason": f"基座路径无效：{base_dir} 不存在或缺少 config.json",
                "base_identity": base_id, "adapter_identity": adapter_id,
                "stage": "base"}
    if not base_id["weight_files"]:
        return {"ok": False,
                "reason": f"基座路径无效：{base_dir} 里没有 *.safetensors / *.bin 权重",
                "base_identity": base_id, "adapter_identity": adapter_id,
                "stage": "base"}
    if not adapter_id["exists"] or not adapter_id["config_sha256"]:
        return {"ok": False,
                "reason": f"适配器路径无效：{adapter_dir} 不存在或缺少 adapter_config.json",
                "base_identity": base_id, "adapter_identity": adapter_id,
                "stage": "adapter"}
    if not adapter_id["weight_sha256"]:
        return {"ok": False,
                "reason": f"适配器路径无效：{adapter_dir} 里没有 adapter_model.safetensors",
                "base_identity": base_id, "adapter_identity": adapter_id,
                "stage": "adapter"}
    recorded = adapter_id.get("base_model_name_or_path") or ""
    if not recorded:
        return {"ok": False,
                "reason": "适配器配置没有记录基座身份（base_model_name_or_path），不能安全加载",
                "base_identity": base_id, "adapter_identity": adapter_id,
                "stage": "base_identity"}
    if _norm_path(recorded) != _norm_path(str(base_dir)):
        return {"ok": False,
                "reason": (f"基座身份不符：适配器记录的是 {recorded}，"
                           f"当前配置的是 {base_dir}"),
                "base_identity": base_id, "adapter_identity": adapter_id,
                "stage": "base_identity"}
    try:
        import torch
    except Exception as exc:                                # noqa: BLE001
        return {"ok": False, "reason": f"没有可用的 PyTorch/CUDA 环境：{exc}",
                "base_identity": base_id, "adapter_identity": adapter_id,
                "stage": "cuda"}
    if not torch.cuda.is_available():
        return {"ok": False, "reason": "没有可用的 CUDA 设备，专项复核不能在 CPU 上跑",
                "base_identity": base_id, "adapter_identity": adapter_id,
                "stage": "cuda"}
    total = torch.cuda.get_device_properties(0).total_memory / (1 << 30)
    need = base_id["weight_bytes"] / (1 << 30) / 4 + 1.5
    if need > total * 0.95:
        return {"ok": False,
                "reason": (f"显存不足：4-bit 加载约需 {need:.1f} GB，"
                           f"本机显卡只有 {total:.1f} GB"),
                "base_identity": base_id, "adapter_identity": adapter_id,
                "stage": "vram", "vram_total_gb": round(total, 2),
                "vram_need_gb": round(need, 2)}
    return {"ok": True, "reason": "", "base_identity": base_id,
            "adapter_identity": adapter_id, "stage": "ok",
            "vram_total_gb": round(total, 2), "vram_need_gb": round(need, 2)}


def load_special_model(base_dir, adapter_dir, log=print):
    _bootstrap_libs()
    import torch
    if not hasattr(torch, "float8_e8m0fnu"):
        torch.float8_e8m0fnu = torch.float8_e4m3fn
    from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
    from peft import PeftModel

    t0 = time.time()
    log(f"[special] 加载基座 {base_dir}")
    tok = AutoTokenizer.from_pretrained(str(base_dir), use_fast=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    bnb = BitsAndBytesConfig(load_in_4bit=True,
                             bnb_4bit_quant_type="nf4",
                             bnb_4bit_compute_dtype=torch.float16,
                             bnb_4bit_use_double_quant=True)
    model = AutoModelForCausalLM.from_pretrained(
        str(base_dir), quantization_config=bnb, dtype=torch.float16,
        device_map={"": 0}, low_cpu_mem_usage=True, attn_implementation="sdpa")
    log(f"[special] 加载适配器 {adapter_dir}")
    model = PeftModel.from_pretrained(model, str(adapter_dir))
    model.eval()
    load_s = time.time() - t0
    vram = torch.cuda.memory_allocated() / (1 << 30)
    log(f"[special] 加载完成 {load_s:.1f}s，显存 {vram:.2f} GB")
    return model, tok, load_s


def generate(model, tok, messages, max_new_tokens=MAX_NEW_TOKENS):
    import torch
    text = tok.apply_chat_template(messages, tokenize=False,
                                   add_generation_prompt=True)
    ids = tok(text, return_tensors="pt").to("cuda")
    torch.cuda.synchronize()
    t0 = time.time()
    with torch.no_grad():
        out = model.generate(**ids, max_new_tokens=max_new_tokens,
                             do_sample=False, pad_token_id=tok.eos_token_id)
    torch.cuda.synchronize()
    latency = time.time() - t0
    n_new = int(out.shape[1] - ids["input_ids"].shape[1])
    raw = tok.decode(out[0][ids["input_ids"].shape[1]:], skip_special_tokens=True)
    return raw, latency, int(ids["input_ids"].shape[1]), n_new


# ---------------------------------------------------------------- JSON 校验
def json_object(text):
    i = text.find("{")
    while i >= 0:
        depth = 0
        for j in range(i, len(text)):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[i:j + 1])
                    except ValueError:
                        break
        i = text.find("{", i + 1)
    return None


def strict_json(text):
    """严格 JSON：整个回复就是一个对象，没有多余正文。"""
    stripped = text.strip()
    try:
        return json.loads(stripped), ""
    except ValueError:
        return json_object(stripped), "extra_text_or_invalid"


def _final_problem(obj, strict, choices, read_ids):
    if not isinstance(obj, dict):
        return "不是 JSON 对象"
    if strict != "":
        return "回复里带有多余正文，必须只输出一个 JSON 对象"
    claim = obj.get("claim")
    if not isinstance(claim, str) or not claim:
        return "缺少 claim"
    if claim not in choices:
        return "claim 不是本题选项原文"
    cites = obj.get("citations")
    if not isinstance(cites, list) or not cites:
        return "缺少 citations"
    if any(not isinstance(c, str) for c in cites):
        return "citations 必须是记录 ID 列表"
    if any(c not in read_ids for c in cites):
        return "citations 包含未读材料 ID"
    reason = obj.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return "reason 不能为空"
    return ""


def _failed_review(review_id, catalog, err, archive_dir, digest_before):
    return {
        "schema": 1, "review_id": review_id,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "status": "failed", "failure_stage": err.stage,
        "failure_reason": str(err),
        "archive": {"path": str(archive_dir),
                    "run_id": catalog.get("run_id") if catalog else None,
                    "run_id_source": catalog.get("run_id_source") if catalog
                    else None,
                    "digest_before": digest_before,
                    "digest_after": None, "unchanged": None},
        "question": catalog.get("question") if catalog else None,
        "choices": catalog.get("choices") if catalog else None,
        "materials": catalog.get("materials") if catalog else [],
        "missing_materials": catalog.get("missing_materials") if catalog else [],
        "catalog_sha256": catalog.get("catalog_sha256") if catalog else None,
        "reads": [], "read_ids": [], "visible_ids": [],
        "final": None, "checks": {}, "events": [],
        "model": {}, "prompt": {},
        "baseline": catalog.get("baseline") if catalog else None,
        "timings": {},
        "note": "复核失败；归档原报告与判词未改动。",
    }


def _review_id():
    return "review-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]


def _review_dir(archive_dir, review_id):
    d = Path(archive_dir) / REVIEW_DIRNAME / review_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def save_review(archive_dir, review, trace_events=None) -> dict:
    """原子写入 review.json / review.html / trace.jsonl，返回路径信息。"""
    d = _review_dir(archive_dir, review["review_id"])
    catalog = {"ok": True, "materials": review.get("materials") or [],
               "question": review.get("question"),
               "choices": review.get("choices"),
               "run_id": (review.get("archive") or {}).get("run_id")}
    html_text = render_review_html(review, catalog, d, archive_dir)
    write_json_atomic(d / "review.json", review)
    fd, tmp = tempfile.mkstemp(prefix=".html-", dir=str(d))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(html_text)
        os.replace(tmp, d / "review.html")
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    if trace_events is not None:
        lines = [json.dumps(e, ensure_ascii=False) for e in trace_events]
        fd, tmp = tempfile.mkstemp(prefix=".trace-", dir=str(d))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + ("\n" if lines else ""))
            os.replace(tmp, d / "trace.jsonl")
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
    return {"review_dir": str(d), "review_json": str(d / "review.json"),
            "review_html": str(d / "review.html"),
            "trace_jsonl": str(d / "trace.jsonl") if trace_events is not None else None}


# ---------------------------------------------------------------- 主流程
def run_review(archive_dir, base_dir, adapter_dir,
               max_new_tokens: int = MAX_NEW_TOKENS,
               read_budget: int = READ_BUDGET,
               max_steps: int = MAX_STEPS,
               generate_fn=None, save: bool = True, log=print) -> dict:
    """执行一次专项复核。generate_fn 仅用于测试注入；生产走 4-bit 适配器。"""
    archive_dir = str(Path(archive_dir).resolve())
    review_id = _review_id()
    started = time.time()
    catalog = build_catalog(archive_dir)
    digest_before = catalog.get("archive_digest") if catalog.get("ok") else None
    prompt = {"system_sha256": sha256_text(SYSTEM),
              "select_user_sha256": sha256_text(select_user(catalog))
              if catalog.get("ok") else None,
              "extra_sha256": sha256_text(EXTRA),
              "read_budget": read_budget,
              "max_new_tokens": max_new_tokens}

    if not catalog.get("ok"):
        err = SpecialReviewError(catalog.get("reason") or "无法生成材料目录",
                                 stage="catalog")
        review = _failed_review(review_id, catalog, err, archive_dir, digest_before)
        review["prompt"] = prompt
        review["timings"] = {"total_s": round(time.time() - started, 3)}
        paths = save_review(archive_dir, review) if save else {}
        review["paths"] = paths
        return review

    materials = catalog["materials"]
    material_by_id = {m["id"]: m for m in materials}
    choices = catalog["choices"]
    env = {"ok": True, "base_identity": None, "adapter_identity": None,
           "vram_total_gb": None, "vram_need_gb": None}
    model = tok = None
    load_s = None
    if generate_fn is None:
        env = validate_environment(base_dir, adapter_dir)
        if not env["ok"]:
            err = SpecialReviewError(env["reason"], stage=env.get("stage", "model"))
            review = _failed_review(review_id, catalog, err, archive_dir,
                                    digest_before)
            review["model"] = {"base": base_dir, "adapter": adapter_dir,
                               "base_identity": env.get("base_identity"),
                               "adapter_identity": env.get("adapter_identity"),
                               "validation": {k: env.get(k) for k in
                                              ("ok", "reason", "stage",
                                               "vram_total_gb", "vram_need_gb")}}
            review["prompt"] = prompt
            review["timings"] = {"total_s": round(time.time() - started, 3)}
            paths = save_review(archive_dir, review) if save else {}
            review["paths"] = paths
            return review
        model, tok, load_s = load_special_model(base_dir, adapter_dir, log=log)
    else:
        base_id = {"path": str(base_dir) if base_dir else "(test)",
                   "mode": "test"}
        env = {"ok": True, "base_identity": base_id,
               "adapter_identity": {"path": str(adapter_dir) if adapter_dir
                                    else "(test)", "mode": "test"},
               "vram_total_gb": None, "vram_need_gb": None}

    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": select_user(catalog)}]
    events, reads, read_ids = [], [], []
    attempts = 0
    last_invalid = None
    repaired = False
    final = None
    termination = "max_steps"
    step = 0
    while step < max_steps:
        step += 1
        raw, latency, pt, nt = generate(model, tok, messages, max_new_tokens) \
            if generate_fn is None else generate_fn(messages)
        obj, strict = strict_json(raw)
        event = {"step": step, "raw": raw, "parsed": obj, "strict": strict,
                 "latency_s": round(float(latency), 3),
                 "prompt_tokens": int(pt), "new_tokens": int(nt)}
        events.append(event)
        final_problem = _final_problem(obj, strict, choices, read_ids) \
            if obj is not None else "不是 JSON 对象"
        looks_final = isinstance(obj, dict) and "claim" in obj
        if looks_final and final_problem == "":
            final = {"claim": obj["claim"], "citations": obj["citations"],
                     "reason": obj["reason"]}
            termination = "submitted"
            event["kind"] = "final"
            break
        if looks_final or obj is None:
            event["kind"] = "invalid_final"
            event["problem"] = final_problem
            if last_invalid is not None and last_invalid == raw.strip():
                termination = "invalid_repeat"
                break
            if repaired:
                termination = "invalid_after_repair"
                break
            last_invalid = raw.strip()
            repaired = True
            messages += [{"role": "assistant", "content": raw},
                         {"role": "user", "content": REPAIR_USER}]
            continue
        rid = obj.get("read") if isinstance(obj, dict) else None
        if not isinstance(rid, str):
            event["kind"] = "invalid_turn"
            event["problem"] = "既不是读取也不是最终 JSON"
            if last_invalid is not None and last_invalid == raw.strip():
                termination = "invalid_repeat"
                break
            if repaired:
                termination = "invalid_after_repair"
                break
            last_invalid = raw.strip()
            repaired = True
            messages += [{"role": "assistant", "content": raw},
                         {"role": "user", "content": REPAIR_USER}]
            continue
        attempts += 1
        event["requested"] = rid
        if attempts > read_budget:
            event["kind"] = "read_over_budget"
            read_ids_list = list(read_ids)
            _ = read_ids_list
            messages += [{"role": "assistant", "content": raw},
                         {"role": "user", "content": BUDGET_USER}]
            continue
        if rid not in material_by_id:
            event["kind"] = "read_invalid"
            msg = "只接受目录中存在的记录 ID；该请求已消耗一次读取次数。"
            if attempts >= read_budget:
                msg += BUDGET_USER
            messages += [{"role": "assistant", "content": raw},
                         {"role": "user", "content": msg}]
            continue
        duplicate = rid in read_ids
        reads.append({"attempt": attempts, "id": rid, "duplicate": duplicate})
        if not duplicate:
            read_ids.append(rid)
        event["kind"] = "read_duplicate" if duplicate else "read"
        tool = {"id": rid,
                "record": {"type": material_by_id[rid]["type"],
                           "text": material_by_id[rid]["text"]}}
        if duplicate:
            tool["note"] = "该记录已读过，重复读取消耗一次"
        messages += [{"role": "assistant", "content": raw},
                     {"role": "user",
                      "content": "工具返回：" + json.dumps(tool,
                                                          ensure_ascii=False)}]
        if attempts >= read_budget:
            messages.append({"role": "user", "content": BUDGET_USER})

    digest_after = archive_digest(archive_dir)
    unchanged = (digest_after["sha256"] == digest_before["sha256"])
    elapsed = round(time.time() - started, 3)
    model_ident = {
        "base": str(base_dir) if base_dir else "(test)",
        "adapter": str(adapter_dir) if adapter_dir else "(test)",
        "base_identity": env.get("base_identity"),
        "adapter_identity": env.get("adapter_identity"),
        "base_identity_ok": True,
        "loaded_adapter_sha256": (env.get("adapter_identity") or {}).get(
            "weight_sha256"),
        "loaded_base_config_sha256": (env.get("base_identity") or {}).get(
            "config_sha256"),
        "quantization": "4-bit NF4 / FP16 compute",
        "vram_total_gb": env.get("vram_total_gb"),
        "vram_need_gb": env.get("vram_need_gb"),
        "load_seconds": round(load_s, 2) if load_s is not None else None,
    }
    review = {
        "schema": 1, "review_id": review_id,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "status": "submitted" if termination == "submitted" else "failed",
        "failure_stage": None if termination == "submitted" else "generation",
        "failure_reason": None if termination == "submitted" else termination,
        "archive": {"path": archive_dir,
                    "run_id": catalog["run_id"],
                    "run_id_source": catalog["run_id_source"],
                    "digest_before": digest_before,
                    "digest_after": digest_after,
                    "unchanged": unchanged},
        "question": catalog["question"], "choices": catalog["choices"],
        "materials": materials, "catalog_sha256": catalog["catalog_sha256"],
        "missing_materials": catalog.get("missing_materials") or [],
        "read_budget": read_budget, "max_new_tokens": max_new_tokens,
        "reads": reads, "read_ids": read_ids, "visible_ids": read_ids,
        "read_attempts": attempts,
        "final": final,
        "checks": {
            "claim_in_choices": bool(final and final["claim"] in choices),
            "citations_in_reads": bool(final and all(
                c in read_ids for c in final["citations"])),
            "reason_nonempty": bool(final and final["reason"].strip()),
        },
        "events": events if generate_fn is not None else [],
        "model": model_ident, "prompt": prompt,
        "baseline": catalog["baseline"],
        "archive_unchanged": unchanged,
        "timings": {"total_s": elapsed,
                    "load_s": round(load_s, 2) if load_s is not None else None,
                    "turns": step},
        "note": ("只读复核：归档原有报告/判词未改动；本记录是模型建议，不是人工结论。"),
    }
    trace = events if generate_fn is not None else events
    paths = save_review(archive_dir, review, trace) if save else {}
    review["paths"] = paths
    log(f"[special] {review['status']}：{termination}，读取 {read_ids}，"
        f"用时 {elapsed:.1f}s")
    return review


# ---------------------------------------------------------------- 展示
def _file_uri(path: Path) -> str:
    try:
        return path.resolve().as_uri()
    except ValueError:
        return str(path)


def _evidence_link(review_dir, archive_dir, evidence):
    """把材料登记的依据位置变成可点击链接。"""
    if not evidence or not evidence.get("file"):
        return None
    target = Path(archive_dir) / evidence["file"]
    if not target.exists():
        return None
    line = evidence.get("line")
    return {"file": str(target), "line": line, "uri": _file_uri(target)}


def render_review_html(review, catalog, review_dir, archive_dir) -> str:
    esc = html.escape
    status = review.get("status")
    title = "专项模型复核记录"
    final = review.get("final") or {}
    reads = review.get("reads") or []
    materials = {m["id"]: m for m in review.get("materials") or []}
    rows = []
    if status == "submitted" and final:
        rows.append(f"<div class='conclusion'><b>结论：</b>{esc(final['claim'])}</div>")
        rows.append("<div class='kv'><b>引用：</b>"
                    + "、".join(esc(c) for c in final["citations"]) + "</div>")
        rows.append(f"<div class='reason'><b>理由：</b>{esc(final['reason'])}</div>")
    else:
        rows.append("<div class='warn'><b>本次复核未完成：</b>"
                    + esc(str(review.get("failure_reason") or "未知原因"))
                    + "</div>")
    rows.append("<h2>读取轨迹</h2>")
    if reads:
        rows.append("<table><tr><th>次序</th><th>材料</th><th>类型</th>"
                    "<th>重复</th></tr>")
        for r in reads:
            m = materials.get(r["id"]) or {}
            rows.append(f"<tr><td>{r['attempt']}</td><td>{esc(r['id'])}</td>"
                        f"<td>{esc(m.get('type') or '')}</td>"
                        f"<td>{'是' if r.get('duplicate') else '否'}</td></tr>")
        rows.append("</table>")
    else:
        rows.append("<p>没有读到任何材料。</p>")
    rows.append("<h2>引用依据</h2>")
    if final and final.get("citations"):
        for cid in final["citations"]:
            m = materials.get(cid)
            if not m:
                continue
            ev = _evidence_link(review_dir, archive_dir, m.get("evidence"))
            src = m.get("source") or {}
            loc = esc(str(src.get("file") or ""))
            if src.get("json_path"):
                loc += " · " + esc(str(src["json_path"]))
            if src.get("line"):
                loc += f" · 第 {src['line']} 行"
            link = ""
            if ev:
                frag = f"#L{ev['line']}" if ev.get("line") else ""
                link = (f" · <a href='{esc(ev['uri'])}{frag}' "
                        f"target='_blank'>打开依据</a>")
            rows.append(f"<div class='cite'><b>{esc(cid)} · {esc(m['type'])}</b><br>"
                        f"{esc(m['text'])}<br><span class='src'>位置：{loc}{link}"
                        f"</span></div>")
    else:
        rows.append("<p>没有可展示的引用。</p>")
    missing = review.get("missing_materials") or []
    if missing:
        rows.append("<h2>材料缺项</h2><p>"
                    + "、".join(esc(str(x)) for x in missing)
                    + "：归档里没有记录这些字段，结论只覆盖已有材料。</p>")
    model = review.get("model") or {}
    adapter_id = model.get("adapter_identity") or {}
    base_id = model.get("base_identity") or {}
    rows.append("<h2>模型与输入</h2>")
    rows.append("<table class='meta'>")
    for k, v in (
            ("基座", model.get("base")),
            ("基座 config SHA-256", model.get("loaded_base_config_sha256")),
            ("适配器", model.get("adapter")),
            ("适配器权重 SHA-256", model.get("loaded_adapter_sha256")),
            ("量化/解码", "4-bit NF4 / FP16 / 贪心"),
            ("读取预算", review.get("read_budget")),
            ("材料目录 SHA-256", review.get("catalog_sha256")),
            ("归档复核前后一致", "是" if review.get("archive_unchanged") else "否"),
            ("原判词条数", (review.get("baseline") or {}).get("verdict_items")),
            ("总耗时", f"{review.get('timings', {}).get('total_s')} s")):
        rows.append(f"<tr><th>{esc(str(k))}</th><td>{esc(str(v))}</td></tr>")
    rows.append("</table>")
    report = Path(archive_dir) / "体检报告.html"
    if report.is_file():
        rows.append(f"<p><a href='{esc(_file_uri(report))}' target='_blank'>"
                    "打开原归档体检报告</a>（本复核不改动原判词）</p>")
    rows.append("<p class='note'>复核记录由模型生成，不是人工结论；"
                "仅依据本次读到的材料。原始归档的判词与计数由原有规则维护。</p>")
    css = """
body{font-family:"Microsoft YaHei",sans-serif;margin:28px auto;max-width:980px;
     padding:0 18px;color:#1f2937;background:#fff}
h1{font-size:20px} h2{font-size:16px;margin-top:22px}
.conclusion{font-size:18px;background:#ecfdf3;border:1px solid #6ce9a6;
            padding:10px 12px;border-radius:6px;margin:12px 0}
.warn{font-size:15px;background:#fef3f2;border:1px solid #fda29b;
      padding:10px 12px;border-radius:6px}
.reason,.kv{margin:8px 0;line-height:1.7}
table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{border:1px solid #e4e7ec;padding:6px 8px;text-align:left;
      font-size:13px;vertical-align:top}
table.meta th{width:230px;background:#f9fafb}
.cite{border-left:3px solid #84adff;padding:6px 10px;margin:8px 0;
      background:#f9fafb;line-height:1.6}
.src{color:#475467;font-size:12px}
.note{color:#667085;font-size:12px;margin-top:18px}
"""
    head = (f"<meta charset='utf-8'><title>{esc(title)} · "
            f"{esc(review.get('review_id') or '')}</title>")
    return (f"<!doctype html><html lang='zh-CN'><head>{head}<style>{css}</style>"
            f"</head><body><h1>{esc(title)}</h1>"
            f"<p>复核编号：<code>{esc(review.get('review_id') or '')}</code>"
            f" · 归档：<code>{esc(str(archive_dir))}</code></p>"
            + "\n".join(rows) + "</body></html>")


def load_reviews(archive_dir) -> list[dict]:
    root = Path(archive_dir) / REVIEW_DIRNAME
    out = []
    if not root.is_dir():
        return out
    for p in sorted(root.glob("*/review.json")):
        try:
            data = load_json(p)
        except (OSError, ValueError):
            continue
        data["_path"] = str(p)
        out.append(data)
    out.sort(key=lambda r: str(r.get("created_at") or ""))
    return out


# ---------------------------------------------------------------- CLI
def run(args) -> int:
    archive = args.archive
    base = args.base
    adapter = args.adapter
    log = lambda s: print(s, flush=True)                    # noqa: E731
    if not os.path.isdir(archive):
        print(f"[special] 归档不存在：{archive}", flush=True)
        return 2
    review = run_review(archive, base, adapter,
                        max_new_tokens=getattr(args, "max_new_tokens",
                                               MAX_NEW_TOKENS),
                        read_budget=getattr(args, "read_budget", READ_BUDGET),
                        log=log)
    paths = review.get("paths") or {}
    print("REVIEW_STATUS " + str(review.get("status")), flush=True)
    print("REVIEW_SAVED " + str(paths.get("review_json")), flush=True)
    if review.get("status") != "submitted":
        print("[special] 未完成原因：" + str(review.get("failure_reason")),
              flush=True)
    return 0 if review.get("status") == "submitted" else 2
