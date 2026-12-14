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

from . import evidencefacts, timing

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


def archive_file(archive_dir, rel_path):
    """只解析当前归档内登记的相对文件名。"""
    if not isinstance(rel_path, str) or not rel_path:
        return None
    path = Path(rel_path)
    if path.anchor or ".." in path.parts:
        return None
    try:
        root = Path(archive_dir).resolve()
        target = (root / path).resolve()
        return target if target.is_relative_to(root) and target.is_file() else None
    except (OSError, ValueError, RuntimeError):
        return None


def _sha_or_none(archive_dir, rel_path: str):
    p = archive_file(archive_dir, rel_path)
    if p is None:
        return None
    try:
        return sha256_file(p)
    except OSError:
        return None


# ---------------------------------------------------------------- 归档材料目录与运行归属
# 这一块只做两件事：先核对“这条观察属于哪次运行”，再只用观察里实际记录的字段
# 生成材料。任何“成功/零值/页面类型”都必须能指回具体字段；缺失就写“未记录”，
# 不用整轮状态或目录名代替。


def _load_json_file(path: Path):
    try:
        return load_json(path)
    except (OSError, ValueError):
        return None


def _first_int_or_none(pattern: str, text: str):
    m = re.search(pattern, text or "")
    return int(m.group(1)) if m else None


def _candidate_entry(archive: Path, path: Path, source: str,
                     execution_id: str = "") -> dict:
    """一个观察候选：保留来源、相对路径、编号和执行号，不在收集阶段去重。"""
    rel = path.relative_to(archive).as_posix()
    entry = {"path": path, "rel": rel, "source": source,
             "execution_id": str(execution_id or "")}
    obs = _load_json_file(path)
    if not isinstance(obs, dict):
        entry.update({"obs": {}, "id": path.parent.name,
                      "read_error": "观察文件读取失败或不是对象"})
        return entry
    entry["obs"] = obs
    entry["id"] = str(obs.get("id") or path.parent.name)
    return entry


def _observation_candidates(archive_dir):
    """收集本归档可复核的观察记录（本机 + 离线），不做同名去重。

    - 本机 VM 期间产生的观察在 `observations/<id>/observation.json`；
    - 离线 VM 导入的观察在 `offline/evidence/<execution_id>/<id>/observation.json`。
    同名候选可能在两个来源同时存在，也可能来自不同执行；身份核对必须在收集之后，
    否则旧的本机记录会把本次有效的离线记录挤掉。
    """
    archive = Path(archive_dir)
    found = []
    local_root = archive / "observations"
    if local_root.is_dir():
        for p in sorted(local_root.glob("*/observation.json")):
            found.append(_candidate_entry(archive, p, "local"))
    evidence_root = archive / "offline" / "evidence"
    if evidence_root.is_dir():
        for p in sorted(evidence_root.glob("*/*/observation.json")):
            parts = p.relative_to(archive).parts
            execution_id = parts[2] if len(parts) >= 4 else ""
            found.append(_candidate_entry(archive, p, "offline", execution_id))
    return found


def _offline_context(run, archive_dir) -> dict:
    """读取离线导入的登记、导出信息和收据；只读，不改文件。"""
    archive = Path(archive_dir)
    imported = run.get("offline_import")
    imported = imported if isinstance(imported, dict) else {}
    export = _load_json_file(archive / "offline" / "export.json")
    export = export if isinstance(export, dict) else {}
    registered = str(imported.get("execution_id") or "") if imported else ""
    receipt = None
    if registered:
        receipt = _load_json_file(
            archive / "offline" / "executions" / f"{registered}.json")
        if not isinstance(receipt, dict):
            receipt = None
    executions = archive / "offline" / "executions"
    receipt_files = list(executions.glob("*.json")) if executions.is_dir() else []
    return {"import": imported, "export": export, "registered": registered,
            "receipt": receipt, "has_artifacts": bool(export or receipt_files)}


def _offline_candidate_state(context: dict, candidate: dict, run: dict) -> dict:
    """核对离线候选的登记号、导出身份、收据、包号和观察编号。

    返回 {"status": ..., "reason": ...}；status=ok 才允许进入后续选择。
    """
    imported = context.get("import") or {}
    export = context.get("export") or {}
    registered = str(context.get("registered") or "")
    if not imported:
        # 没有导入登记：不能把复制时间或目录顺序当作执行归属。
        if context.get("has_artifacts"):
            return {"status": "unregistered",
                    "reason": "登记执行号缺失，不按复制时间选择"}
        return {"status": "unverified", "reason": "仅供历史浏览，执行归属未核实"}
    if not registered:
        return {"status": "unregistered",
                "reason": "登记执行号缺失，不按复制时间选择"}
    expected_run = str(run.get("run_id") or run.get("started_at") or "")
    export_run = str(export.get("run_id") or "")
    if expected_run and export_run and export_run != expected_run:
        return {"status": "export_mismatch", "reason": "导出运行号不一致"}
    imported_obs = imported.get("observations")
    if isinstance(imported_obs, list) and imported_obs \
            and str(candidate.get("id") or "") not in [str(x) for x in imported_obs]:
        return {"status": "id_mismatch", "reason": "观察编号不匹配"}
    export_obs = export.get("observations")
    if isinstance(export_obs, list) and export_obs:
        exported_ids = {str(x.get("id") if isinstance(x, dict) else x)
                        for x in export_obs}
        if str(candidate.get("id") or "") not in exported_ids:
            return {"status": "export_mismatch", "reason": "导出观察编号不匹配"}
    receipt = context.get("receipt")
    if not isinstance(receipt, dict):
        return {"status": "receipt_missing", "reason": "仍可浏览，缺执行收据"}
    for key, reason in (("bundle_id", "包号不一致"),
                        ("manifest_sha256", "清单摘要不一致")):
        if imported.get(key) and export.get(key) \
                and str(imported[key]) != str(export[key]):
            return {"status": "export_mismatch", "reason": reason}
    if str(receipt.get("execution_id") or "") != registered:
        return {"status": "receipt_mismatch", "reason": "收据执行号与登记不一致"}
    for key in ("bundle_id", "manifest_sha256"):
        if imported.get(key) and str(receipt.get(key) or "") != str(imported[key]):
            return {"status": "receipt_mismatch",
                    "reason": "收据与登记清单冲突"}
    if imported.get("result_sha256") \
            and str(receipt.get("result_sha256") or "") != str(imported["result_sha256"]):
        return {"status": "receipt_mismatch", "reason": "收据与登记摘要冲突"}
    if receipt.get("published") is not True:
        return {"status": "unpublished", "reason": "已接收，尚未发布"}
    observed = [str(x) for x in (receipt.get("observations") or [])]
    if str(candidate.get("id") or "") not in observed:
        return {"status": "id_mismatch", "reason": "观察编号不匹配"}
    if str(candidate.get("execution_id") or "") != registered:
        return {"status": "other_execution", "reason": "不是登记执行号"}
    return {"status": "ok", "reason": "已登记的同次离线记录"}


def _selection_checked(candidate: dict, identity: dict, state: dict) -> dict:
    obs = candidate.get("obs") or {}
    return {
        "path": candidate.get("rel"),
        "source": candidate.get("source"),
        "id": candidate.get("id"),
        "execution_id": candidate.get("execution_id") or "",
        "identity": {"status": identity.get("status"),
                     "method": identity.get("method"),
                     "reason": identity.get("reason"),
                     "compared": identity.get("compared")},
        "is_log": _is_log_observation(obs),
        "execution": {"status": state.get("status"),
                      "reason": state.get("reason")},
        "selected": False,
        "skip_reason": "",
    }


def _skip_reason_for(meta: dict) -> str:
    if meta["identity"]["status"] == "mismatch":
        return "来源不匹配"
    if meta["identity"]["status"] in ("unverified", "read_error"):
        return "来源未核对"
    if not meta["is_log"]:
        return "不是系统日志观察"
    if meta["execution"]["status"] != "ok":
        return str(meta["execution"]["reason"] or "执行归属未核实")
    return "未选中"


def _selection_failure(stage: str, reason: str, checked: list[dict],
                       identity: dict | None = None) -> dict:
    for meta in checked:
        if not meta.get("selected") and not meta.get("skip_reason"):
            meta["skip_reason"] = _skip_reason_for(meta)
    return {"ok": False, "stage": stage, "reason": reason,
            "identity": identity, "candidates": checked}


def _select_from_candidates(run, archive_dir, candidates, context,
                            preferred_execution: str = "") -> dict:
    """在候选集合上做身份、类型、执行归属核对，再选择材料。"""
    checked = []
    for c in candidates:
        if c.get("read_error"):
            identity = {"status": "read_error", "method": "none",
                        "reason": c["read_error"], "compared": {}}
        else:
            identity = _check_observation_identity(run, c.get("obs") or {}, archive_dir)
        if preferred_execution and c.get("source") != "offline":
            state = {"status": "not_selected_execution",
                     "reason": "用户指定了历史执行，不展示其它来源"}
        elif c.get("source") == "offline":
            state = _offline_candidate_state(context, c, run)
        else:
            state = {"status": "ok", "reason": "本机记录"}
        checked.append(_selection_checked(c, identity, state))

    eligible = []
    for c, meta in zip(candidates, checked):
        if meta["identity"]["status"] != "match" or not meta["is_log"]:
            continue
        if meta["execution"]["status"] != "ok":
            continue
        if preferred_execution and (c.get("source") != "offline"
                                    or str(c.get("execution_id") or "") != preferred_execution):
            continue
        eligible.append((c, meta))

    if eligible:
        local = [(c, m) for c, m in eligible if c.get("source") == "local"]
        chosen, chosen_meta = local[0] if local else eligible[0]
        chosen_meta["selected"] = True
        chosen_meta["skip_reason"] = ""
        alternates = []
        for c, meta in zip(candidates, checked):
            if meta["selected"]:
                continue
            if meta["identity"]["status"] != "match":
                meta["skip_reason"] = "来源不匹配"
            elif not meta["is_log"]:
                meta["skip_reason"] = "不是系统日志观察"
            elif meta["execution"]["status"] != "ok":
                meta["skip_reason"] = meta["execution"]["reason"]
            else:
                meta["skip_reason"] = "另有可用记录，按来源优先级选择"
                alternates.append(meta["path"])
        conflict = False
        if alternates:
            # 同一观察来自两个可用来源时，内容不同要在复核页标“待核对”。
            fingerprints = {json.dumps(c.get("obs") or {}, ensure_ascii=False,
                                       sort_keys=True) for c, _ in eligible}
            conflict = len(fingerprints) > 1
        reason = ("本机记录归属匹配" if chosen.get("source") == "local"
                  else "已登记的同次离线记录")
        return {"ok": True, "stage": "selected", "reason": reason,
                "candidate": chosen, "identity": chosen_meta["identity"],
                "candidates": checked, "alternates": alternates,
                "conflict": conflict}

    # 没有合格项：先给能落到具体执行问题的原因，再退回身份/类型原因。
    registered = str(context.get("registered") or "")
    offline_candidates = [c for c in candidates if c.get("source") == "offline"]
    if registered and offline_candidates and not any(
            str(c.get("execution_id") or "") == registered for c in offline_candidates):
        return _selection_failure("execution", "登记执行材料缺失", checked)
    for meta in checked:
        if meta["source"] == "offline" and meta["execution"]["status"] in (
                "unregistered", "receipt_missing", "receipt_mismatch",
                "unpublished", "id_mismatch", "export_mismatch",
                "other_execution", "unverified"):
            return _selection_failure("execution", meta["execution"]["reason"], checked)
    mismatched = [m for m in checked if m["identity"]["status"] == "mismatch"]
    if mismatched:
        first = mismatched[0]
        return _selection_failure(
            "identity", "来源不匹配：" + str(first["identity"]["reason"])
            + "（该观察不能用于本次运行）", checked, first["identity"])
    unverified = [m for m in checked if m["identity"]["status"] == "unverified"]
    if unverified:
        first = unverified[0]
        return _selection_failure(
            "identity", "来源未核对：" + str(first["identity"]["reason"]),
            checked, first["identity"])
    read_errors = [m for m in checked if m["identity"]["status"] == "read_error"]
    if read_errors:
        return _selection_failure("catalog", "观察文件读取失败", checked,
                                  read_errors[0]["identity"])
    return _selection_failure(
        "catalog", "找到属于本次运行的观察，但没有系统日志观察记录"
        "（log 结构缺失），不能生成“日志窗口”材料", checked)


def _select_observation(run, archive_dir, preferred_execution: str = ""):
    """先核对身份与执行归属，再选择材料；失败时返回可展示原因。"""
    candidates = _observation_candidates(archive_dir)
    if not candidates:
        return {"ok": False, "stage": "catalog",
                "reason": "归档里没有可用的观察记录"
                          "（observations/ 或 offline/evidence/）",
                "candidates": []}
    context = _offline_context(run, archive_dir)
    return _select_from_candidates(run, archive_dir, candidates, context,
                                   preferred_execution=preferred_execution)


def _check_observation_identity(run, obs, archive_dir):
    """以 run.json 的身份字段核对 observation.json 的 run。

    - 有 run_id：逐字比对 run_id；不一致即“来源不匹配”。
    - 旧格式没有 run_id：逐字比对 started_at；记录匹配方式。
    - 没有可用身份字段或 observation 没有 run：来源未核对。
    文件名、目录名和模糊时间都不作为归属依据。
    """
    run_id = run.get("run_id")
    started = run.get("started_at")
    obs_run = obs.get("run")
    compared = {
        "run.json.run_id": run_id,
        "run.json.started_at": started,
        "observation.json.run": obs_run,
    }
    base = {"compared": compared, "observation_run": obs_run}
    if run_id not in (None, ""):
        actual = None if obs_run in (None, "") else str(obs_run)
        expected = str(run_id)
        if actual is None:
            return {**base, "method": "run_id", "status": "unverified",
                    "expected": expected, "actual": None,
                    "reason": "无法核实来源：run.json 有 run_id，"
                              "但 observation.json 没有 run"}
        if actual != expected:
            return {**base, "method": "run_id", "status": "mismatch",
                    "expected": expected, "actual": actual,
                    "reason": f"运行号不匹配：run_id 不一致：run.json={expected}，"
                              f"observation.json={actual}"}
        return {**base, "method": "run_id", "status": "match",
                "expected": expected, "actual": actual}
    if started not in (None, ""):
        actual = None if obs_run in (None, "") else str(obs_run)
        expected = str(started)
        if actual is None:
            return {**base, "method": "started_at", "status": "unverified",
                    "expected": expected, "actual": None,
                    "reason": "run.json 只有 started_at，"
                              "observation.json 没有 run"}
        if actual != expected:
            return {**base, "method": "started_at", "status": "mismatch",
                    "expected": expected, "actual": actual,
                    "reason": f"started_at 与 observation.run 不一致："
                              f"run.json={expected}，observation.json={actual}"}
        return {**base, "method": "started_at", "status": "match",
                "expected": expected, "actual": actual}
    return {**base, "method": "none", "status": "unverified",
            "reason": "无法核实来源：run.json 没有 run_id/started_at"}


def _is_log_observation(obs):
    """对应本项日志检查：观察里有 log 结构（日志观察才会写）。"""
    log = obs.get("log")
    return isinstance(log, dict) and bool(log)


def _resolve_json_path(data, path: str):
    """支持 $.a.b、$.web.checks[0].status 这种可读路径。"""
    if data is None or not path:
        return False, None
    p = str(path).strip()
    if p.startswith("$."):
        p = p[2:]
    elif p.startswith("$"):
        p = p[1:]
    cur = data
    for part in p.split("."):
        m = re.match(r"^([^\[\]]*)((?:\[\d+\])*)$", part)
        if not m:
            return False, None
        name, idx = m.group(1), m.group(2)
        if name:
            if not isinstance(cur, dict) or name not in cur:
                return False, None
            cur = cur[name]
        for i in re.findall(r"\[(\d+)\]", idx or ""):
            if not isinstance(cur, list) or int(i) >= len(cur):
                return False, None
            cur = cur[int(i)]
    return True, cur


def _short(value, limit=320):
    try:
        text = value if isinstance(value, str) else json.dumps(
            value, ensure_ascii=False)
    except (TypeError, ValueError):
        text = repr(value)
    return text if len(text) <= limit else text[:limit] + "…"


def _evidence_item(archive_dir, spec, cache):
    """把一条“字段位置”变成可核对的值/摘录，并记录来源摘要。"""
    rel = str(spec.get("file") or "")
    file_path = archive_file(archive_dir, rel)
    item = {"file": rel, "sha256": _sha_or_none(archive_dir, rel)}
    if file_path is None:
        item.update({"status": "missing", "reason": "源文件不存在"})
        return item
    if spec.get("json_path"):
        if rel not in cache:
            cache[rel] = _load_json_file(file_path)
        data = cache[rel]
        found, value = _resolve_json_path(data, spec["json_path"])
        item["json_path"] = spec["json_path"]
        if found:
            item.update({"status": "ok", "found": True, "value": value,
                         "value_text": _short(value),
                         "excerpt": f"{spec['json_path']} = {_short(value)}"})
        else:
            item.update({"status": "missing", "found": False,
                         "reason": f"字段不存在：{spec['json_path']}"})
        return item
    if spec.get("line") is not None:
        try:
            lines = file_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
        n = int(spec["line"])
        item["line"] = n
        if 1 <= n <= len(lines):
            context = lines[max(0, n - 2):min(len(lines), n + 1)]
            item.update({"status": "ok", "found": True,
                         "value": lines[n - 1],
                         "value_text": _short(lines[n - 1]),
                         "excerpt": "\n".join(
                             f"{max(1, n - 1) + i}: {x}"
                             for i, x in enumerate(context))})
        else:
            item.update({"status": "missing", "found": False,
                         "reason": f"行号超出文件范围：第 {n} 行"})
        return item
    item.update({"status": "missing", "reason": "没有登记定位方式"})
    return item


def _spec_from_evidence(evidence, default_file=""):
    if not isinstance(evidence, dict):
        return None
    spec = {"file": evidence.get("file") or default_file}
    if evidence.get("json_path"):
        spec["json_path"] = evidence["json_path"]
    if evidence.get("line") is not None:
        spec["line"] = evidence["line"]
    return spec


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


def locate_citation(material, archive_dir) -> dict:
    """定位一条材料的依据：新记录用保存的 evidence_fields；
    旧记录从材料类型 + 当前归档字段重建。所有引用都核对源文件摘要。"""
    archive_dir = str(Path(archive_dir).resolve())
    fields = []
    rebuilt = False
    specs = []
    for f in material.get("evidence_fields") or []:
        if isinstance(f, dict) and f.get("file"):
            specs.append({"file": f["file"],
                          "json_path": f.get("json_path"),
                          "line": f.get("line")})
    if "evidence_fields" not in material:
        specs = _legacy_evidence_specs(material, archive_dir)
        rebuilt = True
    cache = {}
    for spec in specs:
        item = _evidence_item(archive_dir, spec, cache)
        saved_sha = None
        for f in material.get("evidence_fields") or []:
            if (isinstance(f, dict) and f.get("file") == item["file"]
                    and f.get("json_path") == item.get("json_path")
                    and f.get("line") == item.get("line")):
                saved_sha = f.get("sha256")
        source = material.get("source") or {}
        if not saved_sha and source.get("file") == item["file"]:
            saved_sha = source.get("sha256")
        item["registered_sha256"] = saved_sha
        if saved_sha and item.get("sha256") and saved_sha != item["sha256"]:
            item["status"] = "changed"
            item["reason"] = "源文件摘要与保存材料登记时不一致（来源已变）"
        fields.append(item)
    digest_ok = all(f.get("status") == "ok" for f in fields) if fields else False
    # 核对保存材料登记的源文件摘要（旧记录在 source 里，新记录在 evidence_fields 里）
    source = material.get("source") or {}
    source_digest = {"file": source.get("file"),
                     "registered_sha256": source.get("sha256"),
                     "current_sha256": None, "match": None, "checked": False}
    if source.get("file"):
        cur = _sha_or_none(archive_dir, source["file"])
        source_digest["current_sha256"] = cur
        if source.get("sha256") and cur:
            source_digest["checked"] = True
            source_digest["match"] = source["sha256"] == cur
    if not fields:
        status, reason = "no_location", "这条材料没有可解析的定位字段"
    elif source_digest.get("checked") and source_digest.get("match") is False:
        status, reason = "source_changed", "保存材料登记的源文件摘要与当前文件不一致（来源已变）"
    elif source.get("file") and not source_digest["current_sha256"]:
        status, reason = "field_missing", "登记的源文件缺失或不可读取"
    elif digest_ok and all(f.get("registered_sha256") for f in fields):
        status, reason = "ok", ""
    elif digest_ok:
        status, reason = "unverified", "字段可定位，缺少可核对的登记摘要"
    elif any(f.get("status") == "changed" for f in fields):
        status, reason = "source_changed", "源文件摘要变化，按当前副本定位"
    else:
        status, reason = "field_missing", "登记字段在源文件里找不到"
    return {
        "material_id": material.get("id"), "type": material.get("type"),
        "text": material.get("text"), "source": material.get("source"),
        "fields": fields, "status": status, "reason": reason,
        "source_digest": source_digest,
        "rebuilt_from_saved_material": rebuilt,
        "archive": archive_dir,
    }


def _legacy_evidence_specs(material, archive_dir):
    """旧复核记录没有 evidence_fields 时，按材料类型从当前归档重建定位。"""
    mtype = material.get("type")
    source = material.get("source") or {}
    evidence = material.get("evidence") or {}
    specs = []
    obs_file = source.get("file") or ""
    # 旧材料也只引用登记过的文件。文件丢失时保留原位置并报告缺项。
    if mtype == "采集通道" and obs_file == "体检报告.md":
        return [{"file": obs_file, "line": line} for line in dict.fromkeys(
            [source.get("line"), evidence.get("line")]) if line]
    mapping = {
        "日志快照": ["$.log.collected", "$.log.bytes", "$.log.lines",
                    "$.log.app_lines"],
        "采集器记录": ["$.log.collector.cmd", "$.log.collector.exit",
                      "$.log.collector.alive", "$.log.window_text",
                      "$.log.window.started", "$.log.window.requested_at",
                      "$.log.window.finished"],
        "日志窗口": ["$.log.window_text", "$.log.window.complete"],
        "请求回执": ["$.operation.request.status",
                    "$.operation.request.bytes", "$.operation.basis"],
        "观察结果": ["$.result.kind", "$.result.text"],
        "认证说明": ["$.operation.basis"],
        "覆盖范围": ["$.coverage"],
        "采集通道": ["$.log.channel"],
        "网页检查": ["$.web.checks[0].status", "$.web.checks[0].bytes",
                    "$.web.checks[0].page"],
        "运行状态": ["$.status", "$.stages"],
    }
    if obs_file:
        for path in mapping.get(mtype, []):
            specs.append({"file": obs_file, "json_path": path})
        # 观察结果在旧 log 里没有 $.result.text 时，用 result 整个对象
        if mtype == "观察结果":
            specs.append({"file": obs_file, "json_path": "$.result"})
    # 保存材料自己的来源/依据只在类型映射没有命中时兜底；
    # 旧记录里的复合路径（如 $.log.bytes/.lines/.app_lines）不能当字段路径解析。
    if not specs:
        for ev in (source, evidence):
            spec = _spec_from_evidence(ev, obs_file)
            if spec and spec not in specs and (spec.get("json_path")
                                               or spec.get("line")):
                specs.append(spec)
    # 去掉重复定位
    uniq = []
    for s in specs:
        key = (s.get("file"), s.get("json_path"), s.get("line"))
        if key not in {(x.get("file"), x.get("json_path"), x.get("line"))
                       for x in uniq}:
            uniq.append(s)
    return uniq


def _attach_evidence(materials, archive_dir):
    cache = {}
    for m in materials:
        specs = m.pop("_specs", [])
        m["evidence_fields"] = [_evidence_item(archive_dir, s, cache)
                                for s in specs]
        first = m["evidence_fields"][0] if m["evidence_fields"] else {}
        primary = {"file": first.get("file"),
                   "json_path": first.get("json_path"),
                   "line": first.get("line")}
        m["evidence"] = primary
        # 保留旧的 source 字段，补上摘要
        src = m.get("source") or {}
        if src.get("file"):
            src["sha256"] = _sha_or_none(archive_dir, src["file"])
            m["source"] = src


def identity_for_archive(archive_dir, review=None) -> dict | None:
    """打开旧复核记录时，用当前归档的 run.json/observation.json 重建来源核对。"""
    run = _load_json_file(Path(archive_dir) / "run.json")
    if not isinstance(run, dict):
        return None
    if review is not None:
        saved_run = (review.get("archive") or {}).get("run_id")
        current_run = run.get("run_id") or run.get("started_at")
        compared = {"review.archive.run_id": saved_run, "run.json.identity": current_run}
        if not saved_run or not current_run or saved_run != current_run:
            return {"status": "mismatch" if saved_run and current_run else "unverified",
                    "method": "review", "compared": compared, "rebuilt": True}
        sources = {(m.get("source") or {}).get("file") for m in review.get("materials") or []}
        paths = [f for f in sources if f and Path(f).name == "observation.json"]
        if len(paths) == 1:
            path = archive_file(archive_dir, paths[0])
            obs = _load_json_file(path) if path else None
            if isinstance(obs, dict):
                return {**_check_observation_identity(run, obs, archive_dir), "rebuilt": True}
        return {"status": "unverified", "method": "review", "compared": compared,
                "reason": "原复核没有唯一可读的观察来源", "rebuilt": True}
    selection = _select_observation(run, archive_dir)
    if selection.get("ok"):
        identity = selection.get("identity") or {}
        return {"status": identity.get("status"), "method": identity.get("method"),
                "compared": identity.get("compared"),
                "candidates": selection.get("candidates"),
                "rebuilt": True}
    ident = selection.get("identity") or {
        "status": "unverified", "method": "none", "compared": {}}
    return {"status": ident.get("status"), "method": ident.get("method"),
            "compared": ident.get("compared"),
            "candidates": selection.get("candidates"),
            "reason": selection.get("reason"), "rebuilt": True}


def render_catalog_preview(catalog, archive_dir=None) -> str:
    """把材料目录/缺项/依据位置渲染成一页 HTML（A/B 场景的材料与页面核对用）。"""
    esc = html.escape
    if not catalog or not catalog.get("ok"):
        return ("<!doctype html><html lang='zh-CN'><meta charset='utf-8'>"
                "<h1>材料目录不可用</h1><p>"
                + esc(str((catalog or {}).get("reason") or "未知原因"))
                + "</p></html>")
    identity = catalog.get("identity") or {}
    rows = ["<h1>专项复核材料预览</h1>",
            f"<p>归档：<code>{esc(str(catalog.get('archive')))}</code></p>",
            f"<p>运行号：<code>{esc(str(catalog.get('run_id')))}</code>"
            f"（{esc(str(catalog.get('run_id_source')))}）；来源核对："
            f"{esc(_identity_text(identity))}</p>",
            "<h2>材料目录</h2>", "<table border='1' cellspacing='0' "
            "cellpadding='6'><tr><th>ID</th><th>类型</th><th>正文</th>"
            "<th>依据位置</th></tr>"]
    for m in catalog.get("materials") or []:
        locs = []
        for f in m.get("evidence_fields") or []:
            loc = f.get("file") or ""
            if f.get("json_path"):
                loc += " · " + f["json_path"]
            if f.get("line"):
                loc += f" · 第 {f['line']} 行"
            loc += f"（{f.get('status')}）"
            locs.append(loc)
        rows.append(f"<tr><td>{esc(str(m.get('id')))}</td>"
                    f"<td>{esc(str(m.get('type')))}</td>"
                    f"<td>{esc(str(m.get('text')))}</td>"
                    f"<td>{'<br>'.join(esc(x) for x in locs)}</td></tr>")
    rows.append("</table>")
    missing = catalog.get("missing_materials") or []
    rows.append("<h2>缺项清单</h2><p>"
                + (esc("、".join(str(x) for x in missing)) if missing
                   else "（无）") + "</p>")
    candidates = (identity or {}).get("candidates") or []
    if candidates:
        rows.append("<h2>观察来源核对</h2><table border='1' cellspacing='0' "
                    "cellpadding='6'><tr><th>观察</th><th>方法</th>"
                    "<th>结果</th><th>比对字段</th></tr>")
        for c in candidates:
            ident = c.get("identity") or {}
            rows.append(f"<tr><td>{esc(str(c.get('path')))}</td>"
                        f"<td>{esc(str(ident.get('method')))}</td>"
                        f"<td>{esc(str(ident.get('status')))}</td>"
                        f"<td>{esc(json.dumps(ident.get('compared'), ensure_ascii=False))}</td></tr>")
        rows.append("</table>")
    rows.append("<p style='color:#667085'>本页只展示产品材料生成结果；"
                "任何成功状态都必须能在依据位置找到原文。</p>")
    return ("<!doctype html><html lang='zh-CN'><meta charset='utf-8'>"
            "<body style='font-family:Microsoft YaHei;max-width:1100px;margin:24px auto'>"
            + "\n".join(rows) + "</body></html>")


def _identity_text(identity) -> str:
    if not identity:
        return "未记录"
    status = identity.get("status")
    text = {"match": "匹配", "mismatch": "不匹配",
            "unverified": "未核对"}.get(status, str(status))
    if identity.get("method"):
        text += f"（{identity['method']}）"
    return text


def _run_id(run, archive_dir):
    return str(run.get("run_id") or run.get("started_at") or
               Path(archive_dir).name)


def build_catalog(archive_dir) -> dict:
    """从归档生成材料目录：先核对运行身份，再只用实际记录字段生成材料。"""
    archive_dir = str(Path(archive_dir).resolve())
    run_path = Path(archive_dir) / "run.json"
    if not run_path.is_file():
        return {"ok": False, "stage": "archive",
                "reason": "不是归档：目录里没有 run.json",
                "archive": archive_dir}
    run = _load_json_file(run_path)
    if not isinstance(run, dict):
        return {"ok": False, "stage": "archive",
                "reason": "run.json 读取失败", "archive": archive_dir}
    report = _load_json_file(Path(archive_dir) / "report.json")
    report = report if isinstance(report, dict) else {}
    verdict_path = Path(archive_dir) / "verdicts.json"
    verdicts = _load_json_file(verdict_path) or {}
    run_id = _run_id(run, archive_dir)
    run_id_source = ("run.json run_id" if run.get("run_id")
                     else "run.json started_at（该归档没有 run_id 字段）")
    status = run.get("status") or ""
    if status not in ("completed", "partial"):
        return {"ok": False, "stage": "archive",
                "reason": f"归档状态为 {status or '未知'}，专项复核只对已完成/部分完成归档开放",
                "archive": archive_dir, "run_id": run_id}
    selection = _select_observation(run, archive_dir)
    if not selection.get("ok"):
        return {"ok": False, "stage": selection.get("stage", "catalog"),
                "reason": selection.get("reason"),
                "archive": archive_dir, "run_id": run_id,
                "identity": selection.get("identity"),
                "candidates": selection.get("candidates")}
    obs_path = selection["candidate"]["path"]
    obs = selection["candidate"]["obs"]
    identity = selection["identity"]
    rel_obs = obs_path.relative_to(Path(archive_dir)).as_posix()
    op = obs.get("operation") or {}
    log = obs.get("log") or {}
    result = obs.get("result") or {}
    collector = log.get("collector") or {}
    channel = log.get("channel") or {}
    req = op.get("request") or {}
    basis = str(op.get("basis") or "")

    materials = []
    missing = []
    cache = {}

    def mat(mid, mtype, text, source, specs, note=None):
        src = {"file": source.get("file")}
        if source.get("json_path"):
            src["json_path"] = source["json_path"]
        if source.get("line") is not None:
            src["line"] = source["line"]
        if note:
            src["note"] = note
        cleaned = []
        for spec in specs:
            if not spec or not spec.get("file"):
                continue
            s = {"file": spec["file"]}
            if spec.get("json_path"):
                s["json_path"] = spec["json_path"]
            if spec.get("line") is not None:
                s["line"] = spec["line"]
            cleaned.append(s)
        materials.append({"id": mid, "type": mtype, "text": text,
                          "source": src, "_specs": cleaned})

    # r1 请求回执：状态码/字节数/认证标记分别读取
    kind_cn = "管理员登录" if str(op.get("kind")) == "login" else str(
        op.get("kind") or "请求")
    path = str(op.get("path") or "")
    status_code = None
    status_path = None
    if "status" in req:
        status_code = req.get("status")
        status_path = "$.operation.request.status"
    elif basis:
        status_code = _first_int_or_none(r"(?:收到|返回)\s*HTTP\s+(\d{3})\b", basis)
        if status_code is not None:
            status_path = "$.operation.basis"
    bytes_count = None
    bytes_path = None
    if "bytes" in req:
        bytes_count = req.get("bytes")
        bytes_path = "$.operation.request.bytes"
    elif basis:
        bytes_count = _first_int_or_none(r"(?:收到|返回)\s*HTTP\s+\d{3}\s*[（(](\d+)\s*字节", basis)
        if bytes_count is not None:
            bytes_path = "$.operation.basis"
    if isinstance(req.get("authenticated"), bool):
        auth_txt = ("认证成功标记：出现" if req.get("authenticated")
                    else "认证成功标记：未出现")
        auth_path = "$.operation.request.authenticated"
    elif basis and re.search(r"没有成功标记|无成功标记|未出现成功标记", basis):
        auth_txt = "认证成功标记：原文明确未出现（operation.basis）"
        auth_path = "$.operation.basis"
    else:
        auth_txt = "认证成功标记：未记录"
        auth_path = None
    status_txt = (f"响应状态：HTTP {status_code}" if status_code is not None
                  else "响应状态：未记录响应状态")
    bytes_txt = (f"响应字节数：{bytes_count}" if bytes_count is not None
                 else "响应字节数：未记录")
    if status_code is None:
        missing.append("响应状态")
    if bytes_count is None:
        missing.append("响应字节数")
    if auth_path is None:
        missing.append("认证成功标记")
    r1_specs = [{"file": rel_obs, "json_path": p}
                for p in (status_path, bytes_path, auth_path) if p]
    mat("r1", "请求回执",
        f"本次操作：{kind_cn}（{path or '路径未记录'}）；{status_txt}；"
        f"{bytes_txt}；{auth_txt}。",
        {"file": rel_obs, "json_path": "$.operation"}, r1_specs)

    # r2 日志快照：collected 与 bytes/lines/app_lines 分别读取
    collected = log.get("collected")
    source_name = str(log.get("source") or "日志源未记录")
    if collected is False:
        snap_txt = (f"日志源：{source_name}；采集状态：未采集（collected=false）；"
                    "字节数：未记录；行数：未记录；应用事件行数：未记录。")
        missing.extend(["日志采集状态（未采集）", "日志字节数", "日志行数",
                        "应用事件行数"])
        snap_specs = [{"file": rel_obs, "json_path": "$.log.collected"}]
    else:
        snap_status = ("采集状态：已采集" if collected is True
                       else "采集状态：未记录")
        incomplete = result.get("kind") == "incomplete"
        parts = [f"日志源：{source_name}", snap_status]
        if incomplete:
            parts.append("观察未完成，缺少已核对的快照计数")
        snap_specs = [{"file": rel_obs, "json_path": "$.log.collected"}]
        for key, label in (("bytes", "字节数"), ("lines", "行数"),
                           ("app_lines", "应用事件行数")):
            if collected is True and not incomplete and type(log.get(key)) is int and log[key] >= 0:
                parts.append(f"{label}：{log.get(key)}")
                snap_specs.append({"file": rel_obs,
                                   "json_path": f"$.log.{key}"})
            else:
                parts.append(f"{label}：未记录")
                missing.append(f"日志{label}")
        snap_txt = "；".join(parts) + "。"
        if not isinstance(collected, bool):
            missing.append("日志采集状态")
    mat("r2", "日志快照", snap_txt,
        {"file": rel_obs, "json_path": "$.log"}, snap_specs)

    # r3 采集器记录：命令/退出状态/窗口各自引用字段
    cmd = collector.get("cmd")
    cmd_txt = f"采集器命令：{cmd}" if cmd else "采集器命令：未记录"
    collector_specs = []
    if cmd:
        collector_specs.append({"file": rel_obs, "json_path": "$.log.collector.cmd"})
    else:
        missing.append("采集器命令")
    if collector.get("exit") is not None:
        exit_txt = f"退出码：{collector.get('exit')}"
        collector_specs.append({"file": rel_obs,
                                "json_path": "$.log.collector.exit"})
    else:
        exit_txt = "退出码：未记录"
        missing.append("采集器退出码")
    if isinstance(collector.get("alive"), bool):
        alive_txt = f"进程存活：{'是' if collector.get('alive') else '否'}"
        collector_specs.append({"file": rel_obs,
                                "json_path": "$.log.collector.alive"})
    else:
        alive_txt = "进程状态：未记录"
    win = log.get("window") or {}
    window_txt = str(log.get("window_text") or "未记录")
    covers_txt = "窗口是否覆盖请求时刻：未记录（窗口字段缺失）"
    win_specs = []
    for key in ("started", "requested_at", "finished"):
        if key in win:
            win_specs.append({"file": rel_obs,
                              "json_path": f"$.log.window.{key}"})
    try:
        covers = (float(win["started"]) <= float(win["requested_at"])
                  <= float(win["finished"]))
        covers_txt = ("窗口覆盖请求时刻" if covers else "窗口未覆盖请求时刻")
    except (KeyError, TypeError, ValueError):
        if win:
            covers_txt = "窗口是否覆盖请求时刻：字段不全，未记录"
            missing.append("采集窗口完整性")
    if log.get("window_text"):
        win_specs.append({"file": rel_obs, "json_path": "$.log.window_text"})
    else:
        missing.append("采集窗口")
    mat("r3", "采集器记录",
        f"{cmd_txt}；{exit_txt}；{alive_txt}；采集窗口：{window_txt}；"
        f"{covers_txt}。",
        {"file": rel_obs, "json_path": "$.log.collector, $.log.window"},
        collector_specs + win_specs)

    # r4 观察结果（原始记录；没有就说明缺口）
    if result:
        kind = result.get("kind")
        rtext = result.get("text")
        result_txt = f"观察结果记录：kind={kind or '未记录'}；"
        result_txt += f"原文：{rtext}" if rtext else "原文未记录。"
        result_specs = [{"file": rel_obs, "json_path": "$.result.kind"}]
        if rtext:
            result_specs.append({"file": rel_obs, "json_path": "$.result.text"})
        if not rtext:
            missing.append("观察结果原文")
    else:
        result_txt = "观察结果：未记录。"
        result_specs = []
        missing.append("观察结果")
    mat("r4", "观察结果", result_txt,
        {"file": rel_obs, "json_path": "$.result"}, result_specs)

    # r5 日志窗口（解释性记录，独立于采集器）
    if log.get("window_text"):
        win_txt = f"日志窗口按来宾时钟记录为 {log.get('window_text')}"
        win_complete = win.get("complete")
        if win_complete is not None:
            win_txt += f"；窗口完整性：{'完整' if win_complete else '不完整'}"
        win_txt += "。"
        win_material_specs = [{"file": rel_obs, "json_path": "$.log.window_text"}]
        if win_complete is not None:
            win_material_specs.append({"file": rel_obs,
                                       "json_path": "$.log.window.complete"})
    else:
        win_txt = "日志窗口：未记录。"
        win_material_specs = []
    mat("r5", "日志窗口", win_txt,
        {"file": rel_obs, "json_path": "$.log.window_text"}, win_material_specs)

    # r6 采集通道（有字段读字段；旧档用归档报告说明，同时列为证据缺口）
    channel_specs = []
    if channel:
        if channel.get("ok") is True:
            ch_txt = "采集通道自检：通过（channel.ok=true）。"
        elif channel.get("configured") is False:
            ch_txt = ("采集通道自检：未配置；有效性未核实，"
                      "不能区分“确实没有记录”与“没有采到”。")
        elif channel.get("ok") is False:
            ch_txt = "采集通道自检：未通过。"
            if channel.get("reason"):
                ch_txt += str(channel["reason"])
        else:
            ch_txt = "采集通道自检结果：未记录，有效性未核实。"
            missing.append("采集通道自检结果")
        channel_specs.append({"file": rel_obs, "json_path": "$.log.channel"})
    else:
        report_md = Path(archive_dir) / "体检报告.md"
        line1 = _find_line(report_md, "采集通道有效性未核实")
        line2 = _find_line(report_md, "不能区分")
        if line1 or line2:
            ch_txt = "采集通道自检：observation.json 未记录该字段，有效性未核实。"
            if line2:
                ch_txt += "归档报告对日志缺失的解释见摘录。"
            if line1:
                channel_specs.append({"file": "体检报告.md", "line": line1})
            if line2:
                channel_specs.append({"file": "体检报告.md", "line": line2})
        else:
            ch_txt = ("采集通道自检：未记录（observation.json 没有 channel 字段，"
                      "归档也没有报告说明）；有效性未核实。")
        missing.append("采集通道自检")
    mat("r6", "采集通道", ch_txt,
        {"file": rel_obs, "json_path": "$.log.channel"}, channel_specs)

    # r7 认证说明
    if basis:
        auth_note = f"认证判定原文：{basis}"
        auth_specs = [{"file": rel_obs, "json_path": "$.operation.basis"}]
    else:
        auth_note = "认证判定说明：未记录。"
        auth_specs = []
        missing.append("认证判定说明")
    mat("r7", "认证说明", auth_note,
        {"file": rel_obs, "json_path": "$.operation.basis"}, auth_specs)

    # r8 覆盖范围
    if obs.get("coverage"):
        cov_txt = f"覆盖范围：{obs.get('coverage')}"
        cov_specs = [{"file": rel_obs, "json_path": "$.coverage"}]
    else:
        cov_txt = "覆盖范围：未记录。"
        cov_specs = []
        missing.append("覆盖范围")
    mat("r8", "覆盖范围", cov_txt,
        {"file": rel_obs, "json_path": "$.coverage"}, cov_specs)

    # r9 网页检查：状态/字节数/页面类型分别读取；不存在就不默认 200
    web = run.get("web") or {}
    checks = web.get("checks") or []
    check = checks[0] if checks else {}
    if not web and not check:
        web_txt = "网页检查：未记录（run.json 没有 web/checks）。"
        web_specs = []
        missing.append("网页检查")
    else:
        web_status = check.get("status") if "status" in check else web.get("status")
        web_bytes = check.get("bytes") if "bytes" in check else web.get("bytes")
        web_page = check.get("page") if "page" in check else web.get("page")
        parts, web_specs = [], []
        if web_status is not None:
            parts.append(f"响应状态：HTTP {web_status}")
            web_specs.append({"file": "run.json",
                              "json_path": "$.web.checks[0].status"
                              if "status" in check else "$.web.status"})
        else:
            parts.append("响应状态：未记录响应状态")
            missing.append("网页检查响应状态")
        if web_bytes is not None:
            parts.append(f"字节数：{web_bytes}")
            web_specs.append({"file": "run.json",
                              "json_path": "$.web.checks[0].bytes"
                              if "bytes" in check else "$.web.bytes"})
        else:
            parts.append("字节数：未记录")
            missing.append("网页检查字节数")
        if web_page is not None:
            page_cn = {"login_page": "LOGIN 登录页"}.get(str(web_page),
                                                         str(web_page))
            parts.append(f"页面类型：{page_cn}")
            web_specs.append({"file": "run.json",
                              "json_path": "$.web.checks[0].page"
                              if "page" in check else "$.web.page"})
        else:
            parts.append("页面类型：未记录")
            missing.append("网页检查页面类型")
        web_txt = "网页检查：" + "；".join(parts) + "。"
    mat("r9", "网页检查", web_txt,
        {"file": "run.json", "json_path": "$.web.checks[0]"}, web_specs)

    # r10 运行状态：整轮状态 + log_obs 阶段分开写
    stage_log_obs = None
    for st in run.get("stages") or []:
        if st.get("name") == "log_obs":
            stage_log_obs = st
            break
    triage = ""
    for st in run.get("stages") or []:
        if st.get("name") == "triage":
            triage = str(st.get("detail") or "")
    status_line = f"本次运行状态：{status or '未记录'}"
    if stage_log_obs:
        ok_flag = stage_log_obs.get("ok")
        stage_text = "未记录"
        if isinstance(ok_flag, bool):
            stage_text = "成功" if ok_flag else "未成功"
        obs_line = f"观察阶段 log_obs：{stage_text}"
        if stage_log_obs.get("detail"):
            obs_line += f"（{stage_log_obs.get('detail')}）"
    else:
        obs_line = ("观察阶段 log_obs：未记录（整轮 completed/partial "
                    "不能单独证明观察成功）")
    triage_txt = f"triage 阶段：{triage}" if triage else "triage：未记录"
    r10_specs = [{"file": "run.json", "json_path": "$.status"}]
    if stage_log_obs:
        r10_specs.append({"file": "run.json", "json_path": "$.stages"})
    mat("r10", "运行状态",
        f"{status_line}；{obs_line}；{triage_txt}。",
        {"file": "run.json", "json_path": "$.status, $.stages"}, r10_specs)

    _attach_evidence(materials, archive_dir)

    # 证据优先的固定目录顺序（接口设计；训练侧使用同款提示）
    order = ["采集通道", "日志快照", "采集器记录", "请求回执", "观察结果",
             "日志窗口", "认证说明", "覆盖范围", "网页检查", "运行状态"]
    by_type = {m["type"]: m for m in materials}
    materials = [by_type[t] for t in order]
    for i, m in enumerate(materials, 1):
        m["id"] = f"r{i}"

    # 去重缺项，保留可读顺序
    seen = set()
    missing = [x for x in missing if not (x in seen or seen.add(x))]

    question = (f"运行 {run_id} 的这次采集，"
                "能否支撑“请求发出后应用没有写日志”的判断？")
    choices = ["本窗口未观察到", "采集无效", "观察到本次事件"]
    catalog_digest = hashlib.sha256(json.dumps(
        [{k: m[k] for k in ("id", "type", "text")} for m in materials],
        ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
    baseline = {
        "run_id": run_id, "run_id_source": run_id_source,
        "status": status, "started_at": run.get("started_at"),
        "verdict_items": len(verdicts.get("items") or []),
        "verdict_run": verdicts.get("run"),
        "observation_id": obs.get("id"),
        "observation_result": (result.get("kind") if result else None),
        "observation_run": obs.get("run"),
        "identity_method": identity.get("method"),
        "identity_status": identity.get("status"),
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
        "identity": {"status": identity.get("status"),
                     "method": identity.get("method"),
                     "compared": identity.get("compared"),
                     "candidates": selection.get("candidates")},
        "baseline": baseline, "archive_digest": archive_digest(archive_dir),
        "evidence_facts": evidencefacts.facts_from_observation(obs),
        "timing": timing.view(run, report),
        "selection": {"reason": selection.get("reason"),
                      "conflict": bool(selection.get("conflict")),
                      "alternates": selection.get("alternates") or []},
        "observation": {"id": obs.get("id"), "path": rel_obs,
                        "run": obs.get("run"),
                        "evidence": obs.get("evidence") or {}},
    }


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


def review_interpretation(final, materials):
    channel_mats = [m for m in materials if m.get("type") == "采集通道"]
    if (final and final.get("claim") == "采集无效" and channel_mats
            and ("未核实" in str(channel_mats[0].get("text") or "")
                 or "未记录" in str(channel_mats[0].get("text") or ""))):
        return "现有记录不足以确认该窗口内没有应用日志（采集通道未核实）。"
    return None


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
        "identity": (catalog.get("identity") if catalog else None),
        "catalog_candidates": (catalog.get("candidates") if catalog else None),
        "catalog_sha256": catalog.get("catalog_sha256") if catalog else None,
        "reads": [], "read_ids": [], "visible_ids": [],
        "final": None, "checks": {}, "events": [],
        "model": {}, "prompt": {},
        "baseline": catalog.get("baseline") if catalog else None,
        "evidence_facts": (catalog.get("evidence_facts") if catalog else None),
        "timing": (catalog.get("timing") if catalog else None),
        "review_flag": None,
        "timings": {},
        "note": "复核失败；归档原报告与判词未改动。",
    }


def _review_id():
    return "review-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]


def _review_location(archive_dir, review_id):
    if not isinstance(review_id, str) or not re.fullmatch(r"review-[A-Za-z0-9_-]+", review_id):
        raise ValueError("复核编号无效")
    root = Path(archive_dir).resolve() / REVIEW_DIRNAME
    d = root / review_id
    if root.resolve() != root or d.resolve() != d or (d / "evidence").resolve() != d / "evidence":
        raise ValueError("复核记录目录与当前归档不一致")
    return d


def _review_dir(archive_dir, review_id):
    d = _review_location(archive_dir, review_id)
    d.mkdir(parents=True, exist_ok=True)
    return d


def save_review(archive_dir, review, trace_events=None) -> dict:
    """原子写入 review.json / review.html / evidence 页 / trace.jsonl。"""
    d = _review_dir(archive_dir, review["review_id"])
    catalog = {"ok": True, "materials": review.get("materials") or [],
               "question": review.get("question"),
               "choices": review.get("choices"),
               "run_id": (review.get("archive") or {}).get("run_id")}
    html_text = render_review_html(review, catalog, d, archive_dir)
    write_json_atomic(d / "review.json", review)
    # 引用依据页：每条引用一个 evidence/rN.html（新记录）；旧记录刷新时重建
    for rel, page in _build_evidence_pages(review, archive_dir, d).items():
        target = d / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".ev-", dir=str(target.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(page)
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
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
            "evidence_dir": str(d / "evidence") if (d / "evidence").is_dir() else None,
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
                                 stage=catalog.get("stage", "catalog"))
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
        "identity": catalog.get("identity"),
        "interpretation": review_interpretation(final, materials),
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
        "evidence_facts": catalog.get("evidence_facts"),
        "review_flag": (evidencefacts.review_flag(final.get("claim"),
                                                  catalog.get("evidence_facts") or {})
                        if final else None),
        "timing": catalog.get("timing"),
        "observation": catalog.get("observation"),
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


# ---------------------------------------------------------------- 展示与引用定位
def _file_uri(path: Path) -> str:
    try:
        return path.resolve().as_uri()
    except ValueError:
        return str(path)


def _rel_link(from_dir: Path, target: Path) -> str:
    """生成 HTML 里可用的相对路径（统一 /）。"""
    try:
        rel = os.path.relpath(str(target), str(from_dir))
    except ValueError:
        return _file_uri(target)
    return rel.replace("\\", "/")


def _evidence_page_html(review, material, located, review_id) -> str:
    esc = html.escape
    rows = [f"<h1>引用依据 {esc(str(material.get('id')))} · "
            f"{esc(str(material.get('type')))}</h1>",
            f"<p>复核编号：<code>{esc(str(review_id))}</code></p>",
            "<h2>材料原文</h2>",
            f"<div class='text'>{esc(str(material.get('text') or ''))}</div>",
            "<h2>可核对位置</h2>"]
    if located.get("status") == "ok":
        rows.append("<p class='ok'>源文件摘要与保存时一致；以下字段可直接核对。</p>")
    elif located.get("status") == "source_changed":
        rows.append("<p class='warn'>源文件摘要已变化，以下按当前副本定位；"
                    "请以当前文件为准。</p>")
    else:
        rows.append(f"<p class='warn'>定位不完整：{esc(str(located.get('reason') or ''))}</p>")
    dig = located.get("source_digest") or {}
    dig_txt = "未登记"
    if dig.get("checked"):
        dig_txt = ("一致" if dig.get("match") else "不一致（来源已变）")
    rows.append(f"<p>源文件摘要：{esc(str(dig.get('file') or '—'))}："
                f"登记 <code>{esc(str(dig.get('registered_sha256') or '—')[:24])}…</code> / "
                f"当前 <code>{esc(str(dig.get('current_sha256') or '—')[:24])}…</code>；"
                f"核对结果：<b>{esc(dig_txt)}</b></p>")
    rows.append("<table border='1' cellspacing='0' cellpadding='8'>"
                "<tr><th>来源文件</th><th>字段/行号</th><th>实际值/摘录</th>"
                "<th>状态</th></tr>")
    for f in located.get("fields") or []:
        loc = esc(str(f.get("file") or ""))
        if f.get("json_path"):
            loc += "<br><code>" + esc(str(f["json_path"])) + "</code>"
        if f.get("line"):
            loc += f"<br>第 {f['line']} 行"
        value = esc(str(f.get("excerpt") or f.get("value_text") or ""))
        rows.append(f"<tr><td>{loc}</td><td></td><td><pre>{value}</pre></td>"
                    f"<td>{esc(str(f.get('status')))}</td></tr>")
    rows.append("</table>")
    source = material.get("source") or {}
    target = archive_file(located["archive"], source.get("file"))
    if target:
        rows.append(f"<p><a href='{esc(_file_uri(target))}' target='_blank'>"
                    "打开来源文件</a></p>")
    rows.append("<p class='note'>本页只展示已脱敏的归档字段/摘录；"
                "引用定位失败时不会补写原文。</p>")
    css = """
body{font-family:"Microsoft YaHei",sans-serif;margin:28px auto;max-width:960px;
     padding:0 18px;color:#1f2937}
h1{font-size:20px} h2{font-size:15px;margin-top:20px}
table{border-collapse:collapse;width:100%}
th,td{border:1px solid #e4e7ec;padding:6px 8px;text-align:left;font-size:13px;
      vertical-align:top}
pre{margin:0;white-space:pre-wrap;word-break:break-all;font-size:12px}
.text{background:#f9fafb;border:1px solid #e4e7ec;padding:10px;line-height:1.7}
.ok{color:#027a48}.warn{color:#b42318}
.note{color:#667085;font-size:12px;margin-top:18px}
"""
    return ("<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>"
            "<title>引用依据</title><style>" + css + "</style></head><body>"
            + "\n".join(rows) + "</body></html>")


def _build_evidence_pages(review, archive_dir, review_dir) -> dict:
    """为结论里的每条引用生成 evidence/rN.html（新/旧记录都可重建）。"""
    pages = {}
    materials = {m["id"]: m for m in review.get("materials") or []}
    for cid in (review.get("final") or {}).get("citations") or []:
        if not isinstance(cid, str) or not re.fullmatch(r"r[1-9][0-9]*", cid):
            continue
        m = materials.get(cid)
        if not m:
            continue
        located = locate_citation(m, archive_dir)
        pages[f"evidence/{cid}.html"] = _evidence_page_html(
            review, m, located, review.get("review_id"))
    return pages


def _review_facts(review, archive_dir):
    """复核页的四项事实：优先用记录里的字段；旧记录只在能核对来源时重建。"""
    stored = review.get("evidence_facts")
    if isinstance(stored, dict):
        return stored, False
    rel = str((review.get("observation") or {}).get("path") or "")
    if not rel:
        for m in review.get("materials") or []:
            src = (m.get("source") or {}) if isinstance(m, dict) else {}
            file = str(src.get("file") or "")
            if file.endswith("observation.json"):
                rel = file
                break
    if not rel:
        return None, False
    target = archive_file(archive_dir, rel)
    if not target:
        return None, False
    obs = _load_json_file(target)
    if not isinstance(obs, dict):
        return None, False
    run_id = str((review.get("archive") or {}).get("run_id") or "")
    obs_run = obs.get("run")
    if run_id and obs_run not in (None, "") and str(obs_run) != run_id:
        return None, False
    return evidencefacts.facts_from_observation(obs), True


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
        interp = review.get("interpretation") or review_interpretation(final, materials.values())
        if interp:
            rows.append(f"<div class='kv'><b>对外说明：</b>{esc(interp)}</div>")
    else:
        rows.append("<div class='warn'><b>本次复核未完成：</b>"
                    + esc(str(review.get("failure_reason") or "未知原因"))
                    + "</div>")
    rows.append("<h2>来源核对</h2>")
    identity = review.get("identity") or {}
    rebuilt_identity = False
    if review.get("status") == "submitted" or not identity:
        identity = identity_for_archive(archive_dir, review) or {}
        rebuilt_identity = bool(identity)
    if identity:
        text = {"match": "匹配", "mismatch": "不匹配",
                "unverified": "未核对"}.get(str(identity.get("status")),
                                            str(identity.get("status") or "未记录"))
        if identity.get("method"):
            text += f"（方法：{identity['method']}）"
        rows.append(f"<p>{esc(text)}；比对字段：<code>"
                    + esc(json.dumps(identity.get("compared"), ensure_ascii=False))
                    + "</code></p>")
        if rebuilt_identity:
            rows.append("<p class='warn'>本页回看时核对复核记录、"
                        "当前归档与登记的观察来源。</p>")
    else:
        rows.append("<p class='warn'>无法重建来源核对：归档缺少身份字段。</p>")

    facts, rebuilt_facts = _review_facts(review, archive_dir)
    rows.append("<h2>证据事实</h2>")
    if not facts:
        rows.append("<p class='warn'>旧记录缺少证据事实字段，且无法从当前归档材料重建；"
                    "未改写原记录。</p>")
    else:
        if rebuilt_facts:
            rows.append("<p class='warn'>旧记录没有该字段，以下按当前归档材料临时重建；"
                        "未回写原记录。</p>")
        f_channel = facts.get("channel") or {}
        f_range = facts.get("range") or {}
        f_time = facts.get("time_relation") or {}
        f_app = facts.get("app_events") or {}
        rows.append("<table class='facts'><tr><th>事实</th><th>结论</th>"
                    "<th>来源</th></tr>")
        for name, item, extra in (
                ("采集通道", f_channel, ""),
                ("日志范围", f_range, ""),
                ("时间关系", f_time, ""),
                ("应用事件", f_app,
                 f"应用行数 {f_app.get('display') or '未记录'}；"
                 f"关联本次事件 {f_app.get('related_display') or '未记录'}")):
            if name == "应用事件":
                value = extra
            else:
                value = f"{item.get('text') or '未记录'}"
                if extra:
                    value += f"（{extra}）"
            rows.append(f"<tr><th>{esc(name)}</th><td>{esc(value)}</td>"
                        f"<td><code>{esc(str(item.get('source') or ''))}</code></td></tr>")
        rows.append("</table>")
        flag = review.get("review_flag")
        if not isinstance(flag, dict) and final:
            flag = evidencefacts.review_flag(final.get("claim"), facts)
        if final:
            original = facts.get("original") or {}
            original_text = str(original.get("text") or "").strip()
            original_kind = str(original.get("kind") or "未记录")
            flag = flag if isinstance(flag, dict) else {}
            flag_text = flag.get("flag") or ""
            rows.append("<h2>原始观察与模型建议</h2>")
            rows.append("<table><tr><th>原始观察</th><th>模型建议</th>"
                        "<th>核对</th></tr>")
            rows.append(f"<tr><td>{esc(original_kind)}"
                        + (f"：{esc(original_text)}" if original_text else "")
                        + f"</td><td>{esc(str(final.get('claim') or ''))}"
                        f"</td><td>{esc(flag_text or '未发现直接冲突')}</td></tr>")
            rows.append("</table>")
            if flag_text:
                rows.append(f"<p class='warn'><b>{esc(flag_text)}</b>："
                            f"{esc(str(flag.get('reason') or ''))}；"
                            "原始观察不改写，原判词不变。</p>")
            else:
                rows.append("<p>未发现建议与已有事实的直接冲突；"
                            "仍以人工核对为准。</p>")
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
            if not isinstance(cid, str) or not re.fullmatch(r"r[1-9][0-9]*", cid):
                continue
            m = materials.get(cid)
            if not m:
                continue
            located = locate_citation(m, archive_dir)
            links = []
            if located.get("fields"):
                ev_rel = f"evidence/{cid}.html"
                links.append(f"<a href='{esc(ev_rel)}'>打开依据摘录</a>")
            source = m.get("source") or {}
            if source.get("file"):
                target = archive_file(archive_dir, source["file"])
                if target:
                    frag = f"#L{source['line']}" if source.get("line") else ""
                    links.append(f"<a href='{esc(_file_uri(target))}{frag}' "
                                 "target='_blank'>打开源文件</a>")
            first = (located.get("fields") or [{}])[0]
            excerpt = esc(str(first.get("excerpt") or "（无法定位）"))
            digest = ("源摘要一致" if located.get("status") == "ok"
                      else "定位/摘要异常：" + str(located.get("reason") or
                                                located.get("status")))
            rows.append(
                f"<div class='cite'><b>{esc(cid)} · {esc(m['type'])}</b><br>"
                f"{esc(m['text'])}<br>"
                f"<code>{excerpt}</code><br>"
                f"<span class='src'>{esc(digest)} · "
                + " · ".join(links) + "</span></div>")
    else:
        rows.append("<p>没有可展示的引用。</p>")
    missing = review.get("missing_materials") or []
    if missing:
        rows.append("<h2>材料缺项</h2><p>"
                    + "、".join(esc(str(x)) for x in missing)
                    + "：归档里没有记录这些字段，结论只覆盖已有材料。</p>")
    model = review.get("model") or {}
    base_id = model.get("base_identity") or {}  # noqa: F841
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
table.facts th{width:120px;background:#f9fafb}
.cite{border-left:3px solid #84adff;padding:6px 10px;margin:8px 0;
      background:#f9fafb;line-height:1.6}
.cite code{display:block;white-space:pre-wrap;word-break:break-all;
           font-size:12px;margin-top:4px}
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


def refresh_review_html(archive_dir, review_id) -> str:
    """从保存的 review.json 重建 review.html 与 evidence 页（旧记录也能看）。"""
    review_dir = _review_location(archive_dir, review_id)
    review_path = review_dir / "review.json"
    if not review_path.is_file():
        raise FileNotFoundError(f"复核记录不存在：{review_path}")
    if review_path.resolve() != review_path:
        raise ValueError("复核记录文件与当前归档不一致")
    review = load_json(review_path)
    if review.get("review_id") != review_id:
        raise ValueError("复核编号与记录目录不一致")
    pages = _build_evidence_pages(review, archive_dir, review_dir)
    catalog = {"ok": True, "materials": review.get("materials") or [],
               "question": review.get("question"),
               "choices": review.get("choices")}
    for rel, text in pages.items():
        target = review_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".ev-", dir=str(target.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
    html_text = render_review_html(review, catalog, review_dir, archive_dir)
    target = review_dir / "review.html"
    fd, tmp = tempfile.mkstemp(prefix=".html-", dir=str(review_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(html_text)
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return str(target)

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
        if not isinstance(data, dict) or data.get("review_id") != p.parent.name:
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
