"""只读模型身份：把一份历史记录里的配置、实际加载与身份依据分开解释。

来源只有两处：
- `run.json.llm`：普通复核的配置基座与实际加载基座；
- `reviews/*/review.json`：日志专项复核记录的实际基座、适配器与身份摘要。

这里只解释已有字段，不读取当前设置、不加载权重、不改写归档。
缺失写“未记录”，字段异常写“无法核对”，只有记录里出现过的证据才写“已确认”。
"""

from __future__ import annotations

import json
import re
import stat
import unicodedata
from pathlib import Path

SCHEMA = 1
LEDGER_DOC = "docs/模型台账-2026-12-13.md"
_MAX_JSON_BYTES = 16 * 1024 * 1024

# 沿用 docs/模型台账-2026-12-13.md；不按路径里含哪一轮判断任务。
LEDGER = {
    "base": {
        "name": "Qwen2.5-Coder-7B-Instruct",
        "config_sha256": "c0242402ad6a13b331ea320feea8c7e3776ffb7a4eff0757b9cd667e116d9a28",
        "weight_sha256": None,
        "tasks": "普通复核；日志专项复核的基座",
        "status": "产品默认",
    },
    "r5": {
        "name": "R5 适配器（qwen7b-round5-20261209/training/adapter-r5）",
        "weight_sha256": "5ba5bb8e5c13148e4a5ce6023aad887244bce930cbd10bb5aabb5b8c50086aeb",
        "tasks": "系统日志观察的专项复核（最多读 3 条材料）",
        "status": "产品使用（专项复核默认）",
    },
    "r9": {
        "name": "R9 适配器（fwmap-qwen-r9/candidate）",
        "weight_sha256": "4c7f47a366d57d64f57ea652b5181eb315f5765d8f657add5e8911e63dd0ece6",
        "tasks": "归档选读 / 证据不足处理；另一任务",
        "status": "候选（实验使用，不接产品默认）",
    },
}

_PLACEHOLDERS = {"(未知)", "(未记录)"}
_SIZE_RE = re.compile(r"(?<!\d)(\d+(?:\.\d+)?)\s*[bB]\b")


def _display(value) -> str:
    """展示用文本：去掉控制字符，保留路径原样。"""
    text = "".join(c for c in str(value)
                   if not unicodedata.category(c).startswith("C"))
    return text[:240] + ("…" if len(text) > 240 else "")


def _basename(value: str) -> str:
    return value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _same_scale(left: str, right: str) -> bool:
    a, b = _SIZE_RE.search(_basename(left)), _SIZE_RE.search(_basename(right))
    return bool(a and b and a.group(1) == b.group(1))


def _read_json(path: Path, limit: int = _MAX_JSON_BYTES):
    try:
        info = path.lstat()
        if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None


def _field(container, key):
    """读取一个字段，区分未记录、空白、占位符、类型异常与已记录。"""
    if not isinstance(container, dict) or key not in container:
        return {"state": "missing", "display": "未记录", "raw": None}
    value = container.get(key)
    if value is None:
        return {"state": "missing", "display": "未记录", "raw": None}
    if not isinstance(value, str):
        return {"state": "invalid", "display": "无法核对（字段类型不是字符串）",
                "raw": None}
    text = value.strip()
    if not text:
        if value:
            return {"state": "blank", "display": "未记录（字段为空白）", "raw": None}
        return {"state": "missing", "display": "未记录", "raw": None}
    if text in _PLACEHOLDERS:
        return {"state": "placeholder", "display": "未记录（占位符不当作名称）",
                "raw": None}
    return {"state": "recorded", "display": _display(text), "raw": text}


def _invalid(display: str):
    return {"state": "invalid", "display": display, "raw": None}


def _ledger_base_name(value: str) -> bool:
    return _basename(value).casefold() == LEDGER["base"]["name"].casefold()


def _normal_ledger(cfg, loaded, llm_state):
    if llm_state == "invalid":
        return _invalid("无法核对（llm 字段结构异常）")
    cfg_ok, loaded_ok = cfg["state"] == "recorded", loaded["state"] == "recorded"
    cfg_base = cfg_ok and _ledger_base_name(cfg["raw"])
    loaded_base = loaded_ok and _ledger_base_name(loaded["raw"])
    if cfg_base and loaded_base:
        text = ("配置基座与实际基座名称均与台账 Qwen2.5-Coder-7B-Instruct 一致；"
                "配置文件摘要未记录（无法核对）；基座权重摘要未登记（未核实）")
    elif cfg_base and loaded_ok:
        text = ("配置基座名称与台账一致；实际加载模型未在台账登记（无法核对）；"
                "基座权重摘要未登记（未核实）")
    elif loaded_base and cfg_ok:
        text = ("实际基座名称与台账一致；配置基座未在台账登记（无法核对）；"
                "基座权重摘要未登记（未核实）")
    elif loaded_base:
        text = ("实际基座名称与台账一致；配置未记录；"
                "基座权重摘要未登记（未核实）")
    elif cfg_ok or loaded_ok:
        text = "模型名称未在台账登记（无法核对）；基座权重摘要未登记（未核实）"
    else:
        text = "未记录（没有可核对的模型名称）；基座权重摘要未登记（未核实）"
    return {"state": "recorded" if (cfg_ok or loaded_ok) else "missing",
            "display": text}


def _normal_compare(cfg, loaded, llm_state):
    """返回（加载结果、差异原因、身份结论、附注）。"""
    notes = []
    if llm_state == "invalid":
        return (_invalid("无法核对（llm 字段结构异常）"),
                _invalid("无法比较（llm 字段结构异常）"), "无法核对",
                ["llm 字段无法核对（应为对象，实际不是对象）；其他可读信息仍可查看。"])
    cfg_state, loaded_state = cfg["state"], loaded["state"]
    cfg_ok, loaded_ok = cfg_state == "recorded", loaded_state == "recorded"
    if cfg_ok and loaded_ok:
        if cfg["raw"] == loaded["raw"]:
            return ({"state": "recorded",
                     "display": "实际加载已记录；配置与实际路径相同"},
                    {"state": "recorded",
                     "display": "未记录（配置与实际相同）；名称一致不等于权重已核验"
                                "（基座权重摘要未登记）"},
                    "名称一致；权重未核实",
                    ["名称一致不等于权重已核验。"])
        if _basename(cfg["raw"]).casefold() == _basename(loaded["raw"]).casefold():
            return ({"state": "recorded",
                     "display": "实际加载已记录；配置与实际路径不同"},
                    {"state": "recorded",
                     "display": "记录路径不同；权重是否一致无法核对（未登记权重摘要）"},
                    "记录路径不同；权重是否一致无法核对",
                    ["记录路径不同，权重是否一致无法核对。"])
        diff = "未记录（记录未给出原因，不推断）"
        if _same_scale(cfg["raw"], loaded["raw"]):
            diff += "；参数规模相同也不能合并为同一身份"
            notes.append("参数规模相同也不能合并为同一身份。")
        notes.append("配置与实际不同，记录未给出原因；不推断，需查运行日志。")
        return ({"state": "recorded", "display": "实际加载已记录；配置与实际不同"},
                {"state": "recorded", "display": diff},
                "配置与实际不同", notes)
    if cfg_ok and not loaded_ok:
        if loaded_state == "blank":
            msg = "加载未记录（字段为空白）"
            reason = "实际加载字段为空白，不当作可用名称"
        elif loaded_state == "placeholder":
            msg = "加载未记录（占位符不当作名称）"
            reason = "实际加载是占位符，不当作可用名称"
        elif loaded_state == "invalid":
            msg = "实际加载无法核对（字段类型不是字符串）"
            reason = "实际加载字段无效，无法比较"
        else:
            msg = "加载未记录（配置路径不等于已加载）"
            reason = "实际加载未记录，无法比较"
        return ({"state": "invalid" if loaded_state == "invalid" else "missing",
                 "display": msg},
                {"state": loaded_state, "display": reason},
                "加载未记录" if loaded_state in ("missing", "blank", "placeholder")
                else "加载无法核对", notes)
    if loaded_ok and not cfg_ok:
        if cfg_state == "blank":
            msg, reason = "配置未记录（字段为空白）", "配置字段为空白，无法比较"
        elif cfg_state == "placeholder":
            msg, reason = "配置未记录（占位符不当作名称）", "配置是占位符，无法比较"
        elif cfg_state == "invalid":
            msg, reason = "配置无法核对（字段类型不是字符串）", "配置字段无效，无法比较"
        else:
            msg, reason = "配置未记录", "配置未记录，无法比较"
        return ({"state": "recorded", "display": f"实际加载已记录；{msg}"},
                {"state": cfg_state, "display": reason}, "仅实际加载", notes)
    if not cfg_ok and not loaded_ok:
        if cfg_state == "invalid" or loaded_state == "invalid":
            return (_invalid("无法核对（配置与实际加载字段均无效）"),
                    _invalid("无法比较（配置与实际加载字段无效）"), "无法核对", notes)
        return ({"state": "missing", "display": "未记录（配置与实际加载均未记录）"},
                {"state": "missing", "display": "未记录（没有可比较的字段）"},
                "未记录", notes)
    # 已记录 + 另一字段异常（例如配置有效、加载为布尔值）
    states = {cfg_state, loaded_state}
    if "invalid" in states:
        return (_invalid("无法核对（配置或实际加载字段类型异常）"),
                _invalid("无法比较（字段类型异常）"), "无法核对", notes)
    return (_invalid("无法核对（配置与实际加载无法对照）"),
            _invalid("无法比较"), "无法核对", notes)


def normal_identity(run) -> dict:
    """普通复核：解释 run.json.llm 的配置基座、实际基座与加载结果。"""
    run = run if isinstance(run, dict) else {}
    present = "llm" in run
    llm = run.get("llm")
    if not present:
        llm_state, cfg, loaded, endpoint = "missing", _field(None, ""), _field(None, ""), _field(None, "")
        llm_state = "missing"
    elif not isinstance(llm, dict):
        llm_state = "invalid"
        reason = "无法核对（llm 字段结构异常：应为对象）"
        cfg = loaded = endpoint = _invalid(reason)
    else:
        llm_state = "recorded"
        cfg, loaded = _field(llm, "configured"), _field(llm, "loaded")
        endpoint = _field(llm, "endpoint")
        if not llm:
            llm_state = "empty"
    result, difference, identity, notes = _normal_compare(cfg, loaded, llm_state)
    if llm_state == "missing":
        notes.insert(0, "run.json 未记录 llm 字段；模型身份未记录。")
    elif llm_state == "empty":
        notes.insert(0, "llm 字段为空对象；配置与实际加载均未记录。")
    if cfg["state"] == "blank" or loaded["state"] == "blank":
        notes.append("空白字段不当作可用名称。")
    if cfg["state"] == "invalid" or loaded["state"] == "invalid":
        notes.append("字段类型异常时写“无法核对”，不当作已加载或未加载。")
    if llm_state == "invalid":
        version_source = "无法核对（llm 字段结构异常）"
    elif llm_state == "missing":
        version_source = "未记录（run.json 未登记 llm）"
    else:
        version_source = "run.json.llm（记录来源）；权重/版本提交未登记（未核实）"
    return {
        "schema": SCHEMA,
        "task": "普通复核",
        "source": "历史记录 run.json.llm（只读）",
        "llm_state": llm_state,
        "configured": cfg,
        "loaded": loaded,
        "endpoint": endpoint,
        "configured_adapter": {
            "state": "not_applicable",
            "display": "不适用（普通复核不使用适配器）", "raw": None},
        "loaded_adapter": {
            "state": "not_applicable",
            "display": "不适用（普通复核不使用适配器）", "raw": None},
        "request": {
            "state": "unrecorded",
            "display": "未记录（run.json 未单列请求加载字段）", "raw": None},
        "result": result,
        "difference": difference,
        "identity": identity,
        "version_source": version_source,
        "weights": "基座权重摘要未登记（未核实）",
        "ledger": _normal_ledger(cfg, loaded, llm_state),
        "notes": notes,
    }


def _status_text(value) -> str:
    return {"submitted": "已提交", "failed": "未完成"}.get(value, "未记录")


def _hash_eq(left, right) -> bool:
    return (isinstance(left, str) and isinstance(right, str)
            and bool(left.strip()) and left.strip().casefold() == right.strip().casefold())


def _special_ledger(adapter_sha, base_config_sha):
    """适配器与基座摘要对照台账；R9 与 R5 任务不同，不能互换。"""
    notes = []
    adapter = (adapter_sha or "").strip().casefold() if isinstance(adapter_sha, str) else ""
    if adapter and adapter == LEDGER["r5"]["weight_sha256"].casefold():
        tasks = "适配器权重摘要与台账 R5 一致；任务匹配：日志专项复核"
    elif adapter and adapter == LEDGER["r9"]["weight_sha256"].casefold():
        tasks = ("适配器权重摘要与台账 R9 一致；任务不匹配：R9 用于归档选读/证据不足处理，"
                 "不接日志专项复核")
    elif adapter:
        tasks = "适配器权重摘要未在台账登记（无法核对）"
    else:
        tasks = "适配器权重摘要未记录（无法核对）"
    base = (base_config_sha or "").strip().casefold() if isinstance(base_config_sha, str) else ""
    if base and base == LEDGER["base"]["config_sha256"].casefold():
        base_text = ("基座 config 摘要与台账一致；配置文件摘要只用于核对配置；"
                     "基座权重摘要未登记（未核实）")
    elif base:
        base_text = "基座 config 摘要与台账不一致（无法核对）；基座权重摘要未登记（未核实）"
    else:
        base_text = "基座 config 摘要未记录（无法核对）；基座权重摘要未登记（未核实）"
    return {"state": "recorded" if (adapter or base) else "missing",
            "tasks": tasks, "base": base_text,
            "display": tasks + "；" + base_text}


def _special_review(review: dict) -> dict:
    model = review.get("model")
    status = review.get("status")
    if not isinstance(model, dict):
        if model is None:
            state = "missing"
            reason = "未记录（模型身份为空）"
            base = adapter = _field(None, "")
            base_id = adapter_id = {}
        else:
            state = "invalid"
            reason = "无法核对（review.json.model 字段结构异常：应为对象）"
            base = adapter = _invalid(reason)
            base_id = adapter_id = {}
    elif not model:
        state = "missing"
        reason = "未记录（模型身份为空）"
        base, adapter = _field(model, "base"), _field(model, "adapter")
        base_id = adapter_id = {}
    else:
        state = "recorded"
        reason = ""
        base, adapter = _field(model, "base"), _field(model, "adapter")
        base_id = model.get("base_identity") if isinstance(model.get("base_identity"), dict) else {}
        adapter_id = (model.get("adapter_identity")
                      if isinstance(model.get("adapter_identity"), dict) else {})

    loaded_base_sha = model.get("loaded_base_config_sha256") if isinstance(model, dict) else None
    loaded_adapter_sha = (model.get("loaded_adapter_sha256")
                          if isinstance(model, dict) else None)
    model_dict = model if isinstance(model, dict) else {}
    base_ok = bool(base["state"] == "recorded" and base_id and base_id.get("exists") is True
                   and model_dict.get("base_identity_ok") is True
                   and _hash_eq(base_id.get("config_sha256"), loaded_base_sha))
    adapter_ok = bool(adapter["state"] == "recorded" and adapter_id
                      and _hash_eq(adapter_id.get("weight_sha256"), loaded_adapter_sha))
    checks = []
    if state == "invalid":
        result = _invalid(reason)
    elif base["state"] == "recorded":
        if model.get("base_identity_ok") is False:
            checks.append("基座身份核对未通过")
        elif base_ok:
            checks.append("基座 config 摘要与加载记录一致")
        elif base_id:
            checks.append("基座 config 摘要与加载记录不一致或缺失（无法核对）")
        else:
            checks.append("基座身份未记录（无法核对）")
    if state != "invalid" and adapter["state"] == "recorded":
        if adapter_ok:
            checks.append("适配器权重摘要与加载记录一致")
        elif adapter_id:
            checks.append("适配器权重摘要与加载记录不一致或缺失（无法核对）")
        else:
            checks.append("适配器身份未记录（无法核对）")
    if state == "invalid":
        pass
    elif not base["state"] == "recorded" and not adapter["state"] == "recorded":
        result = {"state": "missing", "display": "未记录（模型身份为空）"}
    elif (base["state"] == "recorded" and adapter["state"] == "recorded"
          and base_ok and adapter_ok and model.get("base_identity_ok") is True):
        result = {"state": "confirmed",
                  "display": "已确认加载（基座 config 与适配器权重摘要均与加载记录一致）"}
    elif model.get("base_identity_ok") is False:
        result = {"state": "failed", "display": "未通过（基座身份核对未通过）"}
    else:
        result = {"state": "unknown",
                  "display": "部分无法核对（" + "；".join(checks or ["缺少身份摘要"]) + "）"}

    failure = ""
    if status != "submitted" or review.get("failure_reason") or review.get("failure_stage"):
        fs = review.get("failure_stage") or "未记录"
        fr = review.get("failure_reason") or "未记录"
        failure = f"未完成（阶段：{fs}；原因：{fr}）"

    # 适配器登记的训练基座与实际基座是否一致；只作对照，不判断权重相同。
    train_base = adapter_id.get("base_model_name_or_path")
    if isinstance(train_base, str) and train_base.strip() and base["state"] == "recorded":
        same = _hash_eq(train_base.strip(), base["raw"])
        train_text = ("适配器登记的训练基座与实际基座一致" if same
                      else "适配器登记的训练基座与实际基座不同（无法核对）")
    else:
        train_text = "适配器训练基座未记录（无法比较）"
    if state == "invalid":
        difference = _invalid(reason)
    else:
        difference = {"state": "recorded",
                      "display": "未记录（review.json 未单列请求参数）；" + train_text}
    adapter_sha = loaded_adapter_sha or adapter_id.get("weight_sha256")
    ledger = _special_ledger(adapter_sha, loaded_base_sha or base_id.get("config_sha256"))
    notes = ["review.json.model 记录实际加载的基座/适配器与身份摘要，未单列请求参数。",
             "基座权重摘要未登记（未核实）；配置文件摘要只用于核对配置。"]
    if model_dict.get("base_identity_ok") is False:
        notes.append("基座身份核对标记为未通过。")
    return {
        "schema": SCHEMA,
        "task": "日志专项复核",
        "source": "历史记录 reviews/*/review.json（只读）",
        "review_id": str(review.get("review_id") or "未记录"),
        "created_at": str(review.get("created_at") or "未记录"),
        "status": str(status or "未记录"),
        "status_display": _status_text(status),
        "claim": (review.get("final") or {}).get("claim")
                 if isinstance(review.get("final"), dict) else None,
        "model_state": state,
        "configured": {"state": "unrecorded",
                       "display": "未记录（review.json 未单列请求参数）", "raw": None},
        "loaded": base,
        "configured_adapter": {"state": "unrecorded",
                               "display": "未记录（review.json 未单列请求参数）", "raw": None},
        "loaded_adapter": adapter,
        "request": {"state": "unrecorded",
                    "display": "未记录（review.json 未单列请求参数）", "raw": None},
        "result": result,
        "difference": difference,
        "failure": failure,
        "task_match": {"state": ledger["state"], "display": ledger["tasks"]},
        "ledger": ledger,
        "version_source": ("review.json.model（基座 config SHA-256、适配器权重 SHA-256）"
                           if state == "recorded" else "未记录"),
        "weights": ("基座权重摘要未登记（未核实）；适配器权重摘要："
                    + ("已记录" if loaded_adapter_sha or adapter_id.get("weight_sha256")
                       else "未记录（无法核对）")),
        "notes": notes,
    }


def read_reviews(folder) -> tuple[list[dict], list[str]]:
    """读取 reviews/*/review.json；只认目录名与 review_id 一致的记录。"""
    root = Path(folder) / "reviews"
    records, errors = [], []
    if not root.is_dir():
        return records, errors
    for path in sorted(root.glob("*/review.json")):
        data = _read_json(path)
        if not isinstance(data, dict):
            errors.append(path.parent.name + "：review.json 无法读取或不是对象")
            continue
        if data.get("review_id") != path.parent.name:
            errors.append(path.parent.name + "：review_id 与目录不一致")
            continue
        data["_path"] = str(path)
        records.append(data)
    records.sort(key=lambda r: str(r.get("created_at") or ""))
    return records, errors


def special_identity(folder) -> dict:
    """日志专项复核：读取同一次记录下全部 review.json 的模型身份。"""
    reviews, errors = read_reviews(folder)
    parsed = [_special_review(r) for r in reviews]
    return {
        "schema": SCHEMA,
        "task": "日志专项复核",
        "source": "历史记录 reviews/*/review.json（只读）",
        "count": len(parsed),
        "reviews": parsed,
        "errors": errors,
    }


def record_model_detail(folder) -> dict:
    """一份记录的只读模型身份（普通 + 专项），不修改任何文件。"""
    folder = Path(folder)
    raw = _read_json(folder / "run.json", 2 * 1024 * 1024)
    run_state = "ok" if isinstance(raw, dict) else ("invalid" if raw is not None else "missing")
    run = raw if isinstance(raw, dict) else {}
    normal = normal_identity(run)
    if run_state == "missing":
        normal["notes"].insert(0, "run.json 缺失或无法读取；普通任务模型身份未记录。")
    elif run_state == "invalid":
        normal["notes"].insert(0, "run.json 不是对象；普通任务模型身份无法核对。")
    return {
        "schema": SCHEMA,
        "folder": str(folder),
        "source": "历史记录（run.json、reviews/*/review.json）；只读，不读取当前设置，不加载模型",
        "run_state": run_state,
        "normal": normal,
        "special": special_identity(folder),
    }


def detail_text(detail: dict) -> str:
    """把 record_model_detail 的结果整理成界面可读的只读详文。"""
    detail = detail if isinstance(detail, dict) else {}
    normal = detail.get("normal") if isinstance(detail.get("normal"), dict) else {}
    special = detail.get("special") if isinstance(detail.get("special"), dict) else {}
    d = detail.get("folder")
    lines = [
        "数据来源：历史记录（run.json.llm、reviews/*/review.json），只读。",
        "不读取当前设置，不加载模型，不改写归档；缺失写“未记录”，异常写“无法核对”。",
    ]
    if d:
        lines.append("记录目录：" + Path(d).name)
    lines += [
        "",
        "【普通任务 · run.json.llm】",
        "任务：普通复核",
        "配置基座：" + normal.get("configured", {}).get("display", "未记录"),
        "实际基座：" + normal.get("loaded", {}).get("display", "未记录"),
        "配置适配器：" + normal.get("configured_adapter", {}).get("display", "不适用"),
        "实际适配器：" + normal.get("loaded_adapter", {}).get("display", "不适用"),
        "端点：" + normal.get("endpoint", {}).get("display", "未记录"),
        "请求加载：" + normal.get("request", {}).get("display", "未记录"),
        "加载结果：" + normal.get("result", {}).get("display", "未记录"),
        "差异原因：" + normal.get("difference", {}).get("display", "未记录"),
        "版本来源：" + str(normal.get("version_source") or "未记录"),
        "权重核对：" + str(normal.get("weights") or "未记录"),
        "台账核对：" + normal.get("ledger", {}).get("display", "未记录"),
    ]
    for note in normal.get("notes") or []:
        lines.append("说明：" + str(note))
    reviews = special.get("reviews") if isinstance(special.get("reviews"), list) else []
    errors = special.get("errors") if isinstance(special.get("errors"), list) else []
    lines += ["", "【专项任务 · reviews/*/review.json】",
              "数据来源：" + str(special.get("source") or "历史记录 reviews/*/review.json（只读）"),
              f"复核记录：{len(reviews)} 份"]
    if not reviews:
        lines.append("未记录（此归档没有可读取的专项复核记录）")
    for index, r in enumerate(reviews, 1):
        claim = r.get("claim")
        title = (f"── {index}. {r.get('review_id')} · {r.get('status_display')}"
                 + (f" · 结论：{claim}" if claim else "") + " ──")
        lines += [
            title,
            "任务：日志专项复核",
            "配置基座：" + r.get("configured", {}).get("display", "未记录"),
            "实际基座：" + r.get("loaded", {}).get("display", "未记录"),
            "配置适配器：" + r.get("configured_adapter", {}).get("display", "未记录"),
            "实际适配器：" + r.get("loaded_adapter", {}).get("display", "未记录"),
            "请求加载：" + r.get("request", {}).get("display", "未记录"),
            "加载结果：" + r.get("result", {}).get("display", "未记录"),
            "差异原因：" + r.get("difference", {}).get("display", "未记录"),
            "任务匹配：" + r.get("task_match", {}).get("display", "未记录"),
            "版本来源：" + str(r.get("version_source") or "未记录"),
            "权重核对：" + str(r.get("weights") or "未记录"),
            "台账核对：" + r.get("ledger", {}).get("base", "未记录"),
        ]
        if r.get("failure"):
            lines.append("失败/未完成：" + str(r["failure"]))
        for note in r.get("notes") or []:
            lines.append("说明：" + str(note))
    for error in errors:
        lines.append("无法读取的复核记录：" + str(error))
    lines += ["", "台账入口：docs/模型台账-2026-12-13.md（只读；可在「模型与设置」查看完整台账）"]
    return "\n".join(lines)


def ledger_text() -> str:
    """D4 只读台账：模型、任务、状态与摘要用途。"""
    base, r5, r9 = LEDGER["base"], LEDGER["r5"], LEDGER["r9"]
    return "\n".join([
        "数据来源：docs/模型台账-2026-12-13.md（只读；不读取当前设置或历史归档）",
        "产品默认：基座 + R5（日志专项复核）。R9 只作为不同任务的研究候选。",
        "",
        "【基座】" + base["name"],
        "任务：" + base["tasks"],
        "状态：" + base["status"],
        "配置文件摘要（SHA-256）：" + base["config_sha256"],
        "  用途：只用于核对配置文件，不能证明权重一致。",
        "基座权重摘要：未登记（未核实）",
        "",
        "【R5 适配器】" + r5["name"],
        "任务：" + r5["tasks"],
        "状态：" + r5["status"],
        "适配器权重摘要（SHA-256）：" + r5["weight_sha256"],
        "",
        "【R9 适配器】" + r9["name"],
        "任务：" + r9["tasks"],
        "状态：" + r9["status"],
        "适配器权重摘要（SHA-256）：" + r9["weight_sha256"],
        "",
        "任务不匹配说明：R5 只做“日志观察能否支撑结论”的专项复核；R9 面向归档材料的选读与引用，"
        "二者任务不同，不能直接互换，也不能因目录名含某个轮次就判断适用。",
        "实验记录：R6、R7、R8、R10、R11、R12 保留台账记录，未接入产品默认；"
        "R10 以 R9 为对照继续训练但未采用，R11/R12 为 R9 固定权重的实验记录。",
        "说明：模型管理页面保存或回退配置时，历史运行记录的身份不随当前设置改变。",
    ])


def ledger_summary() -> str:
    return ("台账：基座 + R5 为日志专项复核默认；R9 仅归档选读/证据不足处理候选，"
            "不接日志专项复核。基座权重摘要未登记（未核实）。")


def applicability_rows() -> list[tuple[str, str]]:
    return [
        ("普通复核", "普通复核模型（run.json.llm.configured → loaded）"),
        ("日志专项复核", "专项基座 + R5 适配器（reviews/*/review.json）"),
        ("归档选读候选", "R9；任务不同，不接日志专项复核，不自动切换"),
    ]
