"""诊断日志遮盖检查：要求 + 代码 + 正常日志 → 一条裁决。

判断只看材料内容，不看案例名、目录名或固定行号：
- 要求必须明确写「该字段必须遮盖」，并登记本次正常观察用的标记值（probe）；
- 代码里找到写这个字段的日志调用；
- 调用如果经过一层处理函数，要看**所有返回分支**，不能见一个固定串就当成
  整条路径都遮盖；
- 有同构建正常日志时，用登记值逐字比对：等于登记值才算「原值」，`***`、
  `[redacted]` 之类按约定算遮盖，其它内容一律算「未确认」，不硬判。

四种结果：成立 / 已排除 / 疑似 / 未完成（含「未覆盖此检查」）。

证据里的日志值一律替换成「本次观察登记值」或长度占位，不把真实字段值复制进
可分享的报告。
"""
from __future__ import annotations

import re

from . import verdict as V

LOG_SINKS = ("fprintf", "fputs", "fwrite", "syslog", "vsyslog", "printf", "vprintf",
             "snprintf", "dprintf")
MUST_VALUES = ("redact", "mask", "hide", "suppress")

MUST_UNCOVERED = "未覆盖此检查：没有适用于该程序的要求"

# 明确的掩码写法。`***`、`[redacted]`、`<hidden>` 这类才是「遮盖值」；
# 其它非空内容默认只是「一个值」，不能据此认定是原值。
_MASK_WORDS = ("redacted", "redact", "masked", "mask", "hidden", "hide",
               "removed", "filtered", "suppressed", "omitted", "not shown")


def _masked(value: str) -> bool:
    v = str(value or "").strip().strip('"\'')
    if not v:
        return False
    low = v.lower()
    if len(v) >= 3 and set(v) <= set("*#xX.-"):
        return True
    if low in _MASK_WORDS:
        return True
    if re.fullmatch(r"[\[\(<{].*[\]\)>}]", v):
        inner = low[1:-1].strip()
        return inner in _MASK_WORDS or any(w in inner for w in _MASK_WORDS)
    return False


def _find(lines: list[str], *needles: str) -> int | None:
    for i, line in enumerate(lines, 1):
        if all(n in line for n in needles):
            return i
    return None


def _func_body(lines: list[str], name: str) -> list[tuple[int, str]] | None:
    """返回函数体 [(行号, 文本)]；只有声明（以 ; 结尾）时返回 None。"""
    pat = re.compile(r"^\s*(?:[A-Za-z_]\w*[\s\*]+)+" + re.escape(name) + r"\s*\(")
    for i, line in enumerate(lines):
        if not pat.match(line):
            continue
        sig = re.sub(r"/\*.*?\*/", "", line).strip()
        if sig.endswith(";"):
            return None                      # 声明，没有实现
        j = i + 1
        while j < len(lines) and lines[j].strip() != "{":
            j += 1
        if j >= len(lines):
            continue
        body = []
        for k in range(j + 1, len(lines)):
            if lines[k].strip() == "}":
                return body
            body.append((k + 1, lines[k]))
    return None


def _call_line(code: list[str], field: str, param: str) -> tuple[int, str] | None:
    """定位写这个字段的日志调用行。"""
    for i, line in enumerate(code, 1):
        if not any(f"{s}(" in line or f"{s} (" in line for s in LOG_SINKS):
            continue
        if param:
            if re.search(rf"\b{re.escape(param)}\b", line):
                return i, line
        elif field in line:
            return i, line
    return None


def _wrapped(line: str, param: str) -> str | None:
    """调用里是否形如 sink(..., NAME(param))；返回 NAME。

    要求没写 param 时退回到「一个标识符被另一个函数包住」的形态；这只是
    启发式，判词里会写清依据。
    """
    if param:
        pat = r"(\w+)\s*\(\s*" + re.escape(param) + r"\s*\)\s*\)"
    else:
        pat = r"(\w+)\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\)"
    m = re.search(pat, line)
    if not m:
        return None
    name = m.group(1)
    return None if name in LOG_SINKS else name


def _returns(body: list[tuple[int, str]]) -> dict:
    """把函数体里所有 return 分类：遮盖串 / 非遮盖串 / 入参 / 其它。

    一行里可能有多个 return（`if (cond) return "***"; return m;`），所以按
    语句扫，不能只看行首——只看行首会把分支里的遮盖串漏掉，进而把「混合分支」
    误判成「原样返回」。
    """
    out = {"lines": [], "mask": [], "literal": [], "ident": [], "other": []}
    for lineno, line in body:
        for m in re.finditer(r"\breturn\b\s*([^;]*);", line):
            expr = m.group(1).strip()
            out["lines"].append((lineno, m.group(0).strip()))
            lit = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', expr)
            if lit:
                val = lit.group(1)
                (out["mask"] if _masked(val) else out["literal"]).append(
                    (lineno, m.group(0).strip(), val))
            elif re.fullmatch(r"[A-Za-z_]\w*", expr):
                out["ident"].append((lineno, m.group(0).strip(), expr))
            else:
                out["other"].append((lineno, m.group(0).strip(), expr))
    return out


def _log_value(log: list[str], field: str) -> tuple[int, str, str] | None:
    """在正常日志里找 `field=值` / `field: 值`。返回 (行号, 原始行, 值)。"""
    pat = re.compile(rf"(?<![\w]){re.escape(field)}\s*[=:]\s*(?P<v>.+?)\s*$")
    for i, line in enumerate(log, 1):
        m = pat.search(line)
        if m:
            return i, line, m.group("v").strip().strip('"\'')
    return None


def _ev(eid: str, role: str, path: str, line: int, excerpt: str) -> dict:
    return {"id": eid, "role": role, "path": path, "line": line,
            "excerpt": (excerpt or "").strip()[:160]}


def _log_excerpt(line: str, field: str, kind: str, value: str) -> str:
    """日志摘录：值一律替换，避免把真实字段值复制进报告。"""
    safe = ""
    if kind == "masked":
        safe = value
    elif kind == "raw_verified":
        safe = "〈本次观察登记值〉"
    elif value:
        safe = f"〈值已隐去，{len(value)} 字符〉"
    else:
        safe = "〈空值〉"
    pat = re.compile(rf"(?<![\w])({re.escape(field)}\s*[=:]\s*)\S.*$")
    return pat.sub(lambda m: m.group(1) + safe, line.strip())


def _requirement_ok(requirement: dict | None) -> tuple[str, str, str]:
    """返回 (字段名, 不合格原因, 缺的东西)；合格时后两项为空。"""
    if not requirement:
        return "", MUST_UNCOVERED, "适用于该程序的要求"
    field = str(requirement.get("field") or "").strip()
    if not field:
        return "", "要求没有指明受约束的字段，无法比对。", "要求中的字段名"
    must = str(requirement.get("must") or "").strip().lower()
    if not must:
        return field, "要求没有写明必须遮盖（缺少 must 字段）。", \
            "要求中的 must（必须遮盖）"
    if must not in MUST_VALUES:
        return field, f"这条要求不是遮盖类（must={must}），本检查不适用。", \
            "写明遮盖类（must=redact）的要求"
    return field, "", ""


def judge(material: dict, requirement: dict | None) -> dict:
    """返回 {status, reason, evidence, gaps, decided_by}。"""
    code = list(material.get("code") or [])
    log = list(material.get("log") or [])
    paths = material.get("paths") or {}
    code_path = paths.get("code") or "code"
    log_path = paths.get("log") or "log"
    req_path = paths.get("requirement") or "requirement"
    component = str(material.get("component") or "该程序")

    field, why, gap = _requirement_ok(requirement)
    if why:
        return {"status": V.UNFINISHED, "reason": why,
                "evidence": [], "gaps": [gap],
                "decided_by": "rule（材料里的要求不可用）"}

    requirement = requirement or {}
    must = str(requirement.get("must") or "redact")
    param = str(requirement.get("param") or "").strip()
    probe = str(requirement.get("probe") or "").strip()
    rid = str(requirement.get("id") or "")

    call = _call_line(code, field, param)
    if not call:
        return {"status": V.UNFINISHED,
                "reason": f"没有在代码里定位到写入 `{field}` 的日志调用。",
                "evidence": [], "gaps": [f"写入 `{field}` 的日志调用位置"],
                "decided_by": "rule（材料不足以定位）"}

    call_idx, call_text = call
    logged = _log_value(log, field)
    state = {"kind": "missing", "line": 0, "value": "", "text": ""}
    if logged:
        line_no, raw_line, value = logged
        if _masked(value):
            kind = "masked"
        elif probe and value == probe:
            kind = "raw_verified"
        elif value:
            kind = "unverified_value"
        else:
            kind = "empty"
        state = {"kind": kind, "line": line_no, "value": value, "text": raw_line}

    requirement_ev = _ev("E0", "requirement", req_path, 1,
                         f"要求 {rid or ''}：`{field}` 必须遮盖（must={must}）".strip())
    evidence = [requirement_ev, _ev("E1", "support", code_path, call_idx, call_text)]
    gaps: list[str] = []
    if not logged:
        gaps.append("属于这个构建的正常运行日志")
    elif state["kind"] == "unverified_value" and probe:
        gaps.append("日志里的值不是本次观察登记的标记值，未用于印证")
    elif state["kind"] == "unverified_value" and not probe:
        gaps.append("要求里登记的观察标记值（probe）：没有它，无法确认日志里的值就是原值")
    if state["kind"] == "masked":
        evidence.append(_ev("E2", "counter", log_path, state["line"],
                            _log_excerpt(state["text"], field, "masked", state["value"])))
    elif state["kind"] in ("raw_verified", "unverified_value", "empty"):
        role = "corroborate" if state["kind"] == "raw_verified" else "support"
        evidence.append(_ev("E2", role, log_path, state["line"],
                            _log_excerpt(state["text"], field, state["kind"],
                                         state["value"])))

    wrapper = _wrapped(call_text, param)
    if wrapper:
        body = _func_body(code, wrapper)
        if body is None:
            gaps.insert(0, f"`{wrapper}()` 的实现：它返回原文还是遮盖值")
            return {"status": V.SUSPECTED,
                    "reason": (f"调用点把 `{field}` 交给 `{wrapper}()` 再写日志，"
                               "但材料里没有这个函数的实现，无法确定最终写出去的是什么。"),
                    "evidence": evidence, "gaps": gaps,
                    "decided_by": "rule（调用方已定位，关键实现缺失）"}
        ret = _returns(body)
        if not ret["lines"]:
            gaps.insert(0, f"`{wrapper}()` 的返回语句")
            return {"status": V.SUSPECTED,
                    "reason": f"`{wrapper}()` 的实现里看不到 return，无法判断返回值。",
                    "evidence": evidence, "gaps": gaps,
                    "decided_by": "rule（实现语义不明）"}

        all_mask = bool(ret["mask"]) and not (ret["literal"] or ret["ident"] or ret["other"])
        all_input = bool(ret["ident"]) and not (ret["mask"] or ret["literal"] or ret["other"]) \
            and all(v not in ("NULL", "0") for _l, _s, v in ret["ident"])

        if all_mask:
            line_no, text = ret["mask"][0][:2]
            evidence[1] = dict(evidence[1], role="counter")
            evidence.append(_ev("E3", "counter", code_path, line_no, text))
            if state["kind"] == "raw_verified":
                return {"status": V.SUSPECTED,
                        "reason": (f"`{wrapper}()` 的每个返回分支都是遮盖串，"
                                   "但同构建日志里出现了本次观察登记的标记值；"
                                   "两处材料冲突，需要人工核对。"),
                        "evidence": evidence, "gaps": ["代码与运行日志为何不一致"],
                        "decided_by": "rule（材料互相冲突）"}
            if state["kind"] == "masked":
                return {"status": V.REFUTED,
                        "reason": (f"写入日志的字段被 `{wrapper}()` 包住，该函数的每个"
                                   "返回分支都返回遮盖串；正常日志里也是遮盖值。"),
                        "evidence": evidence, "gaps": [],
                        "decided_by": "rule（调用点 + 全部分支的返回值 + 正常日志）"}
            if state["kind"] == "missing":
                return {"status": V.REFUTED,
                        "reason": (f"写入日志的字段被 `{wrapper}()` 包住，该函数的每个"
                                   "返回分支都返回遮盖串；本次没有同构建日志，"
                                   "以上依据代码，未用运行输出印证。"),
                        "evidence": evidence, "gaps": gaps,
                        "decided_by": "rule（调用点 + 全部分支的返回值；缺运行日志）"}
            return {"status": V.REFUTED,
                    "reason": (f"写入日志的字段被 `{wrapper}()` 包住，该函数的每个返回"
                               "分支都返回遮盖串；日志里的内容不是本次观察登记的标记值，"
                               "未用于印证。"),
                    "evidence": evidence, "gaps": gaps,
                    "decided_by": "rule（调用点 + 全部分支的返回值）"}

        if all_input:
            line_no, text = ret["ident"][0][:2]
            evidence.append(_ev("E3", "support", code_path, line_no, text))
            if state["kind"] == "raw_verified":
                return {"status": V.VULNERABLE,
                        "reason": (f"`{wrapper}()` 把入参原样返回；同构建正常日志里"
                                   "出现了本次观察登记的标记值。"),
                        "evidence": evidence, "gaps": [],
                        "decided_by": "rule（调用点 + 返回值 + 正常日志）"}
            return {"status": V.SUSPECTED,
                    "reason": (f"`{wrapper}()` 看起来原样返回，但没有同构建日志里的"
                               "登记标记值印证。"),
                    "evidence": evidence, "gaps": gaps,
                    "decided_by": "rule（缺运行日志）"}

        # 分支混合，或返回值语义无法归类
        if ret["mask"]:
            evidence.append(_ev("E3", "counter", code_path, ret["mask"][0][0],
                                ret["mask"][0][1]))
        if ret["ident"]:
            evidence.append(_ev("E4", "support", code_path, ret["ident"][0][0],
                                ret["ident"][0][1]))
        branch_gap = f"`{wrapper}()` 有多个返回分支，材料只覆盖了其中一部分"
        if branch_gap not in gaps:
            gaps.append(branch_gap)
        if state["kind"] == "raw_verified":
            return {"status": V.VULNERABLE,
                    "reason": (f"`{wrapper}()` 的返回分支里既有遮盖串也有原样返回；"
                               "同构建日志里出现了本次观察登记的标记值，"
                               "说明这次走的是原样返回的分支。"),
                    "evidence": evidence, "gaps": gaps,
                    "decided_by": "rule（调用点 + 分支 + 正常日志）"}
        return {"status": V.SUSPECTED,
                "reason": (f"`{wrapper}()` 的返回分支里既有遮盖串也有原样返回；"
                           "本次没有能证明走了哪条分支的运行材料。"),
                "evidence": evidence, "gaps": gaps,
                "decided_by": "rule（分支未覆盖）"}

    # 没有包装函数：字段直接进日志
    if state["kind"] == "raw_verified":
        return {"status": V.VULNERABLE,
                "reason": (f"写入日志的实参就是 `{field}` 本身，调用点没有替换；"
                           "同构建正常日志里出现了本次观察登记的标记值。"),
                "evidence": evidence, "gaps": [],
                "decided_by": "rule（调用行 + 正常日志）"}
    if state["kind"] == "masked":
        return {"status": V.SUSPECTED,
                "reason": ("调用点没有替换，但日志里是遮盖值；两处材料冲突，需要人工核对。"),
                "evidence": evidence, "gaps": ["代码与运行日志为何不一致"],
                "decided_by": "rule（材料互相冲突）"}
    if state["kind"] == "missing":
        return {"status": V.SUSPECTED,
                "reason": ("调用点把字段直接写进日志，但没有同构建日志里的登记标记值确认"
                           "实际输出。"),
                "evidence": evidence, "gaps": gaps,
                "decided_by": "rule（缺运行日志）"}
    return {"status": V.SUSPECTED,
            "reason": ("日志里出现了非遮盖内容，但要求没有登记本次观察用的标记值，"
                       "无法确认它就是该字段的原值。"),
            "evidence": evidence, "gaps": gaps,
            "decided_by": "rule（缺观察标记值）"}
