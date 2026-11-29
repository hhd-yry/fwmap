"""诊断日志遮盖检查：要求 + 代码 + 正常日志 → 一条裁决。

这是第一个真正落到生产路径的能力。判断只看材料内容，不看案例名、目录名或
固定行号：
- 要求说某字段必须遮盖；
- 代码里找到写这个字段的日志调用；
- 调用是否经过一个只返回固定串的处理函数；
- 有同构建的正常日志时，用它的实际输出来印证。

四种结果：成立 / 已排除 / 疑似 / 未完成（含「未覆盖此检查」）。
"""
from __future__ import annotations

from . import verdict as V

LOG_SINKS = ("fprintf", "fputs", "fwrite", "syslog", "printf", "snprintf")

MUST_UNCOVERED = "未覆盖此检查：没有适用于该程序的要求"


def _find(lines: list[str], *needles: str) -> int | None:
    for i, line in enumerate(lines, 1):
        if all(n in line for n in needles):
            return i
    return None


def _func_body(lines: list[str], name: str) -> list[tuple[int, str]] | None:
    """返回函数体 [(行号, 文本)]；只有声明（以 ; 结尾）时返回 None。

    只认「行首是返回类型 + 名字 + (」这种定义/声明，避免把调用点
    `fprintf(..., redact_marker(m))` 误当实现；行尾注释也要先去掉。
    """
    import re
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


def _wrapped(line: str, field: str) -> str | None:
    """调用里是否形如 sink(..., NAME(x))；返回 NAME。"""
    import re
    m = re.search(r"(\w+)\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\)", line)
    return m.group(1) if m else None


def _returns_constant(body: list[tuple[int, str]]) -> tuple[bool, int | None]:
    """函数体里是否 `return "字面量";`。返回 (是否, 所在行号)。"""
    for lineno, line in body:
        s = line.strip()
        if s.startswith("return") and '"' in s:
            return True, lineno
    return False, None


def _returns_input(body: list[tuple[int, str]]) -> bool:
    import re
    for _lineno, line in body:
        s = line.strip()
        m = re.match(r"return\s+([A-Za-z_]\w*)\s*;", s)
        if m and m.group(1) not in ("NULL", "0"):
            return True
    return False


def _ev(eid: str, role: str, path: str, line: int, excerpt: str) -> dict:
    return {"id": eid, "role": role, "path": path, "line": line,
            "excerpt": (excerpt or "").strip()[:160]}


def judge(material: dict, requirement: dict | None) -> dict:
    """返回 {status, reason, evidence, gaps, decided_by}。"""
    code = list(material.get("code") or [])
    log = list(material.get("log") or [])
    paths = material.get("paths") or {}
    code_path = paths.get("code") or "code"
    log_path = paths.get("log") or "log"
    field = str((requirement or {}).get("field") or "")

    if not requirement:
        return {"status": V.UNFINISHED, "reason": MUST_UNCOVERED,
                "evidence": [], "gaps": ["适用于该程序的要求"],
                "decided_by": "rule（材料里没有可适用的要求）"}
    if not field:
        return {"status": V.UNFINISHED,
                "reason": "要求没有指明受约束的字段，无法比对。",
                "evidence": [], "gaps": ["要求中的字段名"],
                "decided_by": "rule（要求不完整）"}

    call = None
    for i, line in enumerate(code, 1):
        if any(s in line for s in LOG_SINKS) and field in line:
            call = i
            break
    if not call:
        return {"status": V.UNFINISHED,
                "reason": f"没有在代码里定位到写入 `{field}` 的日志调用。",
                "evidence": [], "gaps": [f"写入 `{field}` 的日志调用位置"],
                "decided_by": "rule（材料不足以定位）"}

    call_line = code[call - 1]
    logged = _find(log, f"{field}=") or _find(log, field)
    log_raw = False
    if logged:
        value = log[logged - 1].split(f"{field}=", 1)[-1].strip()
        log_raw = bool(value) and "redacted" not in value.lower()

    evidence = [_ev("E1", "support", code_path, call, call_line)]
    if logged:
        evidence.append(_ev("E2", "corroborate", log_path, logged, log[logged - 1]))
    gaps: list[str] = []
    if not logged:
        gaps.append("属于这个构建的正常运行日志")

    wrapper = _wrapped(call_line, field)
    if wrapper:
        body = _func_body(code, wrapper)
        if body is None:
            gaps.insert(0, f"`{wrapper}()` 的实现：它返回原文还是遮盖值")
            return {"status": V.SUSPECTED,
                    "reason": ("调用点把字段交给 `{}()` 再写日志，但材料里没有这个函数的实现，"
                               "无法确定最终写出去的是什么。").format(wrapper),
                    "evidence": evidence, "gaps": gaps,
                    "decided_by": "rule（调用方已定位，关键实现缺失）"}
        is_const, imp_line = _returns_constant(body)
        if is_const:
            evidence.append(_ev("E3", "counter", code_path, imp_line or call,
                                dict(body).get(imp_line or call, "")))
            if log_raw:
                return {"status": V.SUSPECTED,
                        "reason": (f"`{wrapper}()` 只返回固定串，但同构建日志里出现了原值；"
                                   "两处材料冲突，需要人工核对。"),
                        "evidence": evidence, "gaps": ["代码与运行日志为何不一致"],
                        "decided_by": "rule（材料互相冲突）"}
            return {"status": V.REFUTED,
                    "reason": (f"写入日志的字段在调用点被 `{wrapper}()` 包住，"
                               "而这个函数只返回固定串；正常日志里也是遮盖值。"),
                    "evidence": [dict(evidence[0], role="counter")] + evidence[1:],
                    "gaps": [],
                    "decided_by": "rule（调用点 + 被调函数返回值 + 正常日志）"}
        if _returns_input(body):
            if log_raw:
                return {"status": V.VULNERABLE,
                        "reason": (f"`{wrapper}()` 把入参原样返回，同构建正常日志里出现了完整字段值。"),
                        "evidence": evidence, "gaps": [],
                        "decided_by": "rule（调用点 + 返回值 + 正常日志）"}
            return {"status": V.SUSPECTED,
                    "reason": f"`{wrapper}()` 看起来原样返回，但没有同构建日志印证。",
                    "evidence": evidence, "gaps": gaps,
                    "decided_by": "rule（缺运行日志）"}
        return {"status": V.SUSPECTED,
                "reason": f"`{wrapper}()` 的实现看不出返回原文还是固定串。",
                "evidence": evidence, "gaps": [f"`{wrapper}()` 的返回值"], 
                "decided_by": "rule（实现语义不明）"}

    # 没有包装函数：字段直接进日志
    if log_raw:
        return {"status": V.VULNERABLE,
                "reason": "写入日志的实参就是字段本身，调用点没有替换；"
                          "同构建正常日志里出现了完整字段值。",
                "evidence": evidence, "gaps": [],
                "decided_by": "rule（调用行 + 正常日志）"}
    if logged:
        return {"status": V.SUSPECTED,
                "reason": "调用点没有替换，但日志里是遮盖值；两处材料冲突，需要人工核对。",
                "evidence": evidence, "gaps": ["代码与运行日志为何不一致"],
                "decided_by": "rule（材料互相冲突）"}
    return {"status": V.SUSPECTED,
            "reason": "调用点把字段直接写进日志，但没有同构建日志确认实际输出。",
            "evidence": evidence, "gaps": gaps,
            "decided_by": "rule（缺运行日志）"}
