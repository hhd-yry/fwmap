"""把一次运行的判词转成逐项裁决（`verdicts.json`）。

规则判词（CONFIRMED / REFUTED / REVIEW / UNPROVEN）不直接当结论用：
- 模型指出「没有检查」且给了依据行 → **疑似**（静态证据，未动态验证）；
- 模型指出「有检查」且规则核对过 → **已排除**；
- 模型说不清、或没给可用回答 → **未完成研判**。

「成立」留给材料能共同证实的情形（例如自建案例 A）；单凭一条静态链不下这个结论。
"""
from __future__ import annotations

from . import verdict as V

CLAIM_CI = "`{src}{param}` 的值未经转义进入 `{sink}`"
CLAIM_BOF = "`{src}{param}` 的值未经长度检查写入 `{sink}`"
CLAIM_ANY = "`{src}{param}` 的值进入 `{sink}`"

GAP_STATIC = "没有运行验证，不能确认能否被利用"
GAP_CONTEXT = "没有核对这条路径在设备上的调用约束（是否需要登录、是否可达）"


def _param(c: dict) -> str:
    p = c.get("source_param")
    return f"({p})" if p else ""


def _claim(c: dict) -> str:
    src = c.get("source_api") or "?"
    param = _param(c)
    sink = c.get("sink") or "?"
    cat = c.get("sink_category")
    if cat == "ci":
        return CLAIM_CI.format(src=src, param=param, sink=sink)
    if cat in ("bof", "fmt"):
        return CLAIM_BOF.format(src=src, param=param, sink=sink)
    return CLAIM_ANY.format(src=src, param=param, sink=sink)


def _one(idx: int, binary: str, row: dict) -> dict:
    c = row.get("chain") or {}
    j = row.get("judge") or {}
    ev = row.get("evidence") or {}
    internal = j.get("verdict")
    check = str(ev.get("check") or "").strip()
    loc = {
        "path": binary or "（未记录）",
        "function": c.get("function") or "",
        "addr": c.get("address") or "",
    }
    if isinstance(ev.get("check_idx"), int) and ev["check_idx"] >= 0:
        loc["stmt"] = ev["check_idx"]

    evidence = []
    if check:
        evidence.append({
            "id": "E1",
            "role": "support" if internal == "CONFIRMED" else "counter",
            "path": "report.html",
            "anchor": f"agent-{idx}",
            "excerpt": check[:160],
        })

    if internal == "CONFIRMED":
        status = V.SUSPECTED
        reason = j.get("reason") or "模型未见检查，规则按输入类别放行"
        gaps = [GAP_STATIC, GAP_CONTEXT]
        action = "可交维护者核对；要确认可利用性需要动态验证。"
        by = "model+rule（模型指出未见检查并给出行，规则按输入类别放行）"
    elif internal == "REFUTED":
        status = V.REFUTED
        reason = j.get("reason") or "模型指出了检查，规则核对后排除"
        gaps = []
        action = "无需处理；保留编号，日后可重新打开。"
        by = "model+rule（模型指出检查行，规则核对）"
    elif internal == "REVIEW":
        status = V.SUSPECTED
        reason = j.get("reason") or "模型判断不了，需要人工"
        gaps = [reason]
        action = "需要人工核对这条链的上下文。"
        by = "model（判词为需人工）+ rule"
    else:
        status = V.UNFINISHED
        reason = j.get("reason") or "没有拿到可用判词"
        gaps = [reason]
        action = "需要补齐材料（模型判词或依据行）。"
        by = "流程（没有可用判词）"

    return {
        "id": f"R{idx}",
        "claim": _claim(c),
        "status": status,
        "reason": reason,
        "location": loc,
        "evidence": evidence,
        "gaps": gaps,
        "coverage": (f"只覆盖 `{c.get('function') or '?'}` 里的这一条链；"
                     "同函数的其它链、其它程序没有一起判定。"),
        "action": action,
        "decided_by": by,
        "_internal": internal,
    }


def from_report(rep: dict) -> list[dict]:
    """按 binaries[].agent_rows 的顺序生成裁决，编号与详情页的 #agent-N 对齐。"""
    out: list[dict] = []
    for b in rep.get("binaries") or []:
        for row in b.get("agent_rows") or []:
            out.append(_one(len(out) + 1, str(b.get("path") or ""), row))
    if not out:
        for row in rep.get("agent_rows") or []:
            out.append(_one(len(out) + 1, "", row))
    return out


def counts(vs: list[dict]) -> dict:
    c = {V.VULNERABLE: 0, V.SUSPECTED: 0, V.REFUTED: 0, V.UNFINISHED: 0}
    for v in vs:
        if v.get("status") in c:
            c[v["status"]] += 1
    return c
