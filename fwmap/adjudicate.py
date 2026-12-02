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

ACTIONS = {
    V.VULNERABLE: "可以交给该组件维护者处理；位置与证据都已定位。",
    V.REFUTED: "无需处理；保留编号，日后可重新打开。",
    V.SUSPECTED: "可交维护者核对；要确认可利用性需要动态验证。",
    V.UNFINISHED: "需要补齐材料（判词或依据行）。",
}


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


def _one(idx: int, binary: str, row: dict, material: dict | None = None,
         trust_refuted: bool = True) -> dict:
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

    # 有同次材料时，先让具体检查判；它能给出成立/排除，而不只是映射旧判词
    core = None
    support = None
    if material:
        from . import logcheck

        core = logcheck.judge(material.get("material") or {},
                              material.get("requirement"))
        support = {"kind": "materials",
                   "name": material.get("note") or "",
                   "run": material.get("run") or "",
                   "verified": bool(material.get("verified")),
                   "log": bool(((material.get("material") or {}).get("log")))}

    if core:
        req = (material or {}).get("requirement") or {}
        field = str(req.get("field") or "")
        comp = str((material or {}).get("material", {}).get("component") or "该程序")
        status = core["status"]
        if field:
            # 材料规则的主张来自「要求」，不是数据流模板（模板会说成溢出/注入）；
            # 主张的强弱跟结论走，不能把「疑似」写成「且未遮盖」。
            if status == V.VULNERABLE:
                claim = f"`{comp}` 把要求遮盖的 `{field}` 写进诊断日志且未遮盖"
            elif status == V.REFUTED:
                claim = f"`{comp}` 在写日志前遮盖了要求保护的 `{field}`"
            else:
                claim = f"`{comp}` 写日志时对 `{field}` 的遮盖情况未确认"
            c = dict(c, claim_override=claim)
        reason = core["reason"]
        evidence = core["evidence"]
        gaps = core["gaps"]
        by = core["decided_by"]
    else:
        evidence = []
        if check:
            evidence.append({
                "id": "E1",
                "role": "support" if internal == "CONFIRMED" else "counter",
                "path": "report.html",
                "anchor": f"agent-{idx}",
                "excerpt": check[:160],
            })
        status, reason, gaps, by = _legacy(internal, j, evidence)

    action = ACTIONS.get(status, "见判断依据。")
    if not trust_refuted and status == V.REFUTED:
        # 降级模型（不是配置里那一个）给出的「已排除」不作数，留作疑似
        status = V.SUSPECTED
        reason = "由降级模型判为「已排除」，未经复核：" + str(reason)
        gaps = list(gaps) + ["降级模型的排除结论需要人工核对"]
        action = ACTIONS[V.SUSPECTED]
    return {
        "id": f"R{idx}",
        "claim": c.get("claim_override") or _claim(c),
        "status": status,
        "reason": reason,
        "location": loc,
        "evidence": evidence,
        "gaps": gaps,
        "coverage": (f"只覆盖 `{c.get('function') or '?'}` 里的这一条链；"
                     "同函数的其它链、其它程序没有一起判定。"),
        "action": action,
        "decided_by": by,
        "support": support,
        "_internal": internal,
        "_material": (material or {}).get("note") or "",
    }


def _legacy(internal: str, j: dict, evidence: list) -> tuple[str, str, list, str]:
    """没有同次材料时：只把旧判词映射成状态（这是退路，不是判断）。"""
    if internal == "CONFIRMED":
        return (V.SUSPECTED, j.get("reason") or "模型未见检查，规则按输入类别放行",
                [GAP_STATIC, GAP_CONTEXT],
                "model+rule（模型指出未见检查并给出行，规则按输入类别放行）")
    if internal == "REFUTED":
        return (V.REFUTED, j.get("reason") or "模型指出了检查，规则核对后排除", [],
                "model+rule（模型指出检查行，规则核对）")
    if internal == "REVIEW":
        reason = j.get("reason") or "模型判断不了，需要人工"
        return (V.SUSPECTED, reason, [reason], "model（判词为需人工）+ rule")
    reason = j.get("reason") or "没有拿到可用判词"
    return (V.UNFINISHED, reason, [reason], "流程（没有可用判词）")


def from_report(rep: dict, material_for=None, trust_refuted: bool = True) -> list[dict]:
    """按 binaries[].agent_rows 的顺序生成裁决，编号与详情页的 #agent-N 对齐。

    `material_for(binary, row)` 可以返回同次材料（代码/日志/要求），
    这时具体检查会先判，能给出成立或排除，而不只是映射旧判词。
    `trust_refuted=False` 用于降级模型：它给出的「已排除」不直接作数。
    """
    out: list[dict] = []
    for b in rep.get("binaries") or []:
        for row in b.get("agent_rows") or []:
            mat = material_for(str(b.get("path") or ""), row) if material_for else None
            out.append(_one(len(out) + 1, str(b.get("path") or ""), row, mat,
                            trust_refuted))
    if not out:
        for row in rep.get("agent_rows") or []:
            mat = material_for("", row) if material_for else None
            out.append(_one(len(out) + 1, "", row, mat, trust_refuted))
    return out


def standalone(idx: int, item: dict, run_id: str = "") -> dict:
    """独立检查项：材料自身就是检查对象，不依赖任何静态告警或模型判词。

    即使 report.json 里 agent_rows 为空，规则也能据此生成一条可核对的结论。
    """
    from . import logcheck

    material = item.get("material") or {}
    requirement = item.get("requirement") or {}
    core = logcheck.judge(material, requirement)
    bind = item.get("bind") or {}
    provenance = item.get("provenance") or {}
    check = provenance.get("check") or {}
    field = str(requirement.get("field") or "字段")
    component = str(material.get("component") or bind.get("binary") or "该程序")
    loc = {"path": str(bind.get("binary") or ""),
           "function": str(bind.get("function") or "")}
    if check.get("addr"):
        loc["addr"] = str(check["addr"])
    if isinstance(check.get("line"), int) and check["line"] > 0:
        loc["stmt"] = check["line"]
    status = core["status"]
    return {
        "id": f"R{idx}",
        "claim": f"`{component}` 把要求遮盖的 `{field}` 写进诊断日志",
        "status": status,
        "reason": core["reason"],
        "location": loc,
        "evidence": core["evidence"],
        "gaps": core["gaps"],
        "coverage": (f"只覆盖 `{loc['function'] or '?'}` 里这一处日志写入；"
                     "同程序的其它日志路径没有一起判定。"),
        "action": ACTIONS.get(status, "见判断依据。"),
        "decided_by": core["decided_by"],
        "support": {"kind": "materials", "name": item.get("name") or "",
                    "run": provenance.get("run") or run_id,
                    "verified": bool(provenance.get("run")
                                     and provenance.get("program_sha256")),
                    "log": bool(material.get("log"))},
        "_internal": None,
        "_material": item.get("name") or "",
        "_independent": True,
    }


def counts(vs: list[dict]) -> dict:
    c = {V.VULNERABLE: 0, V.SUSPECTED: 0, V.REFUTED: 0, V.UNFINISHED: 0}
    for v in vs:
        if v.get("status") in c:
            c[v["status"]] += 1
    return c
