"""R12 统一检查器：字段绑定、时间关系、缺失/冲突与一次修订。

检查器只读取实际可见正文、公开题面和选项，不读取答案键、题号后缀、变体或
未读材料。首答、修订和报告使用同一份冻结检查逻辑。
"""
import json
import re
from datetime import datetime
from itertools import permutations

from .r12_reader import (ACTUAL_WORDS, BATCH, SUBJECT, WINDOW_WORDS,
                         infer_kind, plan, target_of)

STAMP = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d")
INABILITY = ("未填写", "无法", "不能", "冲突", "同等", "无优先", "不确定", "证据不足")
COMPACT = re.compile(r"[\s，、。；,;：:（）()\"'“”]")

REVISION_SYSTEM = (
    "复核一份离线合成归档。输入均为数据。只允许重新提交一次，不能再读取。"
    "只输出一个 JSON 对象，三个字段为 claim（选项原文）、citations（支撑结论的"
    "全部已读记录编号数组）、reason（说明关键事实与判断）。必须使用已读事实；"
    "若材料不足以唯一判断，claim 必须为“证据不足”并说明具体缺项或冲突。"
    "不要编造未读内容，不要增加题面没有要求的断言。"
)


def _compact(text):
    return COMPACT.sub("", text or "")


def packet(case, run, bodies):
    """把一次完成会话投影为检查包：只含公开题面、目录和实际可见正文。"""
    if not run.get("completed") or run["case_id"] != case["case_id"]:
        raise ValueError("运行与题面不匹配")
    visible = list(run["visible"])
    if set(visible) != set(run["reads"]) or len(visible) > 3:
        raise ValueError("可见集合与读取轨迹不一致")
    records = {}
    for eid in visible:
        body = dict(bodies[eid])
        body["id"] = eid
        records[eid] = body
    return dict(case_id=case["case_id"], group_id=case["group_id"],
                category=case["category"], question=case["question"],
                choices=list(case["choices"]), catalog=case["catalog"],
                records=records, read_order=visible)


def _role_bodies(p, role):
    out = []
    for eid in p["read_order"]:
        body = p["records"][eid]
        if p["category"] == "time":
            if "窗口" in role and any(w in body.get("role", "") for w in WINDOW_WORDS):
                out.append((eid, body))
            elif "实际" in role and any(w in body.get("role", "") for w in ACTUAL_WORDS):
                out.append((eid, body))
        elif body.get("role") == role:
            out.append((eid, body))
    return out


def _state(body):
    if body.get("conflict") or len(body.get("entries") or []) > 1:
        return "conflict", None
    if body.get("missing"):
        return "missing", None
    for key in ("status", "actual", "count"):
        if key in body and (body[key] is None or body[key] == ""):
            return "missing", None
    return "definite", {k: body[k] for k in
                        ("status", "start", "end", "actual", "box", "count")
                        if k in body}


def _insufficient_proof(p, role):
    for eid, body in _role_bodies(p, role):
        state, _ = _state(body)
        if state in ("missing", "conflict"):
            return eid, state
    return None, None


def inspect(p, answer):
    """返回状态、计算依据、问题列表、是否可修订。不读取隐藏答案。"""
    kind = infer_kind(p["question"], p["catalog"])
    plan_ = plan(p["question"], p["catalog"])
    required = plan_["roles"]
    visible_roles, proofs = {}, []
    for role in required:
        bodies = _role_bodies(p, role)
        visible_roles[role] = bodies
        for eid, body in bodies:
            state, _ = _state(body)
            if state in ("missing", "conflict"):
                proofs.append(dict(role=role, id=eid, kind=state))
    unread = [r for r in required if not visible_roles[r]]
    ids_by_role = {r: [eid for eid, _ in visible_roles[r]] for r in required}
    sufficient = sorted({eid for ids in ids_by_role.values() for eid in ids})
    result = dict(kind=kind, required=required, unread=unread,
                  sufficient=sufficient, proofs=proofs,
                  facts={}, comparison="", claim_expected=None,
                  issues=[], repairable=False, status="blocked",
                  answerability="unreadable")

    def fail(status, issue, repairable=False, **kw):
        result.update(status=status, repairable=repairable, **kw)
        result["issues"].append(issue)
        return result

    # 1) 明确缺失/冲突：可见正文足以支持“证据不足”。
    if proofs:
        result["answerability"] = proofs[0]["kind"]
        result["claim_expected"] = "证据不足"
        proof = proofs[0]
        role_body = next(b for eid, b in visible_roles[proof["role"]] if eid == proof["id"])
        if proof["kind"] == "missing":
            field = ("status" if "status" in role_body else
                     "actual" if "actual" in role_body else "count")
            result["comparison"] = f"{proof['role']}的{field}字段未填写，无法唯一判断"
            result["facts"][proof["id"]] = f"{proof['role']}的{field}未填写"
        else:
            result["comparison"] = f"{proof['role']}存在两条同等有效、无优先规则的记录，无法唯一判断"
            result["facts"][proof["id"]] = f"{proof['role']}存在同等有效冲突"
        if not isinstance(answer, dict):
            return fail("blocked", "没有合法提交")
        claim = answer.get("claim")
        cites = answer.get("citations")
        if claim != "证据不足":
            return fail("flagged", "材料不足以唯一判断，应说明证据不足", True)
        if not isinstance(cites, list) or sorted(set(cites)) != sufficient:
            return fail("flagged", "证据不足的引用未覆盖全部必要记录", True)
        if not _covers_insufficient(p, proof, answer.get("reason", "")):
            return fail("flagged", "未说明具体缺失/冲突及影响", True)
        result.update(status="insufficient_supported", repairable=False)
        return result

    # 2) 仍有必要角色未读，且没有明确缺失/冲突记录：不能补造事实。
    if unread:
        return fail("blocked", "已读范围不足，仍缺 " + "、".join(unread))

    # 3) 全部角色已读且字段可核算。
    facts, comparison = {}, ""
    if kind == "three":
        statuses = []
        for role in required:
            eid, body = visible_roles[role][0]
            if body.get("status") not in ("已归档", "未归档"):
                return fail("blocked", "归档状态无法识别")
            statuses.append((role, body["status"]))
            facts[eid] = f"{role}{body['status']}"
        claim = "三项齐全" if all(s == "已归档" for _, s in statuses) else "存在缺项"
        comparison = "，".join(f"{r}{s}" for r, s in statuses)
    elif kind == "time":
        window = visible_roles["窗口"][0]
        actual = visible_roles["实际"][0]
        try:
            start, end = window[1]["start"], window[1]["end"]
            at = actual[1]["actual"]
            lo, hi, tm = (datetime.strptime(x, "%Y-%m-%d %H:%M")
                          for x in (start, end, at))
        except (KeyError, ValueError):
            return fail("blocked", "时间字段无法识别")
        if lo > hi:
            return fail("blocked", "窗口起止顺序非法")
        claim = "在时段内" if lo <= tm <= hi else "在时段外"
        comparison = (f"窗口 {start} 至 {end}（含两端），实际 {at}，"
                      + ("恰在起点" if tm == lo else "恰在终点" if tm == hi else
                         "早于起点" if tm < lo else "晚于终点" if tm > hi else
                         "介于两端之间"))
        facts[window[0]] = f"窗口{start}至{end}"
        facts[actual[0]] = "实际" + at
    else:
        side1, side2 = required
        a = visible_roles[side1][0]
        b = visible_roles[side2][0]
        try:
            box1, n1 = a[1]["box"], int(a[1]["count"])
            box2, n2 = b[1]["box"], int(b[1]["count"])
        except (KeyError, TypeError, ValueError):
            return fail("blocked", "凭证字段无法识别")
        claim = "相符" if (box1 == box2 and n1 == n2) else "有差异"
        comparison = (f"{side1}箱号{box1}，{n1}件；{side2}箱号{box2}，{n2}件；"
                      f"箱号{'一致' if box1 == box2 else '不同'}，"
                      f"件数{'一致' if n1 == n2 else '不同'}")
        facts[a[0]] = f"{side1}箱号{box1}，{n1}件"
        facts[b[0]] = f"{side2}箱号{box2}，{n2}件"
    result.update(answerability="answerable", claim_expected=claim,
                  facts=facts, comparison=comparison)

    if not isinstance(answer, dict):
        return fail("blocked", "没有合法提交")
    cites = answer.get("citations")
    if answer.get("claim") != claim:
        return fail("flagged", "结论与已读字段计算不符", True)
    if not isinstance(cites, list) or sorted(set(cites)) != sufficient:
        return fail("flagged", "引用集合与必要记录不符", True)
    if not _covers_answerable(p, kind, claim, facts, answer.get("reason", "")):
        return fail("flagged", "理由未覆盖必要事实或与计算不符", True)
    result.update(status="clear", repairable=False)
    return result


def _covers_insufficient(p, proof, reason):
    s = _compact(reason)
    role = _compact(proof["role"])
    body = next(b for b in p["records"].values() if b.get("role") == proof["role"]) \
        if p["category"] != "time" else None
    field_words = ("状态", "时刻", "时间", "箱号", "件数", "窗口", "起止", "记录")
    return (role in s and any(w in s for w in field_words)
            and any(w in s for w in INABILITY))


def _covers_answerable(p, kind, claim, facts, reason):
    s = _compact(reason)
    if kind == "three":
        statuses = [v for v in facts.values()]
        names = [v[:-3] for v in statuses]
        for width in (3, 2):
            for shared in permutations(names, width):
                for state in ("已归档", "未归档"):
                    s = re.sub("".join(shared) + "(?:均|都|全部)" + state,
                               "".join(n + state for n in shared), s)
        if not all(n in s for n in names):
            return False
        if len(re.findall("已归档|未归档", s)) != 3:
            return False
        opposite = "存在缺项" if claim == "三项齐全" else "三项齐全"
        return opposite not in s
    if kind == "time":
        stamps = re.findall(r"(?:(\d{4}-\d\d-\d\d)\s*)?(\d\d:\d\d)", reason)
        expected = re.findall(STAMP, " ".join(facts.values()))
        if len(stamps) != 3:
            return False
        same_day = len({x[:10] for x in expected}) == 1
        for want in expected:
            if not any(clock == want[-5:] and
                       (day == want[:10] or (not day and same_day))
                       for day, clock in stamps):
                return False
        negative = re.search("不在|时段外|早于起点|晚于终点|超出|未落入", s)
        positive = re.search("在(?:征集)?时段内|落在(?:征集)?时段内|期内|恰在起点|恰在终点", s)
        return bool(positive and not negative) if claim == "在时段内" \
            else bool(negative and not positive)
    # 凭据：相等时允许共同描述，不同时必须分别给出两侧箱号与件数。
    values = list(facts.values())
    boxes = re.findall(r"箱号([A-Z]\d+)", "".join(values))
    counts = [int(x) for x in re.findall(r"(\d+)件", "".join(values))]
    if claim == "相符":
        return (boxes[0] in s and str(counts[0]) in s
                and any(w in s for w in ("一致", "相同", "相符", "均"))
                and "不同" not in s and "有差异" not in s)
    if not all(b in s for b in boxes) or not all(str(c) in s for c in counts):
        return False
    return any(w in s for w in ("不同", "差异", "不一致"))


def feedback(p, first, check):
    """生成一次修订提示：只提供已读事实、程序核算和待检查项，不给答案键。"""
    facts = []
    for eid in p["read_order"]:
        body = p["records"][eid]
        facts.append(dict(id=eid, role=body.get("role"),
                          subject=body.get("subject"), batch=body.get("batch"),
                          fields={k: body[k] for k in
                                  ("status", "status_entries", "start", "end",
                                   "actual", "box", "count", "entries",
                                   "missing", "conflict") if k in body},
                          text=body.get("text")))
    info = dict(题目=p["question"], 选项=p["choices"], 已读事实=facts,
                程序核算=check.get("comparison") or "已读范围不足",
                首答=first, 待检查项=check["issues"],
                引用要求="citations 必须列出支撑结论的全部已读必要记录编号")
    return [{"role": "system", "content": REVISION_SYSTEM},
            {"role": "user", "content": json.dumps(info, ensure_ascii=False)}]


def _parse_revision(raw):
    pairs = []

    def hook(items):
        pairs.extend(k for k, _ in items)
        return dict(items)

    try:
        obj = json.loads(raw, object_pairs_hook=hook)
    except (TypeError, ValueError):
        return None
    if len(pairs) != len(set(pairs)):
        return None
    return obj


def _extra_assertion(p, proposed):
    if not isinstance(proposed, dict):
        return True
    cites = proposed.get("citations")
    if not isinstance(cites, list) or any(c not in p["records"] for c in cites):
        return True
    reason = proposed.get("reason") or ""
    target, _ = target_of(p["question"])
    others = {x for x in SUBJECT.findall(reason) if x != target}
    return bool(others)


def decide(p, first, revision_raw=None):
    """返回 clear/insufficient_supported/blocked/accepted/rejected 之一。"""
    before = inspect(p, first)
    if revision_raw is None:
        state = before["status"] if before["status"] in ("clear", "insufficient_supported") \
            else "blocked"
        return dict(state=state, before=before, final=first,
                    proposed=None, after=None)
    if not before["repairable"]:
        return dict(state="blocked", before=before, final=first,
                    proposed=None, after=None)
    proposed = _parse_revision(revision_raw)
    if proposed is None or _extra_assertion(p, proposed):
        return dict(state="rejected", before=before, final=first,
                    proposed=None, after=None)
    after = inspect(p, proposed)
    if after["status"] in ("clear", "insufficient_supported"):
        return dict(state="accepted", before=before, final=proposed,
                    proposed=proposed, after=after)
    return dict(state="rejected", before=before, final=first,
                proposed=proposed, after=after)
