"""R12 统一检查器：字段绑定、时间关系、缺失/冲突与一次修订。

检查器只读取实际可见正文、公开题面和选项，不读取答案键、题号后缀、变体或
未读材料。首答、修订和报告使用同一份冻结检查逻辑。

R12 修复版（2026-12-12 独立验收后）：
- 必要证据只从“目标主体/批次相符”的已读记录中取，已排除记录不参与补齐或
  强制引用；
- 读取事件与剩余预算按实际返回序列和累计尝试数记录；
- 时间理由按角色绑定起止/实际时刻与“内/外”关系，不再用易误判的短语；
- 证据不足理由必须给出具体缺失字段或冲突值、说明其影响，且不得同时给出
  确定业务结论；
- 凭据核对把箱号、件数绑定到各自单据，数字按完整数量匹配；
- 只有事实、引用、结论、理由全部一致时才自动采用，否则保留待复核状态。
"""
import json
import re
from datetime import datetime
from itertools import permutations

from .r12_reader import (ACTUAL_WORDS, BATCH, SUBJECT, WINDOW_WORDS,
                         infer_kind, plan, target_of)

STAMP = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d")
INABILITY = ("未填写", "无法", "不能", "冲突", "同等", "无优先", "不确定",
             "证据不足", "无法唯一", "无法确认", "难以")
COMPACT = re.compile(r"[\s，、。；,;：:（）()\"'“”]")
TIME_COMPACT = re.compile(r"[\s，、。；,;：（）()\"'“”]")
FIELD_LABELS = {
    "status": "归档状态", "start": "窗口开始", "end": "窗口结束",
    "actual": "实际时刻", "box": "箱号", "count": "件数",
    "status_entries": "并列状态", "entries": "并列记录",
}
# 业务结论词。检查“证据不足”理由时，任何未被否定的确定结论都视为自相矛盾。
CONCLUSIONS = {
    "three": ("三项齐全", "存在缺项"),
    "time": ("在时段内", "在时段外", "时段内", "时段外"),
    "current": ("相符", "有差异"),
}
FIELD_WORDS = {
    "status": ("状态", "归档状态", "status"),
    "start": ("窗口", "起止", "开始"),
    "end": ("窗口", "起止", "结束"),
    "actual": ("时刻", "时间", "收件时刻", "actual"),
    "box": ("箱号", "box"),
    "count": ("件数", "数量", "count"),
}
NEGATION = ("无法", "不能", "未能", "不确定", "是否", "无法唯一", "不能确认",
            "难以", "未", "不", "无法判断", "尚不能")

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
    subject, batch = target_of(case["question"])
    records = {}
    for eid in visible:
        body = dict(bodies[eid])
        body["id"] = eid
        records[eid] = body
    excluded = [eid for eid in visible
                if (records[eid].get("subject"), records[eid].get("batch"))
                != (subject, batch)]
    return dict(case_id=case["case_id"], group_id=case["group_id"],
                category=case["category"], question=case["question"],
                choices=list(case["choices"]), catalog=case["catalog"],
                records=records, read_order=visible,
                target=dict(subject=subject, batch=batch),
                excluded_ids=excluded)


def _usable(p, eid):
    body = p["records"][eid]
    target = p.get("target")
    if not target:
        subject, batch = target_of(p["question"])
        target = dict(subject=subject, batch=batch)
    return (body.get("subject"), body.get("batch")) == (target["subject"],
                                                        target["batch"])


def _role_bodies(p, role):
    out = []
    for eid in p["read_order"]:
        if not _usable(p, eid):
            continue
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


def _sufficient(visible_roles, required):
    """每个必要角色取读取顺序中第一条可用记录，得到最小充分集合。"""
    out = []
    for role in required:
        if visible_roles.get(role):
            out.append(visible_roles[role][0][0])
    return sorted(out)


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
    sufficient = _sufficient(visible_roles, required)
    result = dict(kind=kind, required=required, unread=unread,
                  sufficient=sufficient, proofs=proofs,
                  read_ids=list(p["read_order"]),
                  excluded_ids=list(p.get("excluded_ids") or []),
                  target=dict(p.get("target") or {}),
                  facts={}, comparison="", claim_expected=None,
                  issues=[], repairable=False, status="blocked",
                  answerability="unreadable")

    def fail(status, issue, repairable=False, **kw):
        result.update(status=status, repairable=repairable, **kw)
        result["issues"].append(issue)
        return result

    # 1) 明确缺失/冲突：只有目标主体/批次的记录可以支持“证据不足”。
    if proofs:
        result["answerability"] = proofs[0]["kind"]
        result["claim_expected"] = "证据不足"
        proof = proofs[0]
        role_body = p["records"][proof["id"]]
        if proof["kind"] == "missing":
            field = ("status" if "status" in role_body else
                     "actual" if "actual" in role_body else
                     "count" if "count" in role_body else "box")
            result["comparison"] = (
                f"{proof['role']}的{FIELD_LABELS.get(field, field)}未填写，"
                f"无法唯一判断")
            result["facts"][proof["id"]] = (
                f"{proof['role']}的{FIELD_LABELS.get(field, field)}未填写")
        else:
            values = _conflict_values(role_body)
            result["comparison"] = (
                f"{proof['role']}存在两条同等有效、无优先规则的记录，"
                f"无法唯一判断")
            result["facts"][proof["id"]] = (
                f"{proof['role']}存在同等有效冲突：" + "；".join(values))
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


def _conflict_values(body):
    """列出冲突记录中参与判断的具体值，供理由核对与提示使用。"""
    out = []
    for entry in body.get("entries") or []:
        if "start" in entry and "end" in entry:
            out.append(f"{entry['start']} 至 {entry['end']}")
        elif "actual" in entry:
            out.append(entry["actual"])
        elif "box" in entry and "count" in entry:
            out.append(f"箱号{entry['box']}，{entry['count']}件")
    if not out and body.get("status_entries"):
        out = list(body["status_entries"])
    return out


def _definite_conclusions(reason, kind):
    """理由中未被否定的确定业务结论；用于拒绝自相矛盾的“证据不足”。"""
    s = _compact(reason)
    found = []
    for word in CONCLUSIONS.get(kind, ()):
        for m in re.finditer(re.escape(word), s):
            before = s[max(0, m.start() - 10):m.start()]
            if any(neg in before for neg in NEGATION):
                continue
            found.append(word)
    return found


def _conflict_terms(body):
    """冲突记录里参与判断的字段值（逐条），用于要求理由给出双方具体值。"""
    terms = [dict(entry) for entry in body.get("entries") or []]
    if not terms and body.get("status_entries"):
        terms = [dict(status=s) for s in body["status_entries"]]
    return terms


def _conflict_covered(body, reason, s):
    terms = _conflict_terms(body)
    if not terms:
        return False
    for entry in terms:
        for key, value in entry.items():
            if key in ("box", "start", "end", "actual"):
                if _compact(str(value)) not in s:
                    return False
            elif key == "count":
                if not _number_present(reason, value):
                    return False
            elif key == "status":
                if _compact(value) not in s:
                    return False
    return True


def _covers_insufficient(p, proof, reason):
    s = _compact(reason)
    role = _compact(proof["role"])
    if role not in s:
        return False
    body = p["records"][proof["id"]]
    if not any(w in s for w in INABILITY):
        return False
    if _definite_conclusions(reason, p["category"]):
        return False
    if proof["kind"] == "missing":
        field = ("status" if "status" in body else
                 "actual" if "actual" in body else
                 "count" if "count" in body else "box")
        words = set(FIELD_WORDS.get(field, ())) | {FIELD_LABELS.get(field, ""),
                                                   field}
        return any(w and w in s for w in words)
    if not _conflict_covered(body, reason, s):
        return False
    return any(w in s for w in ("同等", "无优先", "冲突", "不一致", "无法唯一",
                                "无法判断"))


def _has_stamp(stamps, expected):
    day, clock = expected
    return any(clock == c and (not d or d == day) for d, c in stamps)


def _cue_window(s, start, end, width=90):
    return s[max(0, start - width):min(len(s), end + width)]


def _time_reason_ok(reason, facts, claim):
    """按角色绑定窗口起止/实际时刻，并核对内/外关系。"""
    s = TIME_COMPACT.sub("", reason or "")
    stamps = [(m.group(1) or "", m.group(2), m.start(), m.end())
              for m in re.finditer(r"(?:(\d{4}-\d\d-\d\d))?(\d\d:\d\d)", s)]
    expected = []
    for value in facts.values():
        for m in re.finditer(r"(\d{4}-\d\d-\d\d)(\d\d:\d\d)",
                             TIME_COMPACT.sub("", value)):
            expected.append((m.group(1), m.group(2)))
    if len(expected) != 3:
        return False
    if not all(_has_stamp([(d, c) for d, c, _, _ in stamps], e)
               for e in expected):
        return False
    actual = expected[-1]
    hit = next(((st, en) for d, c, st, en in stamps
                if c == actual[1] and (not d or d == actual[0])), None)
    if hit is None:
        return False
    window = _cue_window(s, hit[0], hit[1])
    positive = re.search(
        r"(?:在|落入|介于|处于)[^。；]{0,60}(?:内|之间|区间|范围)"
        r"|恰在(?:起点|终点)|期内", window)
    negative = re.search(
        r"不在|未在|未落入|超出|早于|晚于|时段外|窗口外|区间外|以外"
        r"|(?:在|处于)[^。；]{0,60}外", window)
    if positive and positive.group(0)[:2] in ("不在", "未在"):
        positive = None
    if claim == "在时段内":
        return bool(positive) and not negative
    return bool(negative) and not positive


def _role_value_near(s, role, value, width=50):
    role_c = _compact(role)
    value_c = _compact(str(value))
    if not role_c or not value_c:
        return False
    start = 0
    while True:
        i = s.find(role_c, start)
        if i < 0:
            return False
        if value_c in s[max(0, i - width):i + len(role_c) + width]:
            return True
        start = i + len(role_c)


def _number_present(text, value):
    """完整数量匹配：避免把 22 匹配到 4522 之类的数字子串。"""
    return re.search(r"(?<![\dA-Za-z])" + re.escape(str(value))
                     + r"(?![\dA-Za-z])", text) is not None


def _current_reason_ok(p, claim, facts, reason):
    """凭据理由：把箱号与件数绑定到各自单据，数字按完整数量核对。"""
    raw = reason or ""
    s = _compact(reason)
    roles = []
    for role in plan(p["question"], p["catalog"])["roles"]:
        body = None
        for eid in p["read_order"]:
            b = p["records"][eid]
            if b.get("role") == role and _usable(p, eid):
                body = b
                break
        if body is None:
            return False
        roles.append((role, str(body["box"]), int(body["count"])))
    if claim == "相符":
        box, count = roles[0][1], roles[0][2]
        if not _number_present(raw, box):
            return False
        if not _number_present(raw, count):
            return False
        if not any(w in s for w in ("一致", "相同", "相符", "均")):
            return False
        if re.search("不同|有差异|不一致", s):
            return False
        # 若两份单据都被点名，则各自附近都应出现箱号与件数。
        named = [r for r, _, _ in roles if _compact(r) in s]
        if len(named) == 2:
            for role, b, c in roles:
                if not _role_value_near(raw, role, b):
                    return False
                if not _role_value_near(raw, role, c):
                    return False
        return True
    # 有差异：两张单据都要交代箱号与件数。
    for role, box, count in roles:
        if not _number_present(raw, box) or not _number_present(raw, count):
            return False
        if _compact(role) in s and not (_role_value_near(raw, role, box)
                                        and _role_value_near(raw, role, count)):
            return False
    return any(w in s for w in ("不同", "差异", "不一致"))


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
        return _time_reason_ok(reason, facts, claim)
    return _current_reason_ok(p, claim, facts, reason)


def feedback(p, first, check):
    """生成一次修订提示：只提供已读事实、程序核算和待检查项，不给答案键。"""
    facts = []
    for eid in p["read_order"]:
        body = p["records"][eid]
        fields = {k: body[k] for k in
                  ("status", "status_entries", "start", "end", "actual",
                   "box", "count", "entries", "missing", "conflict")
                  if k in body}
        facts.append(dict(id=eid, role=body.get("role"),
                          subject=body.get("subject"), batch=body.get("batch"),
                          fields=fields,
                          field_labels={FIELD_LABELS[k]: v
                                        for k, v in fields.items()
                                        if k in FIELD_LABELS},
                          text=body.get("text"),
                          excluded=eid in (p.get("excluded_ids") or [])))
    info = dict(题目=p["question"], 选项=p["choices"], 已读事实=facts,
                程序核算=check.get("comparison") or "已读范围不足",
                首答=first, 待检查项=check["issues"],
                必要引用=check.get("sufficient") or [],
                已排除=check.get("excluded_ids") or [],
                字段中文名={v: k for k, v in FIELD_LABELS.items()},
                引用要求="citations 必须恰好列出支撑结论的全部已读必要记录编号"
                         "（见“必要引用”）；已排除记录不得用于补齐或强制引用")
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
    if after["status"] in ("clear", "insufficient_supported") and not after["issues"]:
        return dict(state="accepted", before=before, final=proposed,
                    proposed=proposed, after=after)
    return dict(state="rejected", before=before, final=first,
                proposed=proposed, after=after)
