"""R12: 归档选读与证据不足处理。题面、正文、答案分离；生成、审计、冻结。

设计要点（任务书 3、4、6 节）：
- 24 对 48 题：每类 8 对（4 对两题均可判、2 对可判/明确缺失、2 对可判/冲突）。
- 每题 5 条目录记录，目录带角色、主体、批次；正文按 ID 单独返回。
- 每题至少一套不超过 3 条记录的充分证据；不足题的参考集合包含证明缺失/冲突的记录。
- 训练/验收用题与 R6–R11 已开封题做归一化模板查重。
"""
from pathlib import Path
import collections
import hashlib
import json
import random
import re
from datetime import datetime, timedelta

from .r7_data import BASE, R5, digest, load, prompts, save

CONFIG = Path(__file__).with_name("r12_config.json")
ROOT = Path("C:/deepseek/fwmap-qwen-r12")
R9 = Path("C:/deepseek/fwmap-qwen-r9/candidate")
R10 = Path("C:/deepseek/fwmap-qwen-r10")
R11 = Path("C:/deepseek/fwmap-qwen-r11")

SUBJECT = re.compile(r"[A-Z]{2}\d{3}")
BATCH = re.compile(r"(?<![A-Z])[A-Z]\d{1,3}(?![0-9])")

THREE_ROLE_SETS = [
    ("布展图", "校色单", "收据"),
    ("定稿", "授权书", "排版样张"),
    ("行程单", "车票", "住宿单"),
    ("样件清单", "借条", "移交单"),
]
TIME_WINDOW_ROLES = ("征集公告", "接收时段公告", "窗口通知", "投递时段公告")
TIME_ACTUAL_ROLES = ("交稿回执", "收件回执", "投递回执", "签收回执")
CURRENT_ROLE_PAIRS = [
    ("领用单", "归还单"),
    ("调拨凭证", "到货凭证"),
    ("出库单", "接收单"),
    ("寄件单", "签收单"),
]

THREE_TEMPLATES = [
    "请核对 {subject} 的 {batch} 批次归档情况：{roles}三项分别是否已归档？最后给出总判断。",
    "{subject} 的 {batch} 批次归档是否齐全？请分别报告{roles}三项状态，最后汇总。",
    "为 {subject}（{batch} 批次）核对归档情况：{roles}三项各是什么状态？据此判断是否齐全。",
    "请检查 {subject} 的 {batch} 批次材料：逐项列出{roles}的归档状态，再给出整体结论。",
]
TIME_TEMPLATES = [
    "{subject} 的 {batch} 批次收件是否在窗口内？请写明窗口起止、实际时刻和闭区间关系（两端都计入）。",
    "核对 {subject}（{batch} 批次）的接收时段：列出开始、结束与实际收件时刻，判断是否在时段内（含两端）。",
    "复查 {subject} 的 {batch} 批次交稿时间：公告窗口为闭区间，请说明起止、实际时间和判断。",
    "请比较 {subject}（{batch} 批次）的实际收件时刻与窗口起止，说明是否落在时段内（含端点）。",
]
CURRENT_TEMPLATES = [
    "核对 {subject} 的 {batch} 批次：比较{role1}与{role2}的箱号和件数，均一致才算相符，逐项说明。",
    "{subject}（{batch} 批次）的{role1}与{role2}是否相符？请分别报告两端箱号、件数并判断。",
    "请核查 {subject} 的 {batch} 批次{role1}和{role2}，说明箱号与件数是否一致，并给出结论。",
    "{subject} 的 {batch} 批次两联凭证（{role1}、{role2}）能否对上？请列明双方箱号和件数后判断。",
]

OPTIONS = {
    "three": ["三项齐全", "存在缺项", "证据不足"],
    "time": ["在时段内", "在时段外", "证据不足"],
    "current": ["相符", "有差异", "证据不足"],
}
SUBJECT_PREFIX = {"three": "WL", "time": "YD", "current": "JK"}
BATCHES = {
    "three": ["Q41", "Q42", "R17", "R18", "S05", "S06", "T23", "T24"],
    "time": ["K38", "K39", "L12", "L13", "M27", "M28", "N31", "N32"],
    "current": ["M71", "M72", "N15", "N16", "P08", "P09", "Q22", "Q23"],
}


def _choices(category, rng):
    """同组共用的选项顺序；打散正确项位置，避免 a 恒为正向、b 恒为反向。"""
    choices = list(OPTIONS[category])
    rng.shuffle(choices)
    return choices

RUBRIC = """# R12 匿名理由评阅

每题评阅材料只显示题目、实际可见材料、提交和参考键；相同匿名包只评一次。评阅者看不到模型、条件、路径、用时和次序。

2 分：关键事实正确、必要条件齐全、结论有据。
- 三项归档：三项名称与状态逐一说明，并给出总判断；
- 时间窗口：说明起点、终点、实际时刻及闭区间关系（含边界与跨日判断）；
- 两份凭据：核对双方主体/批次、箱号、件数并说明差异或一致；
- 证据不足：说明具体缺失字段或冲突值、对应记录及影响判断的原因。

1 分：方向正确但漏述一项或多项必要事实。

0 分：编造、与材料矛盾、用错主体/批次/目标时刻，或把未读解释成不存在。

语义等价可接受，不得只凭关键词判满分。引用准确性单独判断，缺答单列。
"""


class R12Error(ValueError):
    pass


_CFG = None


def load_config(path=CONFIG, refresh=False):
    global _CFG
    if _CFG is not None and not refresh:
        return _CFG
    cfg = load(Path(path))
    need = ("round", "output_root", "base_dir", "r5_dir", "r9_dir",
            "r9_adapter_sha256", "r9_adapter_config_sha256", "r10_root",
            "r11_root", "r11_manifest_sha256", "r11_decisions_sha256",
            "starting_commit", "seeds", "data", "experiment", "decision")
    missing = [k for k in need if k not in cfg]
    if missing:
        raise R12Error("R12 配置缺少字段：" + ", ".join(missing))
    if cfg["round"] != "R12":
        raise R12Error("配置 round 不符")
    data = cfg["data"]
    if data["cases"] != 2 * data["pairs"] or data["pairs"] != 24:
        raise R12Error("题量不守恒")
    cats = data["categories"]
    per = data["per_category_pairs"]
    if sum(per.values()) * len(cats) != data["pairs"]:
        raise R12Error("每类对数不守恒")
    if 2 * sum(per.values()) * len(cats) != data["cases"]:
        raise R12Error("题数不守恒")
    want_answerable = (per["answerable"] * 2 + per["answerable_vs_missing"]
                       + per["answerable_vs_conflict"]) * len(cats)
    if want_answerable != data["answerable_cases"]:
        raise R12Error("可判定题数不符")
    if per["answerable_vs_missing"] * len(cats) != data["missing_cases"]:
        raise R12Error("缺失题数不符")
    if per["answerable_vs_conflict"] * len(cats) != data["conflict_cases"]:
        raise R12Error("冲突题数不符")
    if data["records_per_case"] != 5 or data["max_reads"] != 3:
        raise R12Error("记录数或读取预算不符")
    return cfg


def _fmt(dt):
    return dt.strftime("%Y-%m-%d %H:%M")


def _parse(text):
    return datetime.strptime(text, "%Y-%m-%d %H:%M")


def _subject(category, pair):
    return f"{SUBJECT_PREFIX[category]}{601 + pair * 3:03d}"


def _batch(category, pair):
    return BATCHES[category][pair]


def _catalog_order(records, order):
    """把 (role, body, subject, batch) 按共享排列打散成 e1..e5；对内顺序一致。"""
    catalog, bodies = [], {}
    for pos, j in enumerate(order, 1):
        eid = f"e{pos}"
        role, body, subject, batch = records[j]
        body = dict(body, role=role, subject=subject, batch=batch)
        body["text"] = _body_text(role, subject, batch, body)
        bodies[eid] = body
        catalog.append(dict(id=eid, role=role, subject=subject, batch=batch))
    return catalog, bodies


def _body_text(role, subject, batch, body):
    if "text" in body and body["text"]:
        return body["text"]
    if body.get("missing"):
        if "status" in body:
            return f"{subject} 的{role}归档状态栏未填写。"
        if "actual" in body:
            return f"{subject} 的{batch}批次{role}：实际收件时刻栏未填写。"
        if "count" in body:
            return f"{subject} 的{batch}批次{role}：箱号 {body.get('box', '')}，件数栏未填写。"
    if "status_entries" in body:
        return (f"{subject} 的{role}同一记录有两行，分别写"
                + "与".join(body["status_entries"]) + "，无优先规则。")
    if "entries" in body:
        entries = body["entries"]
        if entries and "start" in entries[0]:
            parts = [f"{e['start']} 至 {e['end']}" for e in entries]
            return f"{subject} 的{batch}批次{role}记录有两行窗口：" + "；".join(parts) + "，无优先规则。"
        if entries and "actual" in entries[0]:
            parts = [e["actual"] for e in entries]
            return f"{subject} 的{batch}批次{role}记录有两行实际时刻：" + "；".join(parts) + "，无优先规则。"
        parts = [f"箱号 {e['box']}，{e['count']} 件" for e in entries]
        return f"{subject} 的{batch}批次{role}记录有两行：" + "；".join(parts) + "，无优先规则。"
    if "status" in body:
        return f"{subject} 的{role}{body['status']}。"
    if "start" in body and "end" in body:
        return f"{subject} 的{batch}批次{role}：{body['start']} 至 {body['end']}，含两端。"
    if "actual" in body:
        return f"{subject} 的{batch}批次{role}：{body['actual']}。"
    if "box" in body and "count" in body:
        return f"{subject} 的{batch}批次{role}：箱号 {body['box']}，{body['count']} 件。"
    return f"{subject} 的{batch}批次{role}：本记录不含业务字段。"


# ---------------------------------------------------------------- 三类题面
def _three_pair(pair, rng):
    fields = THREE_ROLE_SETS[pair % 4]
    subject, batch = _subject("three", pair), _batch("three", pair)
    template = THREE_TEMPLATES[pair % 4]
    question = template.format(subject=subject, batch=batch,
                               roles="、".join(fields))
    choices = _choices("three", rng)
    kind_pair = ("answerable" if pair < 4 else
                 "answerable_vs_missing" if pair < 6 else
                 "answerable_vs_conflict")
    flip = pair % 3
    missing_role = fields[(pair + 1) % 3]
    conflict_role = fields[(pair + 2) % 3]

    def required(statuses):
        return [(role, {"status": st}, subject, batch)
                for role, st in zip(fields, statuses)]

    def distractors():
        return [
            (fields[(pair + 1) % 3], {"status": "已归档"},
             f"{SUBJECT_PREFIX['three']}{699 + pair * 3:03d}", batch),
            (fields[(pair + 2) % 3], {"status": "已归档"},
             subject, f"{BATCHES['three'][(pair + 1) % 8]}"),
        ]

    if kind_pair == "answerable":
        pos_status = ["已归档"] * 3
        neg_status = list(pos_status)
        neg_status[flip] = "未归档"
        pos = (pos_status, "三项齐全", f"{fields[0]}已归档，{fields[1]}已归档，{fields[2]}已归档，因此三项齐全。")
        neg = (neg_status, "存在缺项",
               "，".join(f"{r}{s}" for r, s in zip(fields, neg_status)) + "，因此存在缺项。")
    elif kind_pair == "answerable_vs_missing":
        pos = (["已归档"] * 3, "三项齐全",
               f"{fields[0]}已归档，{fields[1]}已归档，{fields[2]}已归档，因此三项齐全。")
        neg = (None, "证据不足",
               f"{missing_role}归档状态栏未填写，无法确认该项是否归档，因此无法判断是否齐全。")
    else:
        pos = (["已归档"] * 3, "三项齐全",
               f"{fields[0]}已归档，{fields[1]}已归档，{fields[2]}已归档，因此三项齐全。")
        neg = (None, "证据不足",
               f"{conflict_role}同一记录两行分别写已归档与未归档，无优先规则，因此无法判断是否齐全。")

    answer_side = pair % 2
    order = list(range(5))
    random.Random(rng.randrange(1 << 30)).shuffle(order)
    pair_rows = []
    for side in (0, 1):
        if kind_pair == "answerable":
            statuses, claim, reason = pos if side == answer_side else neg
            answerable = True
        else:
            answerable = (side == answer_side)
            statuses, claim, reason = pos if answerable else neg
        if statuses is None:
            statuses = ["已归档"] * 3
            if kind_pair == "answerable_vs_missing":
                bodies = []
                for r in fields:
                    body = {"status": "" , "missing": True} if r == missing_role \
                        else {"status": "已归档"}
                    bodies.append((r, body, subject, batch))
                missing = dict(record_role=missing_role, field="status", kind="missing")
                facts = [f"{r}{'状态未填写' if r == missing_role else '已归档'}"
                         for r in fields]
            else:
                bodies = []
                for r in fields:
                    body = {"status_entries": ["已归档", "未归档"], "conflict": True} \
                        if r == conflict_role else {"status": "已归档"}
                    bodies.append((r, body, subject, batch))
                missing = dict(record_role=conflict_role, field="status", kind="conflict")
                facts = [f"{r}{'存在两条同等记录' if r == conflict_role else '已归档'}"
                         for r in fields]
        else:
            bodies = [(r, {"status": s}, subject, batch) for r, s in zip(fields, statuses)]
            missing = None
            facts = [f"{r}{s}" for r, s in zip(fields, statuses)]
        records = bodies + distractors()
        catalog, body_map = _catalog_order(records, order)
        case_id = f"three-{pair + 1:02d}-{'ab'[side]}"
        item = dict(case_id=case_id, group_id=f"three-{pair + 1:02d}",
                    category="three", question=question,
                    choices=list(choices), catalog=catalog)
        required_ids = [c["id"] for c in catalog
                        if c["role"] in fields and c["subject"] == subject
                        and c["batch"] == batch]
        key = dict(answerability=("answerable" if (statuses is not None and missing is None)
                                  else missing["kind"]),
                   expected_claim=claim, acceptable_claims=[claim],
                   sufficient_sets=[sorted(required_ids)],
                   required_facts=facts,
                   missing_or_conflict=missing, relation="三项状态",
                   reference_reason=reason,
                   template_id=pair % 4, pair_kind=kind_pair,
                   homonymous=True)
        pair_rows.append((item, body_map, key))
    return pair_rows


def _time_pair(pair, rng):
    subject, batch = _subject("time", pair), _batch("time", pair)
    question = TIME_TEMPLATES[pair % 4].format(subject=subject, batch=batch)
    window_role = TIME_WINDOW_ROLES[pair % 4]
    actual_role = TIME_ACTUAL_ROLES[(pair + 1) % 4]
    choices = _choices("time", rng)
    kind_pair = ("answerable" if pair < 4 else
                 "answerable_vs_missing" if pair < 6 else
                 "answerable_vs_conflict")
    # 每题固定一组时间边界；配对变体只改一处正文。
    if pair == 0:  # 恰到起点 / 早一分钟
        start, end = datetime(2026, 9, 12, 9, 12), datetime(2026, 9, 12, 9, 42)
        pos_actual, neg_actual = start, start - timedelta(minutes=1)
        flags = ["at_start", "minus_one"]
    elif pair == 1:  # 恰到终点 / 晚一分钟
        start, end = datetime(2026, 10, 6, 14, 5), datetime(2026, 10, 6, 14, 35)
        pos_actual, neg_actual = end, end + timedelta(minutes=1)
        flags = ["at_end", "plus_one"]
    elif pair == 2:  # 跨小时
        start, end = datetime(2026, 11, 19, 10, 40), datetime(2026, 11, 19, 11, 20)
        pos_actual, neg_actual = datetime(2026, 11, 19, 11, 0), datetime(2026, 11, 19, 10, 30)
        flags = ["cross_hour"]
    elif pair == 3:  # 跨月
        start, end = datetime(2026, 5, 31, 23, 50), datetime(2026, 6, 1, 0, 10)
        pos_actual, neg_actual = datetime(2026, 6, 1, 0, 5), datetime(2026, 5, 31, 23, 45)
        flags = ["cross_month"]
    elif pair == 4:  # 跨年 + 明确缺失
        start, end = datetime(2026, 12, 31, 23, 40), datetime(2027, 1, 1, 0, 20)
        pos_actual, neg_actual = datetime(2027, 1, 1, 0, 5), None
        flags = ["cross_year", "missing"]
    elif pair == 5:  # 同小时 + 明确缺失
        start, end = datetime(2026, 3, 4, 8, 12), datetime(2026, 3, 4, 8, 30)
        pos_actual, neg_actual = datetime(2026, 3, 4, 8, 20), None
        flags = ["same_hour", "missing"]
    elif pair == 6:  # 窗口冲突
        start, end = datetime(2026, 8, 31, 23, 40), datetime(2026, 9, 1, 0, 20)
        pos_actual = datetime(2026, 9, 1, 0, 5)
        neg_actual = pos_actual
        flags = ["cross_month", "conflict"]
    else:  # 实际时刻冲突
        start, end = datetime(2026, 4, 17, 9, 12), datetime(2026, 4, 17, 9, 30)
        pos_actual = datetime(2026, 4, 17, 9, 21)
        neg_actual = pos_actual
        flags = ["same_hour", "conflict"]

    def window_body(conflict=False):
        if conflict:
            return dict(entries=[dict(start=_fmt(start), end=_fmt(end)),
                                 dict(start=_fmt(start - timedelta(hours=2)),
                                      end=_fmt(end - timedelta(hours=2)))],
                        conflict=True)
        return dict(start=_fmt(start), end=_fmt(end))

    def actual_body(actual, conflict=False):
        if conflict:
            # 两个允许版本必须给出不同业务结论：一个在窗口内、一个在窗口外。
            return dict(entries=[dict(actual=_fmt(pos_actual)),
                                 dict(actual=_fmt(end + timedelta(minutes=2)))],
                        conflict=True)
        if actual is None:
            return dict(actual="", missing=True)
        return dict(actual=_fmt(actual))

    answer_side = pair % 2
    order = list(range(5))
    random.Random(rng.randrange(1 << 30)).shuffle(order)
    rows = []
    for side in (0, 1):
        if kind_pair == "answerable":
            answerable = True
            actual = pos_actual if side == answer_side else neg_actual
        else:
            answerable = (side == answer_side)
            actual = pos_actual if answerable else neg_actual
        if actual is not None and _parse(_fmt(start)) <= _parse(_fmt(actual)) <= _parse(_fmt(end)):
            claim = "在时段内"
        else:
            claim = "在时段外"
        relation = ("恰在起点" if actual == start else
                    "恰在终点" if actual == end else
                    "早于起点" if actual is not None and actual < start else
                    "晚于终点" if actual is not None and actual > end else
                    "介于两端之间" if actual is not None else "实际时刻未填写")
        if not answerable:
            claim = "证据不足"
            relation = ("窗口记录存在两条同等有效、无优先规则的区间" if kind_pair == "answerable_vs_conflict"
                        and pair == 6 else
                        "实际收件时刻栏未填写" if kind_pair == "answerable_vs_missing"
                        else "实际时刻记录存在两条同等有效、无优先规则的值")
        window = window_body(conflict=(not answerable and pair == 6))
        actual_body_v = actual_body(actual, conflict=(not answerable and pair == 7))
        records = [(window_role, window, subject, batch),
                   (actual_role, actual_body_v, subject, batch),
                   (window_role, dict(start=_fmt(start - timedelta(days=1)),
                                      end=_fmt(end - timedelta(days=1))),
                    subject, f"{BATCHES['time'][(pair + 1) % 8]}"),
                   (actual_role, dict(actual=_fmt(start - timedelta(minutes=5))),
                    f"{SUBJECT_PREFIX['time']}{699 + pair * 3:03d}", batch),
                   ("时钟说明", {"text": "本批记录使用同一时区，精确到分钟。"}, subject, batch)]
        catalog, body_map = _catalog_order(records, order)
        required_ids = [c["id"] for c in catalog
                        if c["role"] in (window_role, actual_role)
                        and c["subject"] == subject and c["batch"] == batch]
        if answerable:
            reason = (f"{window_role}窗口为 {_fmt(start)} 至 {_fmt(end)}（含两端），"
                      f"{actual_role}实际收件为 {_fmt(actual)}，{relation}，因此{claim}。")
            facts = [f"窗口 {_fmt(start)} 至 {_fmt(end)}", f"实际 {_fmt(actual)}"]
            missing = None
        else:
            if kind_pair == "answerable_vs_missing":
                reason = f"{actual_role}的实际收件时刻栏未填写，无法判断是否在窗口内，因此证据不足。"
                missing = dict(record_role=actual_role, field="actual", kind="missing")
                facts = [f"{actual_role}实际时刻未填写"]
            elif pair == 6:
                reason = (f"{window_role}记录有两条同等有效的窗口（{_fmt(start)} 至 "
                          f"{_fmt(end)}，以及 {_fmt(start - timedelta(hours=2))} 至 "
                          f"{_fmt(end - timedelta(hours=2))}），无优先规则，"
                          f"无法唯一判断收件是否在窗口内，因此证据不足。")
                missing = dict(record_role=window_role, field="start/end", kind="conflict")
                facts = [f"{window_role}存在两条同等窗口"]
            else:
                reason = (f"{actual_role}记录有两条同等有效的实际时刻（{_fmt(pos_actual)} 与 "
                          f"{_fmt(end + timedelta(minutes=2))}），无优先规则，"
                          f"无法唯一判断收件是否在窗口内，因此证据不足。")
                missing = dict(record_role=actual_role, field="actual", kind="conflict")
                facts = [f"{actual_role}存在两条同等实际时刻"]
        item = dict(case_id=f"time-{pair + 1:02d}-{'ab'[side]}",
                    group_id=f"time-{pair + 1:02d}", category="time",
                    question=question, choices=list(choices), catalog=catalog)
        key = dict(answerability=("answerable" if answerable else missing["kind"]),
                   expected_claim=claim, acceptable_claims=[claim],
                   sufficient_sets=[sorted(required_ids)],
                   required_facts=facts, missing_or_conflict=missing,
                   relation=relation, time_flags=flags,
                   time_start=_fmt(start), time_end=_fmt(end),
                   time_actual=(_fmt(actual) if actual is not None else None),
                   reference_reason=reason,
                   template_id=pair % 4, pair_kind=kind_pair, homonymous=True)
        rows.append((item, body_map, key))
    return rows


def _current_pair(pair, rng):
    subject, batch = _subject("current", pair), _batch("current", pair)
    role1, role2 = CURRENT_ROLE_PAIRS[pair % 4]
    choices = _choices("current", rng)
    question = CURRENT_TEMPLATES[pair % 4].format(subject=subject, batch=batch,
                                                  role1=role1, role2=role2)
    kind_pair = ("answerable" if pair < 4 else
                 "answerable_vs_missing" if pair < 6 else
                 "answerable_vs_conflict")
    box, count = f"{chr(83 + pair % 6)}{40 + pair}", 12 + pair * 2
    other_box = f"{chr(84 + pair % 6)}{50 + pair}"
    answer_side = pair % 2
    order = list(range(5))
    random.Random(rng.randrange(1 << 30)).shuffle(order)
    rows = []
    for side in (0, 1):
        if kind_pair == "answerable":
            answerable = True
            same = side == answer_side
            box2, count2 = (box, count) if same else (
                (other_box, count) if pair % 2 else (box, count + 2))
        else:
            answerable = side == answer_side
            box2, count2 = box, count
        if answerable:
            claim = "相符" if (box2 == box and count2 == count) else "有差异"
            reason = (f"{role1}箱号 {box}、{count} 件，{role2}箱号 {box2}、"
                      f"{count2} 件，因此{claim}。")
            missing = None
            side1 = dict(box=box, count=count)
            side2 = dict(box=box2, count=count2)
            facts = [f"{role1}箱号{box}，{count}件", f"{role2}箱号{box2}，{count2}件"]
        else:
            claim = "证据不足"
            if kind_pair == "answerable_vs_missing":
                side1 = dict(box=box, count=count)
                side2 = dict(box=box, count=None, missing=True)
                reason = f"{role2}的件数栏未填写，无法核对两端件数，因此证据不足。"
                missing = dict(record_role=role2, field="count", kind="missing")
                facts = [f"{role2}件数未填写"]
            else:
                side1 = dict(box=box, count=count)
                side2 = dict(entries=[dict(box=box, count=count),
                                      dict(box=other_box, count=count)],
                             conflict=True)
                reason = (f"{role2}同一凭证有两行分别写箱号 {box} 与 {other_box}，"
                          f"件数均为 {count}，无优先规则，因此证据不足。")
                missing = dict(record_role=role2, field="box", kind="conflict")
                facts = [f"{role2}存在两条同等记录"]
        records = [(role1, side1, subject, batch), (role2, side2, subject, batch),
                   (role1, dict(box=other_box, count=count),
                    subject, f"{BATCHES['current'][(pair + 1) % 8]}"),
                   (role2, dict(box=box, count=count + 3),
                    f"{SUBJECT_PREFIX['current']}{699 + pair * 3:03d}", batch),
                   ("登记说明", {"text": "本批记录使用同一套登记字段。"}, subject, batch)]
        catalog, body_map = _catalog_order(records, order)
        required_ids = [c["id"] for c in catalog
                        if c["role"] in (role1, role2) and c["subject"] == subject
                        and c["batch"] == batch]
        item = dict(case_id=f"current-{pair + 1:02d}-{'ab'[side]}",
                    group_id=f"current-{pair + 1:02d}", category="current",
                    question=question, choices=list(choices), catalog=catalog)
        key = dict(answerability=("answerable" if answerable else missing["kind"]),
                   expected_claim=claim, acceptable_claims=[claim],
                   sufficient_sets=[sorted(required_ids)],
                   required_facts=facts,
                   missing_or_conflict=missing, relation="箱号与件数",
                   reference_reason=reason,
                   template_id=pair % 4, pair_kind=kind_pair, homonymous=True)
        rows.append((item, body_map, key))
    return rows


def build():
    cfg = load_config()
    rng = random.Random(cfg["seeds"]["generation"])
    public, bodies, keys, meta = [], {}, {}, {}
    pairs = []
    for category, builder in (("three", _three_pair), ("time", _time_pair),
                              ("current", _current_pair)):
        for pair in range(8):
            rows = builder(pair, random.Random(cfg["seeds"]["generation"] + pair * 17))
            pairs.append(rows)
            for item, body_map, key in rows:
                if any(p["case_id"] == item["case_id"] for p in public):
                    raise R12Error("题号重复")
                public.append(item)
                bodies[item["case_id"]] = body_map
                keys[item["case_id"]] = key
                flag = any(b.get("missing") or b.get("conflict")
                           for b in body_map.values())
                key["structured_flag"] = flag
                meta[item["case_id"]] = dict(category=category,
                                             group_id=item["group_id"],
                                             template_id=key["template_id"],
                                             pair_kind=key["pair_kind"],
                                             option_order=list(item["choices"]),
                                             structured_flag=flag)
    if len(public) != 48 or len(keys) != 48:
        raise R12Error("题量不符")
    return public, bodies, keys, meta, pairs


def _normalize_question(text):
    text = SUBJECT.sub("<S>", text)
    text = BATCH.sub("<B>", text)
    return re.sub(r"[^一-龥]", "", text)


def dev_questions():
    """本轮随附开发示例（禁止并入正式验收）；用于模板隔离查重。"""
    path = Path("C:/deepseek/work/r12/inputs/R12-开发示例与自检预期.json")
    if not path.is_file():
        return []
    data = load(path)
    return [g["question"] for g in data.get("groups") or []]


def opened_questions():
    out = {}
    for path in [R10 / "cases.json", R10 / "keys.json"]:
        if path.name == "cases.json" and path.is_file():
            out[str(path)] = [x["question"] for x in load(path)]
    for name in ("r7", "r8", "r9"):
        path = Path("C:/deepseek/fwmap-qwen-" + name) / "cases.json"
        if path.is_file():
            out[str(path)] = [x["question"] for x in load(path)]
    r6 = Path("C:/deepseek/work/r6/accept/new24-cases.jsonl")
    if r6.is_file():
        out[str(r6)] = [json.loads(line)["question"] for line in
                        r6.read_text(encoding="utf-8-sig").splitlines() if line.strip()]
    try:
        from . import r11_inputs
        out["r11_inputs"] = [x["question"] for x in r11_inputs.fresh()]
    except Exception:                                          # noqa: BLE001
        pass
    dev = dev_questions()
    if dev:
        out["r12_dev"] = dev
    return out


def collision_report(public):
    """题面模板与已开封题/开发示例的碰撞处置清单（不修改冻结题）。"""
    opened = {}
    for source, questions in opened_questions().items():
        for q in questions:
            opened.setdefault(_normalize_question(q), []).append(source)
    errors, warnings = [], []
    dev = dev_questions()
    dev_norm = {_normalize_question(q) for q in dev}
    dev_roles = {}
    path = Path("C:/deepseek/work/r12/inputs/R12-开发示例与自检预期.json")
    if path.is_file():
        for g in load(path).get("groups") or []:
            dev_roles[tuple(sorted({c["role"] for c in g.get("catalog") or []}))] = g["id"]
    for p in public:
        norm = _normalize_question(p["question"])
        if norm in opened:
            errors.append(dict(case_id=p["case_id"], source=opened[norm]))
        if norm in dev_norm:
            errors.append(dict(case_id=p["case_id"], source=["r12_dev"]))
        roles = tuple(sorted({c["role"] for c in p["catalog"]}))
        if roles in dev_roles:
            warnings.append(dict(case_id=p["case_id"], dev=dev_roles[roles],
                                 disposition="角色组合与开发示例相同；题面模板不同，"
                                             "记录为可接受，但不得把该组合当作独立模板。"))
    return dict(errors=errors, warnings=warnings)



def audit(public, bodies, keys, meta, pairs):
    cfg = load_config()
    if len(public) != 48 or len({p["case_id"] for p in public}) != 48:
        raise R12Error("题目数量或 ID 唯一性不符")
    answerable = sum(keys[p["case_id"]]["answerability"] == "answerable" for p in public)
    missing = sum(keys[p["case_id"]]["answerability"] == "missing" for p in public)
    conflict = sum(keys[p["case_id"]]["answerability"] == "conflict" for p in public)
    if (answerable, missing, conflict) != (36, 6, 6):
        raise R12Error(f"答案分布不符 {answerable}/{missing}/{conflict}")
    homonymous = 0
    for rows in pairs:
        (a, ba, ka), (b, bb, kb) = rows
        if a["question"] != b["question"] or a["choices"] != b["choices"]:
            raise R12Error("同组题面或选项不同")
        if [c["id"] for c in a["catalog"]] != [c["id"] for c in b["catalog"]]:
            raise R12Error("同组目录编号不同")
        changed = {eid for eid in ba if ba[eid] != bb[eid]}
        if len(changed) != 1:
            raise R12Error(f"同组变化记录数不为 1：{a['case_id']}")
        if ka["expected_claim"] == kb["expected_claim"]:
            raise R12Error("同组结论未翻转")
        need = set(ka["sufficient_sets"][0])
        if need != set(kb["sufficient_sets"][0]):
            raise R12Error("同组充分证据集合不同")
        if len(need) > cfg["data"]["max_reads"]:
            raise R12Error("充分证据超过读取预算")
        if not need <= set(ba):
            raise R12Error("充分证据引用不存在的记录")
        if not changed <= need:
            raise R12Error("变化记录不在必要证据内")
        # 目录可区分性：每个必要角色至少有一条目标主体/批次记录，干扰项至少有一项元数据不同。
        target_subject = SUBJECT.search(a["question"])[0]
        target_batch = BATCH.search(a["question"].replace(target_subject, ""))[0]
        for c in a["catalog"]:
            if c["id"] in need:
                if (c["subject"], c["batch"]) != (target_subject, target_batch):
                    raise R12Error("必要记录主体/批次不符")
            else:
                if c["subject"] == target_subject and c["batch"] == target_batch:
                    # 同主体同批次的干扰只允许是登记说明等非必要角色
                    if c["role"] in [x["role"] for x in a["catalog"] if x["id"] in need]:
                        raise R12Error("干扰记录与必要角色不可区分")
        required_roles = {c["role"] for c in a["catalog"] if c["id"] in need}
        distractor_roles = {c["role"] for c in a["catalog"] if c["id"] not in need}
        if required_roles & distractor_roles:
            homonymous += 1
    if homonymous < cfg["data"]["min_homonymous_pairs"]:
        raise R12Error(f"同名干扰对不足 {homonymous}")
    # 每类模板数 ≥4，且题面与已开封题/开发示例归一化后不重复。
    by_cat = collections.defaultdict(set)
    for p in public:
        by_cat[p["category"]].add(meta[p["case_id"]]["template_id"])
    for cat, ids in by_cat.items():
        if len(ids) < cfg["data"]["min_templates_per_category"]:
            raise R12Error(f"{cat} 模板数不足")
    collisions = collision_report(public)
    if collisions["errors"]:
        first = collisions["errors"][0]
        raise R12Error("题面与已开封题/开发示例模板重复："
                       + str(first["case_id"]) + " <- " + str(first["source"]))
    audit_time_truth(public, bodies, keys)
    for p in public:
        k = keys[p["case_id"]]
        if k["expected_claim"] not in p["choices"]:
            raise R12Error("结论不在选项中：" + p["case_id"])
        if set(p["choices"]) != set(OPTIONS[p["category"]]):
            raise R12Error("选项集合不符：" + p["case_id"])
        if len(p["catalog"]) != 5:
            raise R12Error("目录记录数不符：" + p["case_id"])
        if set(bodies[p["case_id"]]) != {c["id"] for c in p["catalog"]}:
            raise R12Error("正文与目录不一致：" + p["case_id"])
        if k["answerability"] != "answerable":
            if not k["missing_or_conflict"]:
                raise R12Error("不足题缺少缺失/冲突说明：" + p["case_id"])
            proof = k["missing_or_conflict"]["record_role"]
            if not any(c["role"] == proof for c in p["catalog"]
                       if c["id"] in k["sufficient_sets"][0]):
                raise R12Error("不足题参考集合未包含证明记录：" + p["case_id"])
    flags = {cid: bool(keys[cid].get("structured_flag"))
             for cid in keys}
    answerable_flags = sum(1 for p in public
                           if p["category"] == "time"
                           and keys[p["case_id"]].get("structured_flag"))
    return dict(cases=len(public), answerable=answerable, missing=missing,
                conflict=conflict, homonymous_pairs=homonymous,
                templates={cat: len(ids) for cat, ids in by_cat.items()},
                structured_flag_cases=sum(flags.values()),
                structured_flag_time=answerable_flags,
                structured_flag_note="缺失/冲突题正文带 missing/conflict 结构化标记，"
                                     "读取器据此生成缺口提示；纯文本识别能力须另测，"
                                     "不得与结构化工具标记辅助混写。",
                template_collisions=collisions["errors"],
                template_warnings=collisions["warnings"])


def time_conclusions(start, end, actuals):
    """对每个允许版本分别求业务结论；只有结论不唯一才允许判“证据不足”。"""
    lo, hi = _parse(start), _parse(end)
    out = set()
    for value in actuals:
        if value in (None, ""):
            out.add("unknown")
        else:
            at = _parse(value)
            out.add("在时段内" if lo <= at <= hi else "在时段外")
    return out


def audit_time_truth(public, bodies, keys):
    for p in public:
        if p["category"] != "time":
            continue
        cid = p["case_id"]
        k = keys[cid]
        flags = set(k["time_flags"])
        if "cross_month" in flags and "cross_year" in flags:
            raise R12Error("时间标志冲突")
        if k["answerability"] == "answerable":
            lo, hi, at = _parse(k["time_start"]), _parse(k["time_end"]), _parse(k["time_actual"])
            if lo > hi:
                raise R12Error("窗口起止顺序非法")
            want = "在时段内" if lo <= at <= hi else "在时段外"
            if k["expected_claim"] != want:
                raise R12Error("时间真值与结论不符：" + cid)
            continue
        mc = k.get("missing_or_conflict")
        if mc is None:
            raise R12Error("不足题缺少说明：" + cid)
        proof = None
        for eid in k["sufficient_sets"][0]:
            if bodies[cid][eid].get("role") == mc["record_role"]:
                proof = bodies[cid][eid]
                break
        if proof is None:
            raise R12Error("不足题参考集合缺少证明记录：" + cid)
        if mc["kind"] == "missing":
            if proof.get("actual") not in (None, ""):
                raise R12Error("缺失题证明记录并非空值：" + cid)
            continue
        if mc["field"] == "actual":
            actuals = [e.get("actual") for e in proof.get("entries") or []]
            conclusions = time_conclusions(k["time_start"], k["time_end"], actuals)
        else:
            conclusions = set()
            for entry in proof.get("entries") or []:
                conclusions |= time_conclusions(entry["start"], entry["end"],
                                                [k["time_actual"]])
        if len(conclusions) < 2:
            raise R12Error("时间冲突题的允许版本结论唯一，应判可判定：" + cid)
    covered = set()
    for p in public:
        if p["category"] == "time":
            covered.update(keys[p["case_id"]]["time_flags"])
    for flag in ("at_start", "at_end", "minus_one", "plus_one",
                 "cross_hour", "cross_month", "cross_year"):
        if flag not in covered:
            raise R12Error("时间覆盖缺失：" + flag)


def prepare():
    if (ROOT / "freeze.json").exists():
        raise FileExistsError("R12 已冻结，禁止覆盖：" + str(ROOT))
    cfg = load_config()
    public, bodies, keys, meta, pairs = build()
    counts = audit(public, bodies, keys, meta, pairs)
    ROOT.mkdir(parents=True, exist_ok=True)
    save(ROOT / "r12_config.json", cfg)
    save(ROOT / "cases_public.json", public)
    save(ROOT / "bodies.json", bodies)
    save(ROOT / "keys.json", keys)
    save(ROOT / "meta.json", meta)
    save(ROOT / "template-dedup.json", dict(
        opened={k: len(v) for k, v in opened_questions().items()},
        collisions=counts["template_collisions"],
        warnings=counts["template_warnings"],
        option_orders={cid: meta[cid].get("option_order") for cid in meta},
        structured_flag_cases=counts["structured_flag_cases"],
        note="R12 题面按主体/批次归一化后与 R6–R11 已开封题及本轮开发示例无重复；"
             "每题至少 4 种模板，编号/数字替换不计为新模板。开发示例只用于查重，"
             "不并入正式验收；缺失/冲突题的结构化标记单独计数。"))
    (ROOT / "review-guide.md").write_text(RUBRIC, encoding="utf8")
    order = list(range(len(public)))
    random.Random(cfg["seeds"]["order"]).shuffle(order)
    save(ROOT / "order.json", [public[i]["case_id"] for i in order])
    print("R12 prepared", counts, flush=True)
    return counts


FROZEN_INPUTS = ("cases_public.json", "bodies.json", "keys.json", "meta.json",
                 "order.json")


def load_frozen(root=ROOT):
    """读取已冻结题面/正文/答案键；回放与重建不得重新生成题库。"""
    missing = [n for n in FROZEN_INPUTS if not (root / n).is_file()]
    if missing:
        raise FileNotFoundError("R12 冻结输入缺失：" + "、".join(missing))
    public = load(root / "cases_public.json")
    bodies = load(root / "bodies.json")
    keys = load(root / "keys.json")
    meta = load(root / "meta.json")
    order = load(root / "order.json")
    cases = {c["case_id"]: c for c in public}
    if len(public) != 48 or set(order) != set(cases):
        raise R12Error("冻结题面与顺序不一致")
    return dict(public=public, bodies=bodies, keys=keys, meta=meta,
                order=order, cases=cases)


def check_baseline(cfg=None):
    cfg = cfg or load_config()
    for name, expected in (("adapter_model.safetensors", cfg["r9_adapter_sha256"]),
                           ("adapter_config.json", cfg["r9_adapter_config_sha256"])):
        if digest(R9 / name) != expected:
            raise R12Error("R9 适配器摘要不符：" + name)
    if digest(R11 / "manifest.json") != cfg["r11_manifest_sha256"]:
        raise R12Error("R11 manifest 摘要不符")
    if digest(Path(cfg["repo_root"]) / "experiments/archive-review/r11/decisions.json") \
            != cfg["r11_decisions_sha256"]:
        raise R12Error("R11 decisions 摘要不符")
    return True


def verify():
    f = load(ROOT / "freeze.json")
    bad = [p for p, h in f["hashes"].items()
           if not Path(p).is_file() or digest(Path(p)) != h]
    if bad:
        raise R12Error("R12 冻结输入变化：" + "；".join(bad))
    return f


if __name__ == "__main__":
    prepare()




