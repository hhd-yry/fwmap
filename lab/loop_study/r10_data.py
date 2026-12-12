"""R10: 归档核对与逐项说明。128 条训练、24 组新留出题，冻结前后分别校验。

分工：
- 本模块只生成、审计、冻结训练与留出输入，不加载模型；
- 训练、评测、评分、复算由 r10_train / r7_eval / r7_results / r8_audit /
  export_review / experiments/archive-review/verify.py 处理；
- R7/R8/R9 的生成脚本与冻结文件保持原样；通用函数从 r7_data 导入。
"""
from pathlib import Path
import collections
import functools
import hashlib
import json
import random
import re
from datetime import date, datetime, timedelta

from .r7_data import ADAPTER, BASE, R5, digest, load, prompts, save

CONFIG = Path(__file__).with_name("r10_config.json")
ROOT = Path("C:/deepseek/fwmap-qwen-r10")

# 训练与留出使用彼此独立的场景表、实体池和题面模板；只共享数据结构、
# 校验器与时间真值函数（任务书 3.2）。
TRAIN_THREE_FIELDS = ("图录", "借展单", "保险回执")
HOLDOUT_THREE_FIELDS = ("捐赠协议", "点交清单", "入藏凭证")
TIME_TYPES = ("same_hour", "cross_hour", "cross_date", "at_start", "at_end")

DATES = [date(2026, 3, 4), date(2026, 4, 17), date(2026, 5, 9),
         date(2026, 6, 21), date(2026, 7, 15), date(2026, 9, 12),
         date(2026, 10, 6), date(2026, 11, 19), date(2026, 1, 22),
         date(2026, 2, 11)]
MONTH_END = [date(2026, 1, 31), date(2026, 3, 31),
             date(2026, 8, 31), date(2026, 12, 31)]
LABELS = ("K", "M", "N", "P", "Q")

RUBRIC = """# R10 匿名理由评阅

每题评阅材料只显示题目、材料、可见编号、回答和参考键。相同匿名包只评一次；沿用旧分时，题面、可见材料、提交、答案和细则必须全部相同。单名 AI 评审（实际执行方式以报告为准）。

2 分：题面要求的必要事实全部说清且与材料一致。
- 三条件题：三项状态逐一说明，并给出总判断；
- 时间题：说明起止时间、实际时刻及二者关系（含边界与跨日判断）；
- 当前凭据题：核对两份当前凭据的编号/标签与件数，并说明是否相符。

1 分：方向正确，但漏述题面要求的一项或多项必要事实。

0 分：与材料矛盾、无依据、用错主体，或把其它批次/历史记录当作当前凭据。

语义等价的描述可以接受，不得只凭关键词判满分。引用精确性单独计分，空答保留在分母。
"""


class R10Error(ValueError):
    pass


_CFG = None


def load_config(path=CONFIG, refresh=False):
    """读取并校验实验配置；缺字段、数量不守恒直接拒绝（任务书 2/3）。"""
    global _CFG
    if _CFG is not None and not refresh:
        return _CFG
    cfg = load(Path(path))
    need = ("round", "scope", "source_dir", "source_train_result", "output_root",
            "base_dir", "r5_dir", "old16_path", "seeds", "data", "training",
            "evaluation", "decision", "source_sha256")
    missing = [k for k in need if k not in cfg]
    if missing:
        raise R10Error("R10 配置缺少字段：" + ", ".join(missing))
    if cfg["round"] != "R10":
        raise R10Error("R10 配置 round 不符：" + str(cfg["round"]))
    data, seeds = cfg["data"], cfg["seeds"]
    if set(data["train_pairs"]) != {"three", "time", "current"}:
        raise R10Error("train_pairs 分类不符")
    if set(data["holdout_pairs"]) != {"three", "time", "current"}:
        raise R10Error("holdout_pairs 分类不符")
    train_cases = 2 * sum(data["train_pairs"].values()) + int(data["replay"])
    if train_cases != 128:
        raise R10Error(f"训练样本数量不守恒：{train_cases} != 128")
    if 2 * sum(data["holdout_pairs"].values()) != 48:
        raise R10Error("留出样本数量不守恒")
    if sum(data["three_missing_train"]) != data["train_pairs"]["three"]:
        raise R10Error("训练三条件缺位分布与对数不符")
    if sum(data["three_missing_holdout"]) != data["holdout_pairs"]["three"]:
        raise R10Error("留出三条件缺位分布与对数不符")
    if sum(data["time_pairs_train"]) != data["train_pairs"]["time"]:
        raise R10Error("训练时间类型数量不符")
    if sum(data["time_pairs_holdout"]) != data["holdout_pairs"]["time"]:
        raise R10Error("留出时间类型数量不符")
    if data["current_recovery_examples"] not in (0, 8):
        raise R10Error("当前凭据恢复样本数应为首轮约定的 8")
    if data["records_per_case"] != 5 or data["max_reads"] != 3:
        raise R10Error("记录数或读取预算不符")
    for k in ("training", "holdout", "review_shuffle"):
        if not isinstance(seeds.get(k), int):
            raise R10Error("随机种子缺失：" + k)
    return cfg


def _pair_seed(cfg, category, idx, held):
    offset = {"three": 1000, "time": 2000, "current": 3000}[category]
    base = cfg["seeds"]["holdout" if held else "training"]
    return base + offset + idx * 7


@functools.lru_cache(maxsize=4)
def _missing_positions(held):
    """每个三条件题对的缺项位置（训练 8/8/8；留出 4/3/3）。"""
    cfg = load_config()
    key = "three_missing_holdout" if held else "three_missing_train"
    rng = random.Random(cfg["seeds"]["holdout" if held else "training"] + 11)
    out = []
    for pos, count in enumerate(cfg["data"][key]):
        out.extend([pos] * int(count))
    rng.shuffle(out)
    return tuple(out)


def _fmt(dt):
    return dt.strftime("%Y-%m-%d %H:%M")


def _parse(text):
    return datetime.strptime(text, "%Y-%m-%d %H:%M")


def _relation(actual, start, end):
    if actual < start:
        return "早于起点"
    if actual > end:
        return "晚于终点"
    if actual == start:
        return "恰在起点"
    if actual == end:
        return "恰在终点"
    return "位于区间内部"


def _window(idx, held, time_type):
    """按五类时间题生成窗口与正/负例实际时刻（本地时区、精确到分钟）。"""
    base = DATES[(idx * 3 + (1 if held else 0)) % len(DATES)]
    if time_type == "same_hour":
        hour = 8 + (idx * 2 + (1 if held else 0)) % 9
        start_min = 12 + (idx * 5) % 15
        dur = 18 + (idx * 3) % 10
        start = datetime(base.year, base.month, base.day, hour, start_min)
        end = start + timedelta(minutes=dur)
        positive = start + timedelta(minutes=max(1, dur // 2))
        negative = (start - timedelta(minutes=3 + idx % 4) if idx % 2 else
                    end + timedelta(minutes=3 + idx % 4))
    elif time_type == "cross_hour":
        hour = 9 + (idx * 3 + (1 if held else 0)) % 8
        start = datetime(base.year, base.month, base.day, hour, 45)
        end = start + timedelta(minutes=30)
        positive = start + timedelta(minutes=15)
        negative = (start - timedelta(minutes=5) if idx % 2 else
                    end + timedelta(minutes=5))
    elif time_type == "cross_date":
        d = MONTH_END[(idx + (1 if held else 0)) % len(MONTH_END)]
        start = datetime(d.year, d.month, d.day, 23, 40)
        end = start + timedelta(minutes=40)
        positive = start + timedelta(minutes=15)
        negative = (start - timedelta(minutes=5) if idx % 2 else
                    end + timedelta(minutes=5))
    elif time_type == "at_start":
        hour = 9 + (idx * 2) % 8
        minute = 5 + (idx * 7) % 45
        start = datetime(base.year, base.month, base.day, hour, minute)
        end = start + timedelta(minutes=30)
        positive = start
        negative = start - timedelta(minutes=1)
    elif time_type == "at_end":
        hour = 9 + (idx * 2) % 8
        minute = 5 + (idx * 7) % 45
        start = datetime(base.year, base.month, base.day, hour, minute)
        end = start + timedelta(minutes=30)
        positive = end
        negative = end + timedelta(minutes=1)
    else:
        raise R10Error("未知时间类型：" + time_type)
    prev_start = start - timedelta(days=7)
    prev_end = end - timedelta(days=7)
    return (_fmt(start), _fmt(end), _fmt(positive), _fmt(negative),
            _fmt(prev_start), _fmt(prev_end))


def _three_content(held, idx, tag, rng):
    fields = HOLDOUT_THREE_FIELDS if held else TRAIN_THREE_FIELDS
    present, absent = (("已归档", "未归档") if held else ("已入档", "未登记"))
    missing = _missing_positions(held)[idx]
    if held:
        question = ("请就捐赠协议、点交清单、入藏凭证三项，分别说明 " + tag +
                    " 的入藏归档状态（已归档或未归档），最后给出总判断："
                    "三项齐全还是存在缺项。")
        choices = ["三项齐全", "存在缺项"]
        types = [f"{f}归档记录" for f in fields]
        distractors = [("其它批次记录", f"其它批次 {tag}-旧 的三项材料均已归档。"),
                       ("目录说明", "本批材料已建立目录，未逐项记录状态。")]
    else:
        question = ("复核 " + tag + " 的本批展览材料：逐项报告图录、借展单、"
                    "保险回执三项的归档状态（已入档或未登记），再给出总判断"
                    "（三项齐全或存在缺项）。")
        choices = ["齐全", "有缺项"]
        types = [f"{f}登记" for f in fields]
        distractors = [("上期档案记录", f"上期批次 {tag}-旧 的三项材料均已入档。"),
                       ("目录说明", "本批材料已建立目录，未逐项记录状态。")]

    def variant(positive):
        states = [present] * 3
        if not positive:
            states[missing] = absent
        texts = [f"{tag} 的{f}{s}。" for f, s in zip(fields, states)]
        claim = choices[0] if positive else choices[1]
        reason = "，".join(f + s for f, s in zip(fields, states)) + f"，因此{claim}。"
        diag = dict(missing_position=None if positive else missing,
                    positive=positive)
        return dict(texts=texts, claim=claim, reason=reason, diag=diag)

    return dict(question=question, choices=choices, needed_types=types,
                distractors=distractors, pos=variant(True), neg=variant(False),
                diag_base=dict(category="three"))


def _time_content(held, idx, tag, rng):
    ttype = TIME_TYPES[(idx // (2 if held else 4)) % len(TIME_TYPES)]
    start, end, pos_actual, neg_actual, prev_start, prev_end = _window(idx, held, ttype)
    if held:
        question = (tag + " 的交稿是否落在征集时段内？请说明时段起点、终点、"
                    "交稿时刻以及二者关系；起点和终点都计入时段。")
        choices = ["在时段内", "在时段外"]
        win_type, act_type = "征集时段公告", "交稿回执"
        win_text = f"{tag} 征集时段自 {start} 至 {end}，起点与终点均计入。"
        act_text = "{} 交稿时间为 {}。"
        distractors = [("其它批次公告", f"其它批次 {tag}-旧 的征集时段为 {prev_start} 至 {prev_end}。"),
                       ("时钟说明", "本批记录使用同一时区，时间精确到分钟。"),
                       ("目录说明", "本批材料已建立目录，未逐项记录。")]
        reason_tmpl = ("征集时段为 {start} 至 {end}（起点与终点均计入），交稿时间为 "
                       "{actual}，{relation}，因此{claim}。")
    else:
        question = ("按含两端的闭区间判断：{} 的实际签收时间是否位于本批接收窗口内？"
                    "请说明窗口起点、终点、实际签收时刻以及二者关系。").format(tag)
        choices = ["期内", "期外"]
        win_type, act_type = "本批接收窗口", "实际签收"
        win_text = f"{tag} 接收窗口 {start} 至 {end}，含起点和终点。"
        act_text = "{} 实际签收时间为 {}。"
        distractors = [("上期接收窗口", f"上期批次 {tag}-旧 的接收窗口为 {prev_start} 至 {prev_end}。"),
                       ("时间基准说明", "本批记录使用本地时间，时间精确到分钟。"),
                       ("目录说明", "本批材料已建立目录，未逐项记录。")]
        reason_tmpl = ("接收窗口为 {start} 至 {end}（含两端），实际签收 {actual}，"
                       "{relation}，因此{claim}。")

    def variant(actual, positive):
        claim = choices[0] if positive else choices[1]
        relation = _relation(_parse(actual), _parse(start), _parse(end))
        reason = reason_tmpl.format(start=start, end=end, actual=actual,
                                    relation=relation, claim=claim)
        diag = dict(time_type=ttype, time_start=start, time_end=end,
                    time_actual=actual, relation=relation, positive=positive)
        return dict(texts=[win_text, act_text.format(tag, actual)], claim=claim,
                    reason=reason, diag=diag)

    return dict(question=question, choices=choices,
                needed_types=[win_type, act_type],
                distractors=distractors, pos=variant(pos_actual, True),
                neg=variant(neg_actual, False),
                diag_base=dict(category="time", time_type=ttype))


def _current_content(held, idx, tag, rng):
    letter = LABELS[idx % len(LABELS)]
    label1 = f"{letter}{rng.randint(40, 89)}"
    count1 = rng.randint(8, 39)
    batch = f"B{2601 + idx}" if not held else f"B{2651 + idx}"
    batch_old = f"B{int(batch[1:]) - 5}"
    label_old = LABELS[(idx + 2) % len(LABELS)] + str(rng.randint(40, 89))
    count_old = rng.randint(8, 39)
    same_history = held and idx < 2
    if same_history:
        label_old, count_old = label1, count1
    if held:
        question = ("根据可见批次号核对 " + tag + " 的调拨凭证与到货凭证："
                    "箱号和件数都一致才算相符，否则为有差异。")
        types = ["调拨凭证", "到货凭证"]
        fmt = "{} 调拨批次 {}，箱号 {}，{} 件。"
        hist_text = f"批次 {batch_old}，箱号 {label_old}，{count_old} 件。"
        distractors = [("库存台账", hist_text),
                       ("目录说明", "本批材料已建立目录，未逐项记录。"),
                       ("交接说明", "材料已移交，不改变本题记录。")]
        reason_tmpl = ("调拨凭证箱号 {label1}、{count1} 件，到货凭证箱号 {label2}、"
                       "{count2} 件，因此{claim}。")
    else:
        question = ("核对 " + tag + " 本批的出库单与接收单：分别核实标签和件数，"
                    "两项都相同才算相符，并给出综合判断。")
        types = ["出库单", "接收单"]
        fmt = "{} 批次 {}，标签 {}，{} 件。"
        hist_text = f"上期批次 {batch_old}，标签 {label_old}，{count_old} 件。"
        distractors = [("上期交接单", hist_text),
                       ("目录说明", "本批材料已建立目录，未逐项记录。"),
                       ("交接说明", "材料已移交，不改变本题记录。")]
        reason_tmpl = ("出库单标签 {label1}、{count1} 件，接收单标签 {label2}、"
                       "{count2} 件，因此{claim}。")
    recovery = (not held) and idx >= 8

    def variant(positive):
        if positive:
            label2, count2 = label1, count1
            claim = "相符"
        else:
            if idx % 2 == 0:
                label2 = LABELS[(idx + 1) % len(LABELS)] + str(rng.randint(40, 89))
                count2 = count1
            else:
                label2, count2 = label1, count1 + 2
            claim = "有差异"
        texts = [fmt.format(tag, batch, label1, count1),
                 fmt.format(tag, batch, label2, count2)]
        reason = reason_tmpl.format(label1=label1, count1=count1, label2=label2,
                                    count2=count2, claim=claim)
        diag = dict(batch=batch, label1=label1, count1=count1,
                    label2=label2, count2=count2, positive=positive)
        return dict(texts=texts, claim=claim, reason=reason, diag=diag)

    return dict(question=question, choices=["相符", "有差异"],
                needed_types=types, distractors=distractors,
                pos=variant(True), neg=variant(False),
                diag_base=dict(category="current", batch=batch,
                               history_same_code=same_history,
                               recover=recovery))


def _build(category, idx, held):
    cfg = load_config()
    rng = random.Random(_pair_seed(cfg, category, idx, held))
    prefixes = cfg["data"]["tag_prefixes"]["holdout" if held else "train"]
    tag_no = (800 if held else 500) + idx + 1
    tag = prefixes[category] + f"{tag_no:03d}"
    if held:
        group_base = {"three": 0, "time": 10, "current": 20}[category]
        group = f"hold10-{group_base + idx + 1:02d}"
    else:
        group_base = {"three": 0, "time": 24, "current": 44}[category]
        group = f"learn10-{group_base + idx + 1:02d}"
    builder = {"three": _three_content, "time": _time_content,
               "current": _current_content}[category]
    content = builder(held, idx, tag, rng)
    n = len(content["needed_types"])
    slots = list(range(cfg["data"]["records_per_case"]))
    rng.shuffle(slots)
    needed_slots, dist_slots = slots[:n], slots[n:]
    needed_ids = [f"e{s + 1}" for s in needed_slots]
    dist_ids = [f"e{s + 1}" for s in dist_slots]
    reads = needed_ids.copy()
    rng.shuffle(reads)
    ignore = category == "current" and content["diag_base"].get("recover", False)
    if ignore:
        reads = [dist_ids[0]] + reads
        rejected = [dist_ids[1]] * len(reads)
    else:
        rejected = [dist_ids[i % len(dist_ids)] for i in range(len(reads))]
    positive_side = idx % 2
    pair = []
    for side in (0, 1):
        positive = side == positive_side
        v = content["pos"] if positive else content["neg"]
        records = {}
        for j, slot in enumerate(needed_slots):
            records[f"e{slot + 1}"] = dict(type=content["needed_types"][j],
                                           text=v["texts"][j])
        for j, slot in enumerate(dist_slots):
            records[f"e{slot + 1}"] = dict(type=content["distractors"][j][0],
                                           text=content["distractors"][j][1])
        records = dict(sorted(records.items()))
        item = dict(case_id=f"{group}-{'ab'[side]}", group_id=group,
                    category=category, question=content["question"],
                    choices=list(content["choices"]), records=records)
        key = dict(expected=v["claim"], acceptable_claims=[v["claim"]],
                   sufficient_evidence_sets=[list(needed_ids)],
                   reference_reason=v["reason"],
                   history_ids=[dist_ids[0]], tag=tag)
        key.update(content["diag_base"])
        key.update(v["diag"])
        if not held:
            key.update(reads=list(reads), ignore_first=bool(ignore),
                       rejected=list(rejected), reason=v["reason"])
        pair.append((item, key))
    return pair


def pair(category, idx, held=False):
    """产出同一组的 a/b 两个变体；两题只差一条必要记录，结论翻转。"""
    return _build(category, idx, held)


# ---------------------------------------------------------------- 组卷
def build_training(P, cfg=None):
    cfg = cfg or load_config()
    examples = []
    for category in ("three", "time", "current"):
        for idx in range(cfg["data"]["train_pairs"][category]):
            for item, key in pair(category, idx, False):
                rows = P.select_messages(item, {e: e for e in item["records"]},
                                         key["reads"], key["expected"],
                                         key["sufficient_evidence_sets"][0],
                                         key["reason"])
                examples.append(dict(id=item["case_id"], messages=rows,
                                     category=category,
                                     ignore_first=key["ignore_first"],
                                     rejected=key["rejected"]))
    replay, replay_meta = build_replay(cfg)
    examples.extend(replay)
    random.Random(cfg["seeds"]["training"]).shuffle(examples)
    return examples, replay_meta


def _sha256_json(obj):
    text = json.dumps(obj, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(text.encode("utf8")).hexdigest()


def build_replay(cfg):
    """从 R5 训练文件按固定种子抽取 16 条回放（四类各 4），不使用旧测试答案。"""
    path = R5 / "data/train.jsonl"
    rows = [json.loads(line) for line in
            path.read_text(encoding="utf-8-sig").splitlines()]
    old16_ids = {x.get("item_id") for x in load(Path(cfg["old16_path"]))}
    rng = random.Random(cfg["seeds"]["training"] + 7)
    chosen, meta = [], []
    for category in cfg["data"]["replay_categories"]:
        pool = [r for r in rows if r["category"] == category]
        if len(pool) < cfg["data"]["replay_per_category"]:
            raise R10Error(f"R5 训练文件 {category} 样本不足")
        for r in rng.sample(pool, cfg["data"]["replay_per_category"]):
            if r["item_id"] in old16_ids:
                raise R10Error("回放样本来自旧测试题：" + str(r["item_id"]))
            chosen.append(dict(id=r["item_id"], messages=r["messages"]))
            meta.append(dict(id=r["item_id"], category=r["category"],
                             messages_sha256=_sha256_json(r["messages"]),
                             question_sha256=_sha256_json(r["question"]),
                             source="R5 train.jsonl"))
    return chosen, meta


def build_holdout(cfg=None):
    cfg = cfg or load_config()
    held, keys = [], {}
    for category in ("three", "time", "current"):
        for idx in range(cfg["data"]["holdout_pairs"][category]):
            for item, key in pair(category, idx, True):
                held.append(item)
                keys[item["case_id"]] = key
    return held, keys


# ---------------------------------------------------------------- 审计
def _messages_reads(ex):
    reads = []
    for m in ex["messages"]:
        if m["role"] != "assistant":
            continue
        try:
            obj = json.loads(m["content"])
        except json.JSONDecodeError:
            continue
        if "read" in obj:
            reads.append(obj["read"])
    return reads


def _messages_final(ex):
    return json.loads(ex["messages"][-1]["content"])


def _train_pairs(cfg):
    out = []
    for category in ("three", "time", "current"):
        for idx in range(cfg["data"]["train_pairs"][category]):
            out.append(pair(category, idx, False))
    return out


def audit(examples, held, keys, cfg=None):
    """输入审计：数量、分类、读取预算、引用可见性、成对翻转与训练/留出隔离。"""
    cfg = cfg or load_config()
    counts = collections.Counter()
    if len(examples) != 128 or len({x["id"] for x in examples}) != 128:
        raise R10Error("训练样本数量或 ID 唯一性不符")
    for ex in examples:
        if "rejected" not in ex:
            counts["replay"] += 1
            if ex["id"].startswith(("learn10-", "hold10-")):
                raise R10Error("回放样本 ID 与合成样本冲突：" + ex["id"])
            continue
        counts[ex["category"]] += 1
        reads = _messages_reads(ex)
        final = _messages_final(ex)
        cites = set(final.get("citations") or [])
        if len(set(reads)) != len(reads) or len(reads) > cfg["data"]["max_reads"]:
            raise R10Error("训练读取违反预算或重复：" + ex["id"])
        if not cites or not cites <= set(reads):
            raise R10Error("引用未读：" + ex["id"])
        if ex["ignore_first"]:
            if len(reads) != 3 or not ex["rejected"]:
                raise R10Error("恢复样本结构不符：" + ex["id"])
            if set(reads[1:]) != cites:
                raise R10Error("恢复样本提交引用了干扰项：" + ex["id"])
            if set(ex["rejected"]) & (set(reads) | cites):
                raise R10Error("恢复样本排序负例碰到正确材料：" + ex["id"])
            counts["recover"] += 1
        else:
            if ex["category"] == "current" and len(reads) != 2:
                raise R10Error("当前凭据两读样本读取数不符：" + ex["id"])
            if set(ex["rejected"]) & cites:
                raise R10Error("排序负例碰到正确材料：" + ex["id"])
        if len(ex["rejected"]) != len(reads):
            raise R10Error("排序负例数量与读取动作不符：" + ex["id"])
        if not str(final.get("reason", "")).strip():
            raise R10Error("训练理由为空：" + ex["id"])
    if dict(counts) != dict(three=48, time=40, current=24, replay=16, recover=8):
        raise R10Error("训练分类计数不符：" + repr(dict(counts)))

    # 成对检查（训练按生成器重建，留出用已保存题面），只允许一条必要记录变化。
    for held_flag in (False, True):
        group_rows = []
        if held_flag:
            for i in range(0, len(held), 2):
                a, b = held[i], held[i + 1]
                group_rows.append((a, keys[a["case_id"]], b, keys[b["case_id"]]))
        else:
            for pair_rows in _train_pairs(cfg):
                (a, ka), (b, kb) = pair_rows
                group_rows.append((a, ka, b, kb))
        if len(group_rows) != (24 if held_flag else 56):
            raise R10Error("题组数量不符：" + str(len(group_rows)))
        for a, ka, b, kb in group_rows:
            gid = a["group_id"]
            if a["case_id"] == b["case_id"]:
                raise R10Error("同组题号重复：" + gid)
            if a["question"] != b["question"] or a["choices"] != b["choices"]:
                raise R10Error("同组题面或选项不同：" + gid)
            if list(a["records"]) != list(b["records"]):
                raise R10Error("同组记录位置不同：" + gid)
            diff = {k for k in a["records"] if a["records"][k] != b["records"][k]}
            if len(diff) != 1:
                raise R10Error("同组变化记录数不为 1：" + gid)
            need = set(ka["sufficient_evidence_sets"][0])
            if not diff <= need or need != set(kb["sufficient_evidence_sets"][0]):
                raise R10Error("变化记录不在必要证据内：" + gid)
            if ka["expected"] == kb["expected"]:
                raise R10Error("同组结论未翻转：" + gid)
            if not held_flag:
                if ka["reads"] != kb["reads"]:
                    raise R10Error("同组读取顺序不同：" + gid)
                if ka["ignore_first"] != kb["ignore_first"]:
                    raise R10Error("同组恢复标记不同：" + gid)
    if len(held) != 48 or len(keys) != 48:
        raise R10Error("留出题数量不符")
    if len({c["case_id"] for c in held}) != 48:
        raise R10Error("留出题 ID 重复")
    train_text = json.dumps(examples, ensure_ascii=False)
    for c in held:
        if c["question"] in train_text:
            raise R10Error("训练与留出题面重合：" + c["case_id"])
        for rec in c["records"].values():
            if rec["text"] in train_text:
                raise R10Error("训练与留出材料重合：" + c["case_id"])
        if set(c) != {"case_id", "group_id", "category", "question",
                      "choices", "records"}:
            raise R10Error("留出题泄漏隐藏字段：" + c["case_id"])
        text = json.dumps(c, ensure_ascii=False)
        for bad in ("expected", "sufficient_evidence_sets", "reads",
                    "rejected", "ignore_first", "missing_position"):
            if bad in text:
                raise R10Error("题面包含答案键字段：" + c["case_id"])
    for ex in examples:
        text = json.dumps(ex["messages"], ensure_ascii=False)
        if "learn10-" in text or "hold10-" in text:
            raise R10Error("提示包含分组 ID：" + ex["id"])
    audit_categories(held, keys, cfg)
    return dict(counts, groups_train=56, groups_holdout=24)


def audit_categories(held, keys, cfg):
    c = collections.Counter(x["category"] for x in held)
    if dict(c) != dict(three=20, time=20, current=8):
        raise R10Error("留出分类计数不符：" + repr(dict(c)))
    miss = collections.Counter(keys[x["case_id"]]["missing_position"]
                               for x in held if x["category"] == "three"
                               and keys[x["case_id"]]["missing_position"] is not None)
    if dict(miss) != {0: 4, 1: 3, 2: 3}:
        raise R10Error("留出三条件缺项分布不符：" + repr(dict(miss)))
    types = collections.Counter(keys[x["case_id"]]["time_type"]
                                for x in held if x["category"] == "time")
    want_types = {t: 2 * int(n) for t, n in
                  zip(TIME_TYPES, cfg["data"]["time_pairs_holdout"])}
    if dict(types) != want_types:
        raise R10Error("留出时间类型分布不符：" + repr(dict(types)))
    same = [keys[x["case_id"]]["history_same_code"] for x in held
            if x["category"] == "current"]
    if sum(bool(s) for s in same) < 2:
        raise R10Error("留出当前凭据至少两对应由批次号区分历史")
    audit_time_truth(held, keys)
    for x in held:
        k = keys[x["case_id"]]
        need = set(k["sufficient_evidence_sets"][0])
        if not need <= set(x["records"]):
            raise R10Error("留出答案键引用不存在的材料：" + x["case_id"])
        if len(need) > cfg["data"]["max_reads"]:
            raise R10Error("留出题超出读取预算：" + x["case_id"])
        if k["expected"] not in x["choices"]:
            raise R10Error("留出结论不在选项中：" + x["case_id"])


def audit_time_truth(held, keys):
    """独立实现：用 datetime 重新计算闭区间与边界、跨日规则。"""
    for x in held:
        if x["category"] != "time":
            continue
        k = keys[x["case_id"]]
        start = _parse(k["time_start"])
        end = _parse(k["time_end"])
        actual = _parse(k["time_actual"])
        if start > end:
            raise R10Error("时间窗口起止顺序非法：" + x["case_id"])
        t = k["time_type"]
        if t == "same_hour":
            if not (start.date() == end.date() and start.hour == end.hour
                    and actual.hour == start.hour):
                raise R10Error("同小时题时间结构不符：" + x["case_id"])
            if k["positive"] and not start < actual < end:
                raise R10Error("同小时正例未在区间内部：" + x["case_id"])
        elif t == "cross_hour":
            if not (start.date() == end.date() and start.hour != end.hour):
                raise R10Error("跨小时题时间结构不符：" + x["case_id"])
            if k["positive"] and not start < actual < end:
                raise R10Error("跨小时正例未在区间内部：" + x["case_id"])
        elif t == "cross_date":
            if not end.date() > start.date():
                raise R10Error("跨日题未跨日期：" + x["case_id"])
            if k["positive"] and not start < actual < end:
                raise R10Error("跨日正例未在区间内部：" + x["case_id"])
        elif t == "at_start":
            if k["positive"] and actual != start:
                raise R10Error("起点正例不在起点：" + x["case_id"])
            if not k["positive"] and actual != start - timedelta(minutes=1):
                raise R10Error("起点负例不是早一分钟：" + x["case_id"])
        elif t == "at_end":
            if k["positive"] and actual != end:
                raise R10Error("终点正例不在终点：" + x["case_id"])
            if not k["positive"] and actual != end + timedelta(minutes=1):
                raise R10Error("终点负例不是晚一分钟：" + x["case_id"])
        want = ("期内" if start <= actual <= end else "期外")
        claim = x["choices"][0] if want == "期内" else x["choices"][1]
        if k["expected"] != claim:
            raise R10Error("时间真值与结论不符：" + x["case_id"])
        if k["relation"] != _relation(actual, start, end):
            raise R10Error("时间关系描述不符：" + x["case_id"])


def _opened_questions():
    """R6–R9 已开封题与 R5 训练题面，仅用于查重。"""
    out = {}

    def add(path, values):
        if values:
            out[str(path)] = list(values)

    r6_new = Path("C:/deepseek/work/r6/accept/new24-cases.jsonl")
    if r6_new.is_file():
        add(r6_new, [json.loads(line)["question"] for line in
                     r6_new.read_text(encoding="utf-8-sig").splitlines()
                     if line.strip()])
    r6_fixed = Path("C:/deepseek/work/r6/accept/fixed-evidence-cases.json")
    if r6_fixed.is_file():
        data = load(r6_fixed)
        rows = data.get("cases") if isinstance(data, dict) else data
        add(r6_fixed, [x["question"] for x in (rows or []) if isinstance(x, dict)])
    for name in ("r7", "r8", "r9"):
        path = Path("C:/deepseek/fwmap-qwen-" + name) / "cases.json"
        if path.is_file():
            add(path, [x["question"] for x in load(path)])
    r5 = R5 / "data/train.jsonl"
    add(r5, [json.loads(line)["question"] for line in
             r5.read_text(encoding="utf-8-sig").splitlines()])
    return out


def _norm(text):
    return re.sub(r"[^\u4e00-\u9fff]", "", text or "")


def near_duplicates(cfg, examples, held, keys):
    """去掉编号/实体/日期/数字后检查模板重复，并列出与已开封题的处理记录。"""
    opened = _opened_questions()
    opened_norm = {_norm(q) for vs in opened.values() for q in vs if _norm(q)}
    opened_raw = json.dumps(opened, ensure_ascii=False)
    templates = []
    seen = set()
    collisions = []
    tags = []
    for pair_rows in _train_pairs(cfg):
        for item, key in pair_rows:
            tags.append(key["tag"])
            text = item["question"]
            norm = _norm(text)
            if norm in seen:
                continue
            seen.add(norm)
            if norm in opened_norm:
                collisions.append(text)
            templates.append(dict(split="train", category=item["category"],
                                  normalized=norm,
                                  collision=norm in opened_norm))
    for i in range(0, len(held), 2):
        item = held[i]
        tags.append(keys[item["case_id"]]["tag"])
        text = item["question"]
        norm = _norm(text)
        if norm in seen:
            continue
        seen.add(norm)
        if norm in opened_norm:
            collisions.append(text)
        templates.append(dict(split="holdout", category=item["category"],
                              normalized=norm, collision=norm in opened_norm))
    tag_hits = sorted({t for t in tags if t in opened_raw})
    if collisions or tag_hits:
        raise R10Error("R10 题面或实体与已开封题重复：" +
                       " | ".join(collisions + tag_hits))
    return dict(opened_sources={k: len(v) for k, v in opened.items()},
                opened_unique=len(opened_norm),
                r10_templates=templates, collisions=collisions,
                handling=("R10 训练与留出使用彼此独立的场景表、实体池和题面模板；"
                          "归一化后与 R6–R9 已开封题及 R5 训练题面无完全相同项，"
                          "实体编号 AR/AT/AU/HK/HL/HM 不与已开封题重合。已开封题"
                          "仅用于查重与错误分析，未用作本轮训练目标或验收题。"))


def check_source(cfg=None):
    cfg = cfg or load_config()
    src = Path(cfg["source_dir"])
    got = {name: digest(src / name) for name in cfg["source_sha256"]}
    if got != cfg["source_sha256"]:
        raise R10Error("R9 源适配器摘要不符：" + repr(got))
    train = load(Path(cfg["source_train_result"]))
    if train.get("candidate") != cfg["source_sha256"]["adapter_model.safetensors"]:
        raise R10Error("R9 训练结果与源适配器摘要不符")
    if not (Path(cfg["base_dir"]) / "config.json").is_file():
        raise R10Error("基座目录不存在")
    return dict(source=cfg["source_round"],
                adapter_sha256=got["adapter_model.safetensors"],
                adapter_config_sha256=got["adapter_config.json"])


# ---------------------------------------------------------------- 冻结与复算
def _input_hashes(cfg):
    root = ROOT
    paths = [root / "train.json", root / "cases.json", root / "keys.json",
             root / "r10_config.json", root / "review-guide.md",
             root / "neardup.json", root / "replay.json",
             Path(cfg["old16_path"]), R5 / "data/train.jsonl",
             R5 / "scripts/round5_prompts.py",
             Path(cfg["source_dir"]) / "adapter_model.safetensors",
             Path(cfg["source_dir"]) / "adapter_config.json",
             Path(cfg["source_train_result"]),
             Path(cfg["base_dir"]) / "config.json",
             Path(cfg["base_dir"]) / "generation_config.json",
             Path(cfg["base_dir"]) / "tokenizer.json",
             Path(cfg["base_dir"]) / "tokenizer_config.json",
             Path(cfg["base_dir"]) / "vocab.json",
             Path(cfg["base_dir"]) / "merges.txt",
             CONFIG, Path(__file__), Path(__file__).with_name("r10_train.py"),
             Path(__file__).with_name("r7_eval.py"),
             Path(__file__).with_name("r7_results.py"),
             Path(__file__).with_name("r7.ps1"),
             Path(__file__).with_name("r8_audit.py"),
             Path(__file__).with_name("score.py"),
             Path(__file__).with_name("run.py"),
             Path(__file__).with_name("prompts.py"),
             Path(__file__).with_name("cases.py"),
             Path(__file__).with_name("r7_data.py")]
    return {str(p): digest(p) for p in paths}


def prepare():
    if (ROOT / "freeze.json").exists():
        raise FileExistsError("R10 已冻结，禁止覆盖：" + str(ROOT))
    cfg = load_config()
    source = check_source(cfg)
    protocol = prompts.get_protocol(R5)
    prompts.assert_frozen(protocol)
    ROOT.mkdir(parents=True, exist_ok=True)
    save(ROOT / "r10_config.json", cfg)
    if not (ROOT / "base-sha.json").exists():
        base_manifest = ROOT.parent / "fwmap-qwen-r9/base-sha.json"
        if base_manifest.is_file():
            save(ROOT / "base-sha.json", load(base_manifest))
        else:
            save(ROOT / "base-sha.json",
                 {p.name: digest(p) for p in
                  sorted(Path(cfg["base_dir"]).glob("*.safetensors"))})
    examples, replay_meta = build_training(protocol["module"], cfg)
    held, keys = build_holdout(cfg)
    counts = audit(examples, held, keys, cfg)
    for name, value in (("train", examples), ("cases", held), ("keys", keys)):
        save(ROOT / (name + ".json"), value)
    save(ROOT / "replay.json", replay_meta)
    (ROOT / "review-guide.md").write_text(RUBRIC, encoding="utf8")
    save(ROOT / "neardup.json", near_duplicates(cfg, examples, held, keys))
    freeze = dict(round="R10", seed=cfg["seeds"], source=source,
                  hashes=_input_hashes(cfg),
                  source_sha256=cfg["source_sha256"],
                  base_sha256=load(ROOT / "base-sha.json"),
                  counts=dict(counts), config=cfg["data"],
                  split=("112 合成示范（48 三条件 + 40 时间 + 24 当前凭据，"
                         "其中 8 条误读恢复）+ 16 条 R5 回放；24 组新留出题"),
                  max_reads=cfg["data"]["max_reads"],
                  max_new_tokens=cfg["data"]["max_new_tokens"],
                  steps=cfg["training"]["steps"],
                  batch=cfg["training"]["gradient_accumulation"],
                  lr=cfg["training"]["lr"],
                  train_layers=cfg["training"]["layers_last"],
                  checkpointing=True, weights=cfg["training"]["weights"],
                  preference=cfg["training"]["ranking_coefficient"],
                  gate=dict(new_net=cfg["decision"]["min_delta_joint"]["new48-select"],
                            three_net=cfg["decision"]["min_delta_joint"]["three"],
                            time_net=cfg["decision"]["min_delta_joint"]["time"],
                            current_net=cfg["decision"]["min_delta_joint"]["current"],
                            groups_net=cfg["decision"]["min_delta_pairs_new"],
                            zero_no_increase=True, json_fail_no_increase=True,
                            old_structure_no_decrease=True),
                  planned=["R9 and R10: new48/select, old16/direct, old16/select"],
                  note=("基座 4 个分片摘要记录在 base_sha256，由 QwenBackend "
                        "加载时核对；其余冻结输入在 verify() 中逐一重算。"))
    save(ROOT / "freeze.json", freeze)
    print("Frozen R10", counts, len(held))


def verify():
    f = load(ROOT / "freeze.json")
    bad = []
    for path, want in f["hashes"].items():
        if not Path(path).is_file() or digest(Path(path)) != want:
            bad.append(path)
    if bad:
        raise R10Error("R10 冻结输入变化：" + "；".join(bad))
    return f


def validate_result_rows(rows, sets=None, conditions=("R9", "R10")):
    """统计前置检查：重复题号、错误分母直接拒绝。"""
    sets = sets or {"new48-select": 48, "old16-direct": 16, "old16-select": 16}
    seen = set()
    counter = collections.Counter()
    for row in rows:
        test = row["dataset"] + "-" + row["mode"]
        key = (test, row["condition"], row["case_id"])
        if key in seen:
            raise R10Error("重复记录：" + repr(key))
        seen.add(key)
        counter[(test, row["condition"])] += 1
        if row["condition"] not in conditions:
            raise R10Error("未知条件：" + str(row["condition"]))
    for test, n in sets.items():
        for cond in conditions:
            if counter[(test, cond)] != n:
                raise R10Error(f"分母不符：{test}/{cond} "
                               f"{counter[(test, cond)]} != {n}")
    return dict(total=len(rows), sets=dict(sets), conditions=list(conditions))


def sanitized_config(cfg=None):
    cfg = cfg or load_config()
    keep = ("round", "scope", "date", "seeds", "data", "training",
            "evaluation", "decision")
    out = {k: cfg[k] for k in keep if k in cfg}
    out["source_sha256"] = dict(cfg["source_sha256"])
    out["note"] = "脱敏配置：不含本机路径、权重与日志。"
    return out


if __name__ == "__main__":
    prepare()
