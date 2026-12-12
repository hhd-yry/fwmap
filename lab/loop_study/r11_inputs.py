"""Synthetic document exercises. Inference never needs a reference key."""
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path
import random

from .cases import _make_case
from .r7_data import load, digest

R9_SHA = "4c7f47a366d57d64f57ea652b5181eb315f5765d8f657add5e8911e63dd0ece6"
R9_CONFIG = "13dbf709236088e004a0820824ae97d783922344e30242d3f80499f14b3f8f23"
R10 = Path("C:/deepseek/fwmap-qwen-r10")
R9 = Path("C:/deepseek/fwmap-qwen-r9/candidate")
ROOT = Path("C:/deepseek/fwmap-qwen-r11")
ARCHIVE_SHA = "a688f99948262c454022c1ff8fe5df3fbf502c63b52f686f2b497ccb2d8a96f0"
CASES_SHA = "2ae6851a5464e5aa680371cc8b278507de9b932cd998c140a92bff97d2c74dc5"


def archive():
    files = sorted((R10 / "evaluation/R9/runs").glob("hold10-*-select.json"))
    if (len(files) != 48 or sha256("".join(map(digest, files)).encode()).hexdigest() != ARCHIVE_SHA
            or digest(R10 / "cases.json") != CASES_SHA):
        raise ValueError("R10 原始 R9 轨迹或题面与验收快照不一致")
    cases = load(R10 / "cases.json")
    for raw, file in zip(cases, files, strict=True):
        yield _make_case(dataset="new48", template="R10", mode_policy=["select"], **raw), load(file)


def _example(group, change):
    idx = group % 4
    tag = f"PR{510 + group}"
    extra = ("目录说明", "材料目录已整理，无业务字段。")
    if group < 4:
        fields = [("场地申请", "签到单", "照片"), ("定稿", "授权书", "排版样张"),
                  ("行程单", "车票", "住宿单"), ("样件清单", "借条", "移交单")][idx]
        q = ["逐一检查{}的{}，每项都要报告归档情况，最后判断是否齐全。",
             "{}的出版档案完整吗？请分项说明{}是否归档，并汇总。",
             "请为{}核对差旅凭据。应有{}，无论缺哪项都要列全三项状态和总判断。",
             "核查{}的移交档案中{}的归档情况。分别列出三项状态，再判断整体情况。"][idx]
        rec = []
        for j, field in enumerate(fields):
            state = "未归档" if change and j == (idx + 1) % 3 else "已归档"
            rec.append((field + "归档记录", f"{tag} 的{field}{state}。"))
        rec.extend([("旧版存根", "前一批次的材料全部齐全。"), extra])
        return "three", q.format(tag, "、".join(fields)), ["三项齐全", "存在缺项"], rec
    if group < 8:
        q = ["{}的交稿回执是否在公告时段内？请列出起止、实际时间和比较结果，含两端。",
             "评审{}跨月交稿是否准时，写明开始、结束、交稿三个时刻与关系，含两端。",
             "对于{}，把交稿时刻和征集公告的起止时间进行核对并写明三者。两端均有效。",
             "复查{}的接收时段，按闭区间说明最早、最晚及交稿的具体时间并下结论。"][idx]
        start = datetime.fromisoformat(["2026-12-31 23:49", "2026-02-28 23:55",
                                        "2026-12-07 17:43", "2026-10-23 11:28"][idx])
        end = start + timedelta(minutes=25)
        actual = (end + timedelta(minutes=int(change)) if idx % 2
                  else start - timedelta(minutes=int(change)))
        rec = [("征集时段公告", f"{tag} 征集时段自 {start:%Y-%m-%d %H:%M} 至 {end:%Y-%m-%d %H:%M}，起点与终点均计入。"),
               ("交稿回执", f"{tag} 交稿时间为 {actual:%Y-%m-%d %H:%M}。"),
               ("上一期回执", "上一期的交稿已完成。"), ("时钟说明", "本批按同一时区记录。"), extra]
        return "time", q.format(tag), ["在时段内", "在时段外"], rec
    q = ["请对照{}的调拨凭证与到货凭证。逐张列箱号、件数，两项相同才算相符。",
         "为{}核实入库数量和箱号。调拨与到货两方的箱号和件数都要给出，再判断有无差异。",
         "{}的到货可以和调拨对上吗？请同时列明两端件数和箱号并判定。",
         "比较{}的调拨和到货，分别报告箱号、件数，两者均一致才算相符。"][idx]
    batch, box, n = 307 + idx, 63 + idx, [23, 9, 15, 41][idx]
    second = ("J" if change and idx % 2 else "U") + str(box)
    count = n + int(change and idx % 2 == 0)
    rec = [("调拨凭证", f"{tag} 调拨批次 Z{batch}，箱号 U{box}，{n} 件。"),
           ("到货凭证", f"{tag} 调拨批次 Z{batch}，箱号 {second}，{count} 件。"),
           ("到货凭证", f"PR{610+group} 调拨批次 Z{batch+50}，箱号 X12，8 件。"),
           ("运输说明", "中途未拆箱。"), extra]
    return "current", q.format(tag), ["相符", "有差异"], rec


def fresh():
    rng = random.Random(111212)
    sides = [False, True] * 6
    rng.shuffle(sides)
    for g, side in enumerate(sides):
        order = rng.sample(range(5), 5)
        group = f"trial-{g+1:02d}"
        for suffix, change in zip("ab", (side, not side)):
            kind, question, choices, records = _example(g, change)
            if g % 2:
                choices.reverse()
            yield _make_case(case_id=f"{group}-{suffix}", dataset="trial24",
                             template="R11", group_id=group, category=kind, question=question,
                             choices=choices, records={f"e{i}": dict(type=records[j][0], text=records[j][1])
                                                      for i, j in enumerate(order, 1)},
                             mode_policy=["select"])
