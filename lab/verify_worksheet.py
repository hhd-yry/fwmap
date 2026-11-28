"""核对独立复核工作表：题号映射、题干、合法取值、原始记录是否与基线一致。

    py -3 lab/verify_worksheet.py "路径\fwbench-16题独立复核工作表.md"

只读：不修改工作表，不调用模型。输出逐题核对结果与总判定。
"""
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from fwbench import cases as C  # noqa: E402

# 执行报告给定的题号映射（DS 留存，复核者首稿固定后才揭示）
MAPPING = {
    "R01": "c052", "R02": "c032", "R03": "c051", "R04": "c031",
    "R05": "c071", "R06": "c042", "R07": "c074", "R08": "c041",
    "R09": "c061", "R10": "c081", "R11": "c072", "R12": "c062",
    "R13": "c082", "R14": "c017", "R15": "c073", "R16": "c018",
}


def load_case(cid):
    for suite in ("dev", "holdout"):
        for case in C.load_suite(os.path.join(ROOT, "bench", "suites", f"{suite}.json")):
            if case.case_id == cid:
                return case, suite
    raise SystemExit(f"找不到 {cid}")


def load_fixture(ref):
    folder = os.path.join(ROOT, "bench", "fixtures", ref)
    out = {}
    for name in os.listdir(folder):
        if name.endswith(".json"):
            with open(os.path.join(folder, name), encoding="utf-8-sig") as fh:
                rec = json.load(fh)
            out[str(rec["id"])] = rec
    return out


def parse_worksheet(path):
    text = open(path, encoding="utf-8").read()
    blocks = re.split(r"^## (R\d\d)\s*$", text, flags=re.M)
    items = {}
    for i in range(1, len(blocks), 2):
        rid, body = blocks[i], blocks[i + 1]
        lines = [l.strip() for l in body.splitlines()]
        task = next((l for l in lines if l and not l.startswith(("合法取值", "原始记录", "```"))), "")
        m_claims = re.search(r"合法取值：(.+)", body)
        claims = [x.strip() for x in m_claims.group(1).split("、")] if m_claims else []
        m_json = re.search(r"```jsonl\n(.*?)```", body, re.S)
        recs = []
        if m_json:
            for line in m_json.group(1).splitlines():
                line = line.strip()
                if line:
                    recs.append(json.loads(line))
        items[rid] = {"task": task, "claims": claims, "records": recs}
    return items


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    path = sys.argv[1]
    raw = open(path, "rb").read()
    print(f"工作表 SHA-256: {hashlib.sha256(raw).hexdigest()}")
    print(f"（应等于 2afe290ab6fc9b52fa54ea9c5c8e5f811574f5f9e58849ee75f839ad2381ac93）\n")

    items = parse_worksheet(path)
    print(f"解析到 {len(items)} 题\n")
    problems = []
    for rid in sorted(items):
        cid = MAPPING.get(rid)
        case, suite = load_case(cid)
        it = items[rid]
        fx = load_fixture(case.fixture_ref)
        cat_ids = [c["id"] for c in case.catalog]

        task_ok = it["task"].strip() == case.task.strip()
        claims_ok = sorted(it["claims"]) == sorted(case.claims)
        ids_ok = [r["id"] for r in it["records"]] == cat_ids
        content_ok = True
        for rec in it["records"]:
            want = fx.get(rec["id"], {})
            got = {k: v for k, v in rec.items() if k != "id"}
            want = {k: v for k, v in want.items() if k != "id"}
            if got != want:
                content_ok = False

        flags = []
        if not task_ok:
            flags.append("题干")
        if not claims_ok:
            flags.append("词表")
        if not ids_ok:
            flags.append("编号/顺序")
        if not content_ok:
            flags.append("记录内容")
        status = "OK" if not flags else "**不符: " + "、".join(flags) + "**"
        print(f"  {rid} -> {cid:6} ({suite:7}) {status}")
        if flags:
            problems.append((rid, cid, flags))

    print()
    if problems:
        print("发现不一致：")
        for rid, cid, flags in problems:
            print(f"  {rid} ({cid}): {'、'.join(flags)}")
        return 1
    print("16 题全部与基线一致：题干、合法取值、编号顺序、记录内容逐字段相符。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
