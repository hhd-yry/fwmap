"""审查题库本身：金标是否被原始记录支持、公开目录是否足以区分候选。

    py -3 lab/audit_cases.py

检查项：
  A 题干的被问主体/时刻 与 金标 subject/sample_time 一致
  B 金标点名的每条引文，其记录确实属于该主体、该时刻，且状态等于 expected
  C 公开目录（id + type）能否在"不读内容"的前提下唯一确定正确记录（能 = 题目可被猜中）
  D 与正确记录同类型的候选数（= 盲选命中率的倒数）
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from fwbench import cases as C  # noqa: E402

SUITES = ("dev", "holdout")
FIXTURES = os.path.join(ROOT, "bench", "fixtures")


def load_fixture(ref):
    folder = os.path.join(FIXTURES, ref)
    out = {}
    for name in sorted(os.listdir(folder)):
        if name.endswith(".json"):
            import json
            with open(os.path.join(folder, name), encoding="utf-8-sig") as fh:
                rec = json.load(fh)
            out[str(rec.get("id") or name[:-5])] = rec
    return out


def main():
    problems = []
    rows = []
    for suite in SUITES:
        cases = C.load_suite(os.path.join(ROOT, "bench", "suites", f"{suite}.json"))
        oracle = C.load_oracle(os.path.join(ROOT, "bench", "oracle", f"{suite}.json"))
        for case in cases:
            gold = oracle[case.case_id]
            recs = load_fixture(case.fixture_ref)
            subject = gold.get("subject")
            when = gold.get("sample_time")
            expected = gold.get("expected")
            sets = gold.get("acceptable_evidence_sets") or []

            # A 题干与金标
            task_has_subject = bool(subject) and subject in case.task
            task_has_time = bool(when) and when in case.task
            gold_ok = subject in case.task if subject else None

            # B 引文是否支持金标
            cited = [i for s in sets for i in s]
            cite_flags = []
            for rid in cited:
                rec = recs.get(rid)
                if rec is None:
                    cite_flags.append((rid, "记录不存在"))
                    continue
                bad = []
                if subject and str(rec.get("subject")) != subject:
                    bad.append(f"主体={rec.get('subject')}")
                if when and str(rec.get("sample_time")) != when:
                    bad.append(f"时刻={rec.get('sample_time')}")
                if rec.get("state") is not None and str(rec.get("state")) != str(expected):
                    bad.append(f"状态={rec.get('state')}")
                cite_flags.append((rid, "、".join(bad) if bad else "OK"))
            if any(v != "OK" for _, v in cite_flags):
                problems.append(f"{case.case_id}: 金标引文与记录不符 {cite_flags}")

            # C/D 公开目录的可区分性
            types = [c.get("type") for c in case.catalog]
            right_type = next((c["type"] for c in case.catalog if c["id"] in cited), None)
            same_type = sum(1 for t in types if t == right_type)
            # 目录里只有 id+type 时，正确记录能否被唯一确定？
            unique_by_type = same_type == 1
            rows.append({
                "case": case.case_id, "suite": suite, "fixture": case.fixture_ref,
                "subject": subject, "when": when, "expected": expected,
                "cites": ",".join(cited), "cite_ok": all(v == "OK" for _, v in cite_flags),
                "task_subject": task_has_subject, "task_time": task_has_time,
                "right_type": right_type, "same_type": same_type,
                "unique_by_type": unique_by_type,
                "catalog": [f"{c['id']}:{c['type']}" for c in case.catalog],
            })

    hdr = ("用例", "套件", "主体", "时刻", "期望", "引文", "引文符?", "题干含主体?",
           "题干含时刻?", "正确记录类型", "同类型数", "类型可唯一?")
    print("| " + " | ".join(hdr) + " |")
    print("|" + "---|" * len(hdr))
    for r in rows:
        # 早期家族的金标没有 subject/sample_time（题面用"该实例/该批次"泛指），
        # 这类题不该显示成"题干不含主体"，标 "—"。
        sub_flag = ("—" if not r["subject"]
                    else ("是" if r["task_subject"] else "**否**"))
        time_flag = ("—" if not r["when"]
                     else ("是" if r["task_time"] else "**否**"))
        print("| " + " | ".join([
            r["case"], r["suite"], str(r["subject"] or "—"), str(r["when"] or "—"),
            str(r["expected"]),
            r["cites"], "OK" if r["cite_ok"] else "**不符**",
            sub_flag, time_flag,
            str(r["right_type"]), str(r["same_type"]),
            "是（可被猜中）" if r["unique_by_type"] else "否",
        ]) + " |")

    guessable = [r["case"] for r in rows if r["unique_by_type"]]
    blind = [r for r in rows if r["same_type"] > 1]
    print()
    print(f"用例数 {len(rows)}")
    print(f"仅凭公开类型即可唯一确定答案：{guessable or '（无）'}")
    if blind:
        print("盲选命中率（同类型候选数）：")
        for r in blind:
            print(f"  {r['case']}: 同类型 {r['same_type']} 条 -> 盲选 {1/r['same_type']:.0%}"
                  f"  目录={r['catalog']}")
    print()
    if problems:
        print("发现的问题：")
        for p in problems:
            print("  " + p)
    else:
        print("未发现金标与记录不符的情况。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
