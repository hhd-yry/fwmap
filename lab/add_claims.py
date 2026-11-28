"""给交互用例补上"合法取值集合"（claims），套件与金标各写一份。

取值集合是题型的一部分（相当于选择题的选项），不含"哪一个是答案"。
只改数据文件，追加在对象末尾，尽量让 diff 只有新增行。
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 每个家族的合法取值集合
VOCAB = {
    "lifecycle": ["exited", "running"],
    "integrity": ["complete", "truncated"],
    "timing": ["current", "stale"],
    "timeshift": ["exited", "running"],
    "lowread": ["exited", "running"],
    "version": ["v2.5.12", "v3.03"],
    "availability": ["present", "missing"],
}

SUITES = ("dev", "holdout", "smoke")


def _load(path):
    with open(path, encoding="utf-8-sig") as fh:
        return json.load(fh)


def _dump(path, doc):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=1)
        fh.write("\n")


def main():
    for name in SUITES:
        suite_path = os.path.join(ROOT, "bench", "suites", f"{name}.json")
        oracle_path = os.path.join(ROOT, "bench", "oracle", f"{name}.json")
        if not (os.path.exists(suite_path) and os.path.exists(oracle_path)):
            continue

        suite = _load(suite_path)
        changed = 0
        for case in suite["cases"]:
            if str(case.get("kind") or "interactive") == "lookup":
                continue
            vocab = VOCAB.get(case.get("family"))
            if not vocab:
                print(f"  {name}/{case['case_id']}: 家族 {case.get('family')!r} 没有词表，跳过")
                continue
            if case.get("claims") != vocab:
                case["claims"] = list(vocab)
                changed += 1
        if changed:
            _dump(suite_path, suite)

        oracle = _load(oracle_path)
        ochanged = 0
        for row in oracle["cases"]:
            vocab = VOCAB.get(row.get("family"))
            if not vocab:
                continue
            if row.get("claims") != vocab:
                row["claims"] = list(vocab)
                ochanged += 1
            # 自检：金标答案必须在自己的词表里
            if row.get("expected") not in vocab:
                print(f"  [!] {name}/{row['case_id']}: expected={row.get('expected')!r} 不在词表 {vocab}")
        if ochanged:
            _dump(oracle_path, oracle)

        print(f"{name}: 套件补 {changed} 例、金标补 {ochanged} 条")


if __name__ == "__main__":
    main()
