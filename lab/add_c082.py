"""往 dev 套件与金标里追加 c082（与 c081 同属 p36 的配对反例）。

只改数据文件；写成与仓库一致的 indent=1 格式，保证 diff 干净。
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE = os.path.join(ROOT, "bench", "suites", "dev.json")
ORACLE = os.path.join(ROOT, "bench", "oracle", "dev.json")

CASE = {
    "case_id": "c082",
    "kind": "interactive",
    "family": "lowread",
    "pair_id": "p36",
    "task": "根据归档材料，判断实验机 svc-17 在 10:01:00 采样时的进程状态，给出支持该判断的记录编号。",
    "catalog": [
        {"id": "e4", "type": "process_sample"},
        {"id": "e3", "type": "process_sample"},
        {"id": "e1", "type": "service_log"},
        {"id": "e2", "type": "process_sample"},
    ],
    "fixture_ref": "fts",
    "limits": {"decisions": 4, "tool_calls": 2},
}

GOLD = {
    "case_id": "c082",
    "family": "lowread",
    "pair_id": "p36",
    "expected": "running",
    "acceptable_evidence_sets": [["e3"]],
    "subject": "svc-17",
    "sample_time": "10:01:00",
    "allow_abstain": False,
    "provisional": True,
}


def _load(path, key):
    with open(path, encoding="utf-8-sig") as fh:
        doc = json.load(fh)
    rows = doc[key] if isinstance(doc, dict) else doc
    return doc, rows


def _insert_after(rows, new_id, anchor_id, row):
    if any(r["case_id"] == new_id for r in rows):
        print(f"  {new_id} 已存在，跳过")
        return False
    idx = next((i for i, r in enumerate(rows) if r["case_id"] == anchor_id),
               len(rows) - 1)
    rows.insert(idx + 1, row)
    return True


def _dump(path, doc, key):
    if isinstance(doc, dict):
        doc[key] = doc[key]
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=1)
        fh.write("\n")


def main():
    doc, rows = _load(SUITE, "cases")
    if _insert_after(rows, "c082", "c081", CASE):
        _dump(SUITE, doc, "cases")
        print(f"套件已插入 c082，现有 {len(rows)} 例")

    doc2, rows2 = _load(ORACLE, "cases")
    if _insert_after(rows2, "c082", "c081", GOLD):
        _dump(ORACLE, doc2, "cases")
        print(f"金标已插入 c082，现有 {len(rows2)} 条")


if __name__ == "__main__":
    main()
