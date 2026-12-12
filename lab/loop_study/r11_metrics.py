"""Optional post-hoc reference check. Never imported by the R11 generation path."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re


def references():
    from .r11_inputs import R10, fresh

    archived = json.loads((R10 / "keys.json").read_text(encoding="utf-8-sig"))
    refs = {cid: dict(claim=k["expected"], ids=sorted(k["sufficient_evidence_sets"][0]))
            for cid, k in archived.items()}
    for c in fresh():
        tag = re.search(r"PR\d+", c["question"])[0]
        text = {key: rec["text"] for key, rec in c["records"].items() if tag in rec["text"]}
        if c["category"] == "three":
            claim = "存在缺项" if any("未归档" in t for t in text.values()) else "三项齐全"
        elif c["category"] == "time":
            # Fixed-width, single-zone ISO timestamps can also be compared as strings.
            [actual], [start, end] = sorted(
                (re.findall(r"\d{4}-\d\d-\d\d \d\d:\d\d", t) for t in text.values()), key=len)
            claim = "在时段内" if start <= actual <= end else "在时段外"
        else:
            # In these exercises only, both receipts have identical formatting.
            claim = "相符" if len(text) == 2 and len(set(text.values())) == 1 else "有差异"
        refs[c["case_id"]] = dict(claim=claim, ids=sorted(text))
    return refs


def score(rows, refs):
    if len(rows) != 72 or len(refs) != 72 or {r["id"] for r in rows} != set(refs):
        raise ValueError("reference coverage")
    out = {}
    for dataset in ("new48", "trial24"):
        for phase in ("first", "final"):
            count = Counter()
            for r in rows:
                if r["dataset"] != dataset:
                    continue
                key, a = refs[r["id"]], r[phase] or {}
                ids = a.get("citations") or []
                claim = a.get("claim") == key["claim"]
                cite = (isinstance(ids, list) and all(isinstance(i, str) for i in ids)
                        and sorted(ids) == key["ids"] and set(ids) <= set(r["reads"]))
                count.update(n=1, claim=int(claim), citation=int(cite), both=int(claim and cite))
            out[dataset + "/" + phase] = dict(count)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--prepare", action="store_true", help="repository only, after generation")
    args = parser.parse_args()
    rows = json.loads((args.folder / "decisions.json").read_text(encoding="utf8"))["rows"]
    file = args.folder / "references.json"
    if args.prepare:
        file.write_bytes(json.dumps(references(), ensure_ascii=False, indent=1).encode("utf8"))
    refs = json.loads(file.read_text(encoding="utf8"))
    print("Answer and citation only. No semantic reason grades.")
    for name, counts in score(rows, refs).items():
        print(name, counts)


if __name__ == "__main__":
    main()
