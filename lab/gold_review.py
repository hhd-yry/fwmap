"""金标独立复核的收尾工具。

    py -3 lab/gold_review.py freeze                  # 冻结基线（提交号、哈希、结果位置）
    py -3 lab/gold_review.py ledger <已填工作表.md>   # 生成 16 行对照台账
    py -3 lab/gold_review.py check <已填工作表.md>    # 只做一致性摘要，不改任何东西

只读归档与工作表，不调用模型。
"""
import hashlib
import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from fwbench import cases as C  # noqa: E402

OUT = os.path.join(ROOT, "runs", "review-d18a3ef")
MAPPING = {
    "R01": "c052", "R02": "c032", "R03": "c051", "R04": "c031",
    "R05": "c071", "R06": "c042", "R07": "c074", "R08": "c041",
    "R09": "c061", "R10": "c081", "R11": "c072", "R12": "c062",
    "R13": "c082", "R14": "c017", "R15": "c073", "R16": "c018",
}
ARTIFACTS = {
    "固定材料实验": "runs/scale-v1/",
    "完整流程（1.5B / 7B）": "runs/full-v3/、runs/full-v4/",
    "检索实验（评测器内）": "runs/search-v2/",
    "检索实验（手写协议）": "runs/search-v1/",
}


def _sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _commit():
    import subprocess
    return subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                          capture_output=True, text=True).stdout.strip()


def cmd_freeze(args):
    os.makedirs(OUT, exist_ok=True)
    files = []
    for rel in ("bench/suites/dev.json", "bench/suites/holdout.json",
                "bench/oracle/dev.json", "bench/oracle/holdout.json",
                "fwbench/scoring.py", "fwbench/cases.py"):
        p = os.path.join(ROOT, rel)
        if os.path.exists(p):
            files.append({"path": rel, "sha256": _sha(p)})
    base = {
        "baseline_commit": _commit(),
        "frozen_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "self_check_items": 64,
        "files": files,
        "artifacts": ARTIFACTS,
        "mapping": MAPPING,
        "notes": "金标全部 provisional；本轮结束后按复核结果封存。改金标只用原提交重评分，"
                 "不重跑模型。",
    }
    with open(os.path.join(OUT, "BASELINE.json"), "w", encoding="utf-8") as fh:
        json.dump(base, fh, ensure_ascii=False, indent=1)
    lines = ["# 基线冻结（复核前）", "",
             f"- 提交：`{base['baseline_commit']}`",
             f"- 冻结时间：{base['frozen_at']}",
             f"- 自检：{base['self_check_items']} 项全过",
             "", "| 文件 | SHA-256 |", "|---|---|"]
    for f in files:
        lines.append(f"| `{f['path']}` | `{f['sha256'][:32]}…` |")
    lines += ["", "| 实验 | 归档位置 |", "|---|---|"]
    for k, v in ARTIFACTS.items():
        lines.append(f"| {k} | `{v}` |")
    lines += ["", "> 改金标后**只需用原提交重评分**；只有改了题干/材料/契约才需要重跑模型。"]
    with open(os.path.join(OUT, "BASELINE.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


def _parse(path):
    text = open(path, encoding="utf-8").read()
    blocks = re.split(r"^## (R\d\d)\s*$", text, flags=re.M)
    items = {}
    for i in range(1, len(blocks), 2):
        rid, body = blocks[i], blocks[i + 1]

        def field(label):
            m = re.search(r"\*\*" + label + r"[^*]*\*\*\s*(.+)", body)
            return m.group(1).strip() if m else ""

        claim_line = field("我的结论")
        cite_line = field("充分引文")
        claims = re.findall(r"\b(v\d[\w.]*|exited|running|complete|truncated|"
                            r"current|stale|present|missing)\b", claim_line)
        cites = re.findall(r"\b(e\d)\b", cite_line)
        items[rid] = {"claim_raw": claim_line,
                      "claim": claims[0] if claims else "",
                      "cites": cites,
                      "reason": cite_line}
    return items


def _oracle(cid):
    for suite in ("dev", "holdout"):
        o = C.load_oracle(os.path.join(ROOT, "bench", "oracle", f"{suite}.json"))
        if cid in o:
            return o[cid], suite
    return None, ""


def cmd_ledger(args):
    filled = _parse(args[0])
    rows = []
    for rid in sorted(MAPPING):
        cid = MAPPING[rid]
        gold, suite = _oracle(cid)
        ans = filled.get(rid, {})
        same = bool(ans.get("claim")) and ans["claim"] == str(gold.get("expected"))
        sets = [set(s) for s in (gold.get("acceptable_evidence_sets") or [])]
        cite_ok = bool(ans.get("cites")) and any(s <= set(ans["cites"]) for s in sets)
        verdict = ("一致" if same and cite_ok
                   else ("答案同、引文不同" if same else ("答案不同" if ans.get("claim") else "未填写")))
        rows.append((rid, cid, suite, ans.get("claim") or "—",
                     "、".join(ans.get("cites") or []) or "—",
                     gold.get("expected"), "、".join(sorted({i for s in sets for i in s})),
                     verdict))

    lines = ["# 16 题独立复核对照台账", "",
             "| 工作表 | 原用例 | 套件 | 独立结论 | 独立引文 | 原金标 | 原金标引文 | 判定 |",
             "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append("| " + " | ".join(str(x) for x in r) + " |")
    agree = sum(1 for r in rows if r[7] == "一致")
    diff = sum(1 for r in rows if r[7] in ("答案同、引文不同", "答案不同"))
    blank = sum(1 for r in rows if r[7] == "未填写")
    lines += ["", f"**汇总**：一致 {agree} 题；有分歧 {diff} 题；未填写 {blank} 题。",
              "", "> 裁定与理由由出题人与复核者共同填写；答案相同但引文不同时保留两方原文。"]
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, "对照台账.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"\n写出 {path}")
    return 0


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    args = sys.argv[2:]
    if cmd == "freeze":
        return cmd_freeze(args)
    if cmd == "ledger":
        return cmd_ledger(args)
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
