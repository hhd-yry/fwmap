"""同口径对照两个模型组的完整流程表现。

    py -3 lab/compare_models.py runs/full-v3/m-dev runs/full-v4/m7b-dev \
        --oracle bench/oracle/dev.json --labels 1.5B,7B

指标：
  充分证据读取率   = 提交前读全任一组金标充分证据的轮数 / 完成轮数
  读到后的通过率   = 已读全充分证据且通过的轮数 / 已读全充分证据的轮数
  平均读取次数     = 实际读取调用总数 / 完成轮数
  每题耗时         = 该轮 events.jsonl 首末事件时间差（含模型推理）
"""
import argparse
import json
import os
import statistics
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from fwbench import cases as C      # noqa: E402
from fwbench import scoring as S    # noqa: E402


def _events(path):
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def collect(run_dir, oracle):
    scored = S.score_run(run_dir, oracle)
    raw = {}
    with open(os.path.join(run_dir, "results.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                row = json.loads(line)
                raw[(row["case_id"], row.get("repeat") or 1)] = row
    rows = []
    for r in scored["results"]:
        key = (r["case_id"], r.get("repeat") or 1)
        prow = raw.get(key) or {}
        base = os.path.join(run_dir, "cases", r["case_id"])
        round_dir = os.path.join(base, f"r{r.get('repeat') or 1}")
        cdir = round_dir if os.path.isdir(round_dir) else base
        ev = _events(os.path.join(cdir, "events.jsonl"))
        # 优先用运行器记的 elapsed_ms；旧归档没有这个字段时退回事件时间差
        # （事件是跑完才落盘，ts 是写入时间，所以旧归档算出来是 0 —— 已在新运行器中修正）
        if prow.get("elapsed_ms"):
            dur = round(prow["elapsed_ms"] / 1000.0, 1)
        else:
            dur = round(ev[-1]["ts"] - ev[0]["ts"], 1) if len(ev) >= 2 else 0.0
        gold = oracle.get(r["case_id"]) or {}
        sets = [set(s) for s in (gold.get("acceptable_evidence_sets") or [])]
        served = set(r.get("served") or [])
        rows.append({"case": r["case_id"], "repeat": r.get("repeat") or 1,
                     "passed": bool(r["passed"]), "failure": r.get("failure"),
                     "calls": prow.get("tool_calls_used"),
                     "full": bool(sets) and any(s <= served for s in sets),
                     "secs": dur, "claim": r.get("claim"),
                     "expected": r.get("expected")})
    return rows


def summarize(rows):
    n = len(rows)
    full = [r for r in rows if r["full"]]
    ok_full = [r for r in full if r["passed"]]
    calls = sum(r["calls"] or 0 for r in rows)
    secs = [r["secs"] for r in rows if r["secs"]]
    return {
        "rounds": n,
        "passed": sum(1 for r in rows if r["passed"]),
        "full": len(full),
        "full_passed": len(ok_full),
        "mean_calls": (calls / n) if n else 0.0,
        "median_secs": statistics.median(secs) if secs else 0.0,
        "total_secs": sum(secs),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dirs", nargs="+")
    ap.add_argument("--oracle", required=True)
    ap.add_argument("--labels", default="")
    args = ap.parse_args()
    oracle = C.load_oracle(args.oracle)
    labels = (args.labels.split(",") if args.labels
              else [os.path.basename(d.rstrip("\\/")) for d in args.run_dirs])
    data = {}
    for d, lab in zip(args.run_dirs, labels):
        data[lab] = collect(d, oracle)
    out = ["# 同口径对照（完整流程，各自选读）", "",
           "| 指标 | " + " | ".join(labels) + " |",
           "|---|" + "---|" * len(labels)]
    sums = {lab: summarize(rows) for lab, rows in data.items()}
    def _pct(a, b):
        return "—" if not b else f"{a * 100 / b:.0f}%"
    out.append("| 完成轮数 | " + " | ".join(str(sums[l]["rounds"]) for l in labels) + " |")
    out.append("| 通过 | " + " | ".join(
        f"{sums[l]['passed']}（{_pct(sums[l]['passed'], sums[l]['rounds'])}）" for l in labels) + " |")
    out.append("| 充分证据读取率 | " + " | ".join(
        f"{sums[l]['full']}（{_pct(sums[l]['full'], sums[l]['rounds'])}）" for l in labels) + " |")
    out.append("| 读到后的通过率 | " + " | ".join(
        f"{sums[l]['full_passed']}/{sums[l]['full']}（{_pct(sums[l]['full_passed'], sums[l]['full'])}）"
        for l in labels) + " |")
    out.append("| 平均读取次数 | " + " | ".join(
        f"{sums[l]['mean_calls']:.2f}" for l in labels) + " |")
    out.append("| 每题中位耗时 | " + " | ".join(
        f"{sums[l]['median_secs']:.1f}s" for l in labels) + " |")
    out.append("| 整批耗时 | " + " | ".join(
        f"{sums[l]['total_secs']:.0f}s" for l in labels) + " |")

    ids = sorted({r["case"] for rows in data.values() for r in rows},
                 key=lambda c: (c[:1], int(c[1:])))
    out += ["", "| 用例 | " + " | ".join(labels) + " |",
            "|---|---|" + "---|" * len(labels)]
    for cid in ids:
        cells = []
        for lab in labels:
            rs = [r for r in data[lab] if r["case"] == cid]
            ok = sum(1 for r in rs if r["passed"])
            cells.append(f"{ok}/{len(rs)}" if rs else "—")
        out.append(f"| {cid} | " + " | ".join(cells) + " |")
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
