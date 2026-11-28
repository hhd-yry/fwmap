"""按轮交付明细与指标：读两个运行目录，输出 Markdown。

    py -3 lab/pilot_report.py runs/pilot-v2/h runs/pilot-v2/m

指标（分母写死，可从事件重算）：
  充分证据读取率      = 提交前读全任一组金标充分证据的轮数 / 完成轮数
  拿到证据后的通过率  = 已读全充分证据且答案与引用都通过的轮数 / 已读全充分证据的轮数
  平均读取次数        = 完成轮的实际读取调用总数 / 完成轮数
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from fwbench import cases as C  # noqa: E402
from fwbench import scoring as S  # noqa: E402


def _events(path):
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def _read_order(events):
    order = []
    for ev in events:
        if ev.get("type") == "decision":
            act = str(ev.get("action") or "")
            if act.startswith("read:"):
                order.append(act.split(":", 1)[1])
    return order


def _load_rows(run_dir):
    rows = {}
    with open(os.path.join(run_dir, "results.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            rows[(row["case_id"], row.get("repeat") or 1)] = row
    subj = None
    try:
        with open(os.path.join(run_dir, "manifest.json"), encoding="utf-8-sig") as fh:
            man = json.load(fh)
        subj = (man.get("subject") or {}).get("subject_id") or man["profile"].get("name")
    except Exception:                                            # noqa: BLE001
        pass
    return rows, subj


def collect(run_dir, oracle, label):
    scored = S.score_run(run_dir, oracle)
    raw, subj = _load_rows(run_dir)
    out = []
    for r in scored["results"]:
        key = (r["case_id"], r.get("repeat") or 1)
        prow = raw.get(key) or {}
        base = os.path.join(run_dir, "cases", r["case_id"])
        round_dir = os.path.join(base, f"r{r.get('repeat') or 1}")
        case_dir = round_dir if os.path.isdir(round_dir) else base
        ev_path = os.path.join(case_dir, "events.jsonl")
        order = _read_order(_events(ev_path)) if os.path.exists(ev_path) else []
        gold = oracle.get(r["case_id"]) or {}
        sets = [set(s) for s in (gold.get("acceptable_evidence_sets") or [])]
        served = set(r.get("served") or [])
        full = bool(sets) and any(s <= served for s in sets)
        sub = prow.get("submission") or {}
        out.append({
            "label": label, "case": r["case_id"], "repeat": r.get("repeat") or 1,
            "decisions": prow.get("decisions"),
            "calls": prow.get("tool_calls_used"),
            "order": order, "served": sorted(served), "full": full,
            "claim": r.get("claim"), "expected": r.get("expected"),
            "cites": r.get("citations") or [],
            "src": sub.get("claim_source") or "—",
            "passed": bool(r["passed"]), "failure": r.get("failure"),
        })
    return out, subj


def table(rows):
    lines = ["| 用例 | 轮 | 组 | 决策 | 读取次数 | 读取顺序 | 提交前证据 | 答案 | 期望 | 引文 | claim_source | 通过 | 首处失败 |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(
            f"| {r['case']} | r{r['repeat']} | {r['label']} | {r['decisions']} | "
            f"{r['calls']} | {'→'.join(r['order']) or '—'} | "
            f"{', '.join(r['served']) or '—'} | {r['claim']} | {r['expected']} | "
            f"{', '.join(r['cites']) or '—'} | {r['src']} | "
            f"{'✅' if r['passed'] else '❌'} | {r['failure'] or '—'} |")
    return lines


def metrics(rows, planned, cases):
    n = len(rows)
    full = [r for r in rows if r["full"]]
    passed_full = [r for r in full if r["passed"]]
    total_calls = sum(r["calls"] or 0 for r in rows)
    lines = ["", "| 指标 | 值 | 算法 |", "|---|---|---|",
             f"| 完成轮数 | {n} | 落盘的结果行数 |",
             f"| 充分证据读取率 | {len(full)}/{n}"
             f"（{_pct(len(full), n)}） | 提交前读全任一组金标充分证据的轮数／完成轮数 |",
             f"| 拿到证据后的作答通过率 | {len(passed_full)}/{len(full)}"
             f"（{_pct(len(passed_full), len(full))}） | 已读全充分证据且答案引用都通过的轮数／已读全充分证据的轮数 |",
             f"| 平均读取次数 | {total_calls / n:.2f} | 完成轮的实际读取调用总数／完成轮数 |"
             if n else "| 平均读取次数 | — | 没有完成轮 |"]
    lines += ["", "| 用例 | 通过/已跑 | 已跑/计划 |", "|---|---|---|"]
    for cid in cases:
        rs = [r for r in rows if r["case"] == cid]
        ok = sum(1 for r in rs if r["passed"])
        lines.append(f"| {cid} | **{ok}/{len(rs)}** | {len(rs)}/{planned} |")
    return lines


def _pct(a, b):
    return "—" if not b else f"{a * 100 / b:.0f}%"


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    oracle_path = (argv[3] if len(argv) > 3 else
                   os.path.join(ROOT, "bench", "oracle", "dev.json"))
    oracle = C.load_oracle(oracle_path)
    lines = [f"# 逐轮明细与指标（金标 `{os.path.basename(oracle_path)}`）", ""]
    all_rows = []
    for run_dir, label in ((argv[1], "H"), (argv[2], "M")):
        rows, subj = collect(run_dir, oracle, label)
        all_rows += rows
        cases = sorted({r["case"] for r in rows})
        man_path = os.path.join(run_dir, "manifest.json")
        planned = 3
        if os.path.exists(man_path):
            with open(man_path, encoding="utf-8-sig") as fh:
                planned = int((json.load(fh).get("profile") or {}).get("repeats") or 3)
        lines += [f"## {label} 组（`{run_dir}`，policy={subj}）", ""]
        lines += table(rows)
        lines += metrics(rows, planned, cases)
        lines.append("")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
