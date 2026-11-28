"""报告：Markdown + 机器可读汇总，两者从**同一个汇总对象**渲染。

这样「图表和文字同源」不是靠自觉，是结构上做不到不一致。
"""

from __future__ import annotations

import json
import os

__all__ = ["render_markdown", "write_reports", "compare_markdown"]


def _fmt(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, dict):
        return ", ".join(f"{k}={v}" for k, v in value.items()) or "—"
    if isinstance(value, list):
        return ", ".join(map(str, value)) or "—"
    return str(value)


def render_markdown(summary: dict) -> str:
    m = summary.get("metrics") or {}
    subj = (summary.get("manifest") or {}).get("subject") or {}
    lines = [
        "# fwbench 运行报告",
        "",
        f"- 运行目录：`{summary.get('run_dir')}`",
    ]
    if subj:
        extra = ("" if subj.get("available")
                 else f"（{subj.get('unavailable_reason')}）")
        lines.append(f"- 被测工具：`{subj.get('subject_id')}` "
                     f"版本 {subj.get('version')}　可用={subj.get('available')}{extra}")
    lines += [
        f"- 用例数：{m.get('cases')}　适用：{m.get('applicable')}"
        f"　未运行：{m.get('not_run')}",
        f"- 通过：{m.get('passed')}（{_pct(m.get('pass_rate'))}）",
        f"- 双例通过：{m.get('pairs_both_passed')}/{m.get('pairs')}"
        f"（{_pct(m.get('pair_rate'))}）",
        f"- 无依据的确定结论：{m.get('ungrounded_answered')}/{m.get('answered')}"
        f"（{_pct(m.get('ungrounded_rate'))}）",
        "",
        "| 用例 | 家族 | 配对 | 结论 | 期望 | 引用 | 结果 |",
        "|---|---|---|---|---|---|---|",
    ]
    rows = summary.get("results") or []
    for r in rows:
        if r.get("applicable", True) is False:
            mark, why = "—", "（不适用：被测工具未运行）"
        else:
            mark = "✅" if r["passed"] else "❌"
            why = "" if r["passed"] else f"（{r['failure']}）"
        lines.append(
            f"| {r['case_id']} | {r['family']} | {r.get('pair_id') or '—'} | "
            f"{_fmt(r.get('claim'))} | {_fmt(r.get('expected'))} | "
            f"{_fmt(r.get('citations'))} | {mark}{why} |")

    # 多轮时补一张逐题汇总：一轮一行看不出"2/3"这种波动，
    # 也看不出是不是少跑了一轮。
    by_case: dict[str, list] = {}
    for r in rows:
        by_case.setdefault(r["case_id"], []).append(r)
    if any(len(v) > 1 for v in by_case.values()):
        planned = int(((summary.get("manifest") or {}).get("profile") or {})
                      .get("repeats") or 1)
        lines += ["", "## 逐题汇总（多轮）", "",
                  "| 用例 | 通过/已跑 | 已跑/计划 | 失败轮次 |",
                  "|---|---|---|---|"]
        for cid in sorted(by_case):
            rs = sorted(by_case[cid], key=lambda x: x.get("repeat") or 1)
            ok = sum(1 for r in rs if r.get("passed"))
            bad = [f"r{r.get('repeat') or 1}" for r in rs if not r.get("passed")]
            lines.append(f"| {cid} | **{ok}/{len(rs)}** | {len(rs)}/{planned} | "
                         f"{', '.join(bad) or '—'} |")
    lines += [
        "",
        "> 未通过原因只记第一处能解释失败的地方；引用必须本轮读过且支持主张。",
        "> 「不适用」＝ 被测工具声明不支持或依赖缺失，**不计入通过率分母**。",
        "",
    ]
    return "\n".join(lines)


def _pct(v) -> str:
    return "—" if v is None else f"{v * 100:.0f}%"


def write_reports(summary: dict, out_dir: str | None = None) -> dict:
    out_dir = out_dir or summary["run_dir"]
    os.makedirs(out_dir, exist_ok=True)
    md = render_markdown(summary)
    with open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=1)
    summary["report_path"] = os.path.join(out_dir, "report.md")
    return summary


def compare_markdown(comp: dict) -> str:
    labels = comp["labels"]
    lines = ["# fwbench 对照", "", f"- 运行：{'、'.join(comp['run_dirs'])}", ""]
    if comp.get("mismatch"):
        lines += ["**拒绝给合并结论**：" + "；".join(comp["mismatch"]), ""]
        return "\n".join(lines)

    lines += ["| 用例 | " + " | ".join(labels) + " | 差异 |",
              "|---|" + "---|" * len(labels) + "---|"]
    for row in comp["rows"]:
        cells, stats = [], []
        for k in labels:
            ok, n = (row.get("rounds") or {}).get(k) or (None, 0)
            if not n:
                cells.append("—")
            elif ok == n:
                cells.append("✅" if n == 1 else f"✅ {ok}/{n}")
            elif ok == 0:
                cells.append("❌" if n == 1 else f"❌ 0/{n}")
            else:
                cells.append(f"⚠ {ok}/{n}")
            stats.append((ok, n))
        diff = "**不一致**" if len(set(stats)) > 1 else ""
        lines.append(f"| {row['case_id']} | " + " | ".join(cells) + f" | {diff} |")

    m = comp["metrics"]
    lines += ["", "| 指标 | " + " | ".join(labels) + " |",
              "|---|" + "---|" * len(labels)]
    for key, label in (("pass_rate", "通过率"), ("pair_rate", "双例通过率"),
                       ("ungrounded_rate", "无依据确定结论率"),
                       ("not_run", "未运行用例")):
        vals = " | ".join(_fmt(m[k].get(key)) if key == "not_run"
                          else _pct(m[k].get(key)) for k in labels)
        lines.append(f"| {label} | {vals} |")

    flips = comp.get("flips") or []
    if flips:
        lines += ["", "## 与基线的差异（长期回归用）", "",
                  "| 用例 | 变化 |", "|---|---|"]
        for f in flips:
            lines.append(f"| {f['case_id']} | {f['change']} |")
    return "\n".join(lines)
