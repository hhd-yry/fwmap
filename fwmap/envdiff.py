"""两次运行的对照：输入是否相同、环境变了什么、观察是否可比。

只读 `run.json`（新格式带 `web` 段；旧归档缺字段就写「当时未记录」），
不做推断，也不把差异归因成漏洞。
"""
from __future__ import annotations

import json
import os

UNRECORDED = "当时未记录"


def load(run_dir: str) -> dict:
    path = os.path.join(run_dir, "run.json")
    try:
        with open(path, encoding="utf-8-sig") as stream:
            return json.load(stream)
    except (OSError, ValueError):
        return {}


def _side(run_dir: str) -> dict:
    run = load(run_dir)
    web = run.get("web") or {}
    return {
        "dir": os.path.basename(os.path.normpath(run_dir)),
        "time": run.get("started_at") or UNRECORDED,
        "run_id": web.get("session") or UNRECORDED,
        "outcome": web.get("outcome") or "not_recorded",
        "outcome_text": web.get("outcome_text") or UNRECORDED,
        "status": web.get("status"),
        "bytes": web.get("bytes"),
        "elapsed_ms": web.get("elapsed_ms"),
        "program_sha256": web.get("program_sha256") or run.get("input_sha256") or "",
        "profile": (web.get("profile") or {}).get("name") or UNRECORDED,
        "profile_version": (web.get("profile") or {}).get("version") or UNRECORDED,
        "profile_digest": (web.get("profile") or {}).get("digest") or "",
        "layout_before": web.get("layout_before") or {},
        "layout_after": web.get("layout_after") or {},
        "changes": web.get("changes") or [],
        "has_web": bool(web),
    }


def compare(a_dir: str, b_dir: str) -> dict:
    a, b = _side(a_dir), _side(b_dir)
    same_input = bool(a["program_sha256"]) and a["program_sha256"] == b["program_sha256"]
    rows = []
    for name in sorted(set(a["layout_after"]) | set(b["layout_after"])):
        left = a["layout_after"].get(name, UNRECORDED)
        right = b["layout_after"].get(name, UNRECORDED)
        rows.append({"path": name, "a": left, "b": right, "same": left == right})
    env_diff = [row for row in rows if not row["same"]]
    same_outcome = (a["outcome"] == b["outcome"]
                    and a["outcome"] != "not_recorded")

    notes: list[str] = []
    if not a["has_web"] or not b["has_web"]:
        notes.append("至少一侧没有网页服务记录：无法对照，需要先各自完成一次检查。")
    if a["has_web"] and b["has_web"]:
        if a["profile_digest"] and b["profile_digest"]:
            if a["profile_digest"] != b["profile_digest"]:
                notes.append(f"两次运行用的不是同一版服务准备配置"
                             f"（{a['profile']} v{a['profile_version']} vs "
                             f"{b['profile']} v{b['profile_version']}）："
                             "记录只能说明各自条件下的结果。")
        else:
            notes.append("档案摘要当时未记录：无法确认两次是不是同一版准备。")
        if not same_input:
            notes.append("两次运行的程序摘要不同（或未记录）：属于跨构建比较，"
                         "不能把差异归因到单一变量。")
        if env_diff:
            paths = "、".join(row["path"] for row in env_diff[:4])
            notes.append(f"两次运行的环境准备不同（{paths}）："
                         "观察结果不一样时，不能断定是请求本身造成的差异。")
        if same_input and not env_diff and not same_outcome:
            notes.append("输入与环境都相同但观察结果不同：可能是时序或端口占用，"
                         "建议再跑一次，不要据此下结论。")
        if same_input and env_diff and same_outcome:
            notes.append("环境不同但观察结果相同：说明这项检查对该环境差异不敏感。")
        if same_outcome and not env_diff:
            notes.append("输入、环境与观察都一致：可以用作可复现的基线。")

    comparable = bool(a["has_web"] and b["has_web"] and same_input)
    return {"a": a, "b": b, "same_input": same_input, "same_outcome": same_outcome,
            "rows": rows, "env_diff": env_diff, "comparable": comparable,
            "notes": notes}


def _cell(value) -> str:
    if value is None or value == "":
        return UNRECORDED
    return str(value).replace("|", "\\|")


def markdown(cmp: dict) -> str:
    a, b = cmp["a"], cmp["b"]
    lines = ["# 两次运行对照", "",
             f"- A：`{a['dir']}`（{a['time']}，运行编号 `{a['run_id']}`）",
             f"- B：`{b['dir']}`（{b['time']}，运行编号 `{b['run_id']}`）", ""]

    lines += ["## 一、输入是否相同", ""]
    lines.append("| 项 | A | B |")
    lines.append("| --- | --- | --- |")
    lines.append(f"| 程序 SHA-256 | `{_cell(a['program_sha256'])[:16]}…` | "
                 f"`{_cell(b['program_sha256'])[:16]}…` |")
    lines.append(f"| 服务档案 | {_cell(a['profile'])}（版本 {_cell(a['profile_version'])}） | "
                 f"{_cell(b['profile'])}（版本 {_cell(b['profile_version'])}） |")
    lines.append(f"| 档案摘要 | {_cell(a['profile_digest'])[:12]}… | "
                 f"{_cell(b['profile_digest'])[:12]}… |")
    lines.append("")
    lines.append("相同：**是**" if cmp["same_input"] else "相同：**否**（或未记录）")

    lines += ["", "## 二、环境变了什么", ""]
    if not cmp["rows"]:
        lines.append(f"两侧都没有布局记录（{UNRECORDED}）。")
    else:
        lines += ["| 路径 | A 运行时 | B 运行时 | 一致 |", "| --- | --- | --- | --- |"]
        for row in cmp["rows"]:
            lines.append(f"| `{row['path']}` | {_cell(row['a'])} | {_cell(row['b'])} "
                         f"| {'是' if row['same'] else '**否**'} |")
    for side, name in ((a, "A"), (b, "B")):
        if side["changes"]:
            lines.append("")
            lines.append(f"{name} 侧的准备动作：")
            for item in side["changes"][:8]:
                note = f"（{item.get('note')}）" if item.get("note") else ""
                lines.append(f"- `{item.get('path')}`：{item.get('from')} → "
                             f"{item.get('to')}{note}")

    lines += ["", "## 三、观察是否可比", ""]
    lines.append("| 项 | A | B |")
    lines.append("| --- | --- | --- |")
    lines.append(f"| 结论 | {_cell(a['outcome_text'])} | {_cell(b['outcome_text'])} |")
    lines.append(f"| HTTP 状态 | {_cell(a['status'])} | {_cell(b['status'])} |")
    lines.append(f"| 响应字节 | {_cell(a['bytes'])} | {_cell(b['bytes'])} |")
    lines.append(f"| 耗时 | {_cell(a['elapsed_ms'])} ms | {_cell(b['elapsed_ms'])} ms |")
    lines.append("")
    lines.append("可比：**是**" if cmp["comparable"] else "可比：**否**（条件不齐）")
    if cmp["notes"]:
        lines += ["", "## 四、要注意的", ""]
        for note in cmp["notes"]:
            lines.append(f"- {note}")
    return "\n".join(lines)


def main(args) -> int:
    cmp = compare(args.a, args.b)
    text = markdown(cmp)
    print(text)
    if getattr(args, "out", None):
        with open(args.out, "w", encoding="utf-8") as stream:
            stream.write(text + "\n")
        print(f"\n对照已写入：{args.out}")
    return 0 if cmp["comparable"] else 1
