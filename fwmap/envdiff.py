"""两次运行的对照：输入、环境、观察三问，一个判断同时给出状态、文案和退出码。

状态只有三种：
- `same_verified`：关键条件相同且都已核对，可作为可复现基线；
- `conditions_differ`：已知条件不同，可以并列观察，但不能归因到单一变量；
- `unknown_conditions`：关键条件缺失（程序摘要或档案摘要），只能各自查看。

不再出现「既说不是同一版、又说可作基线」这种自相矛盾的提示。
"""
from __future__ import annotations

import json
import os

UNRECORDED = "当时未记录"

STATUS_TEXT = {
    "same_verified": "相同已核对条件：可以作为可复现的基线。",
    "conditions_differ": "已知条件不同：可以并列观察，但不能把差异归因到单一变量。",
    "unknown_conditions": "关键条件缺失：只能各自查看记录，不能并排归因。",
}

EXIT_CODE = {"same_verified": 0, "conditions_differ": 2, "unknown_conditions": 3}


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
        "sampled_bytes": web.get("bytes"),
        "elapsed_ms": web.get("elapsed_ms"),
        "program_sha256": web.get("program_sha256") or "",
        "profile": (web.get("profile") or {}).get("name") or UNRECORDED,
        "profile_version": (web.get("profile") or {}).get("version") or UNRECORDED,
        "profile_digest": (web.get("profile") or {}).get("digest") or "",
        "layout_after": web.get("layout_after") or {},
        "changes": web.get("changes") or [],
        "has_web": bool(web),
        "diagnostic": bool(web.get("diagnostic")),
        "signal": (web.get("service") or {}).get("signal"),
    }


def _missing(side: dict) -> list[str]:
    missing = []
    if not side["program_sha256"]:
        missing.append("程序摘要")
    if not side["profile_digest"]:
        missing.append("档案摘要")
    return missing


def compare(a_dir: str, b_dir: str) -> dict:
    a, b = _side(a_dir), _side(b_dir)
    rows = []
    for name in sorted(set(a["layout_after"]) | set(b["layout_after"])):
        left = a["layout_after"].get(name, UNRECORDED)
        right = b["layout_after"].get(name, UNRECORDED)
        rows.append({"path": name, "a": left, "b": right, "same": left == right})
    env_diff = [row for row in rows if not row["same"]]
    same_outcome = a["outcome"] == b["outcome"] and a["outcome"] != "not_recorded"

    missing = sorted(set(_missing(a)) | set(_missing(b)))
    diffs = []
    if a["program_sha256"] and b["program_sha256"] and \
            a["program_sha256"] != b["program_sha256"]:
        diffs.append("程序摘要")
    if a["profile_digest"] and b["profile_digest"] and \
            a["profile_digest"] != b["profile_digest"]:
        diffs.append("服务准备配置")
    if env_diff:
        diffs.append("运行环境（" + "、".join(row["path"] for row in env_diff[:4]) + "）")

    if not a["has_web"] or not b["has_web"]:
        status = "unknown_conditions"
        missing = missing or ["网页服务记录"]
    elif missing:
        status = "unknown_conditions"
    elif diffs:
        status = "conditions_differ"
    else:
        status = "same_verified"

    notes: list[str] = []
    if not a["has_web"] or not b["has_web"]:
        notes.append("至少一侧没有网页服务记录：无法对照，需要先各自完成一次检查。")
    if missing:
        notes.append("缺少 " + "、".join(missing) + "：无法确认两次是不是同一组条件。")
    if status == "same_verified" and not same_outcome:
        notes.append("条件相同但观察结果不同：这不是可比性问题，应保留差异并复核"
                     "（可能是时序、端口占用或样本不同）。")
    if status == "same_verified" and same_outcome:
        notes.append("条件与观察都一致，可作为该构建的回归基线。")

    return {
        "a": a, "b": b,
        "same_input": bool(a["program_sha256"]) and a["program_sha256"] == b["program_sha256"],
        "same_outcome": same_outcome,
        "rows": rows, "env_diff": env_diff,
        "differences": diffs, "missing": missing,
        "status": status, "status_text": STATUS_TEXT[status],
        "comparable": status != "unknown_conditions",
        "notes": notes,
    }


def _cell(value) -> str:
    if value is None or value == "":
        return UNRECORDED
    return str(value).replace("|", "\\|")


def markdown(cmp: dict) -> str:
    a, b = cmp["a"], cmp["b"]
    lines = ["# 两次运行对照", "",
             f"**结论**　{cmp['status_text']}", "",
             f"- A：`{a['dir']}`（{a['time']}，运行编号 `{a['run_id']}`）",
             f"- B：`{b['dir']}`（{b['time']}，运行编号 `{b['run_id']}`）", ""]

    lines += ["## 一、输入是否相同", "", "| 项 | A | B |", "| --- | --- | --- |"]
    lines.append(f"| 程序 SHA-256 | `{_cell(a['program_sha256'])[:16]}…` | "
                 f"`{_cell(b['program_sha256'])[:16]}…` |")
    lines.append(f"| 服务档案 | {_cell(a['profile'])}（版本 {_cell(a['profile_version'])}） | "
                 f"{_cell(b['profile'])}（版本 {_cell(b['profile_version'])}） |")
    lines.append(f"| 档案摘要 | `{_cell(a['profile_digest'])[:12]}…` | "
                 f"`{_cell(b['profile_digest'])[:12]}…` |")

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
            lines += ["", f"{name} 侧的准备动作："]
            for item in side["changes"][:8]:
                note = f"（{item.get('note')}）" if item.get("note") else ""
                lines.append(f"- `{item.get('path')}`：{item.get('from')} → "
                             f"{item.get('to')}{note}")

    lines += ["", "## 三、观察是否可比", "",
              "| 项 | A | B |", "| --- | --- | --- |",
              f"| 结论 | {_cell(a['outcome_text'])} | {_cell(b['outcome_text'])} |",
              f"| HTTP 状态 | {_cell(a['status'])} | {_cell(b['status'])} |",
              f"| 采样字节 | {_cell(a['sampled_bytes'])} | {_cell(b['sampled_bytes'])} |",
              f"| 耗时 | {_cell(a['elapsed_ms'])} ms | {_cell(b['elapsed_ms'])} ms |",
              "", "可比：**是**" if cmp["comparable"] else "可比：**否**（关键条件缺失）"]

    for row in cmp["env_diff"]:
        if "nvram" in row["path"]:
            def _seen(side):
                text = _cell(side["outcome_text"])
                return text + (f"（信号 {side['signal']}）" if side.get("signal") else "")
            lines += ["", f"**条件与观察**　A 侧 `{row['path']}` 为 {row['a']}，观察到"
                          f"「{_seen(a)}」；B 侧为 {row['b']}，观察到「{_seen(b)}」。"]
            break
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
    if getattr(args, "json", None):
        with open(args.json, "w", encoding="utf-8") as stream:
            json.dump(cmp, stream, ensure_ascii=False, indent=1)
    return EXIT_CODE.get(cmp["status"], 1)
