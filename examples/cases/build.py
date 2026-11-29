"""三个案例：A 缺陷成立 / B 误报排除 / C 材料不足。

    python examples/cases/build.py              # 三例都判，写 preview/
    python examples/cases/build.py --case b     # 只判一例
    python examples/cases/build.py --from-verdict   # 只从已有裁决重新渲染

判与渲染分开：判断只在 build 时做一次，写进 `<case>/verdict.json`；
`--from-verdict` 只读裁决重建报告，不重新判断。
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from fwmap import verdict as V  # noqa: E402

DEMO_NOTE = ("自建示例：材料、组件与测试标识均为虚构，用于验收"
             "「工具能否根据证据作出并说明判断」。")

DEFAULT_OUT = os.path.join(HERE, "preview")
CASES = ("a", "b", "c")
TITLE = {"a": "案例 A：缺陷成立", "b": "案例 B：误报被排除", "c": "案例 C：材料不足"}


def _read(mat: str, name: str) -> str:
    with open(os.path.join(mat, name), encoding="utf-8") as fh:
        return fh.read()


def _lines(mat: str, name: str) -> list[str]:
    try:
        return _read(mat, name).splitlines()
    except OSError:
        return []


def _find(lines: list[str], *needles: str) -> int | None:
    for i, line in enumerate(lines, 1):
        if all(n in line for n in needles):
            return i
    return None


def _req() -> dict:
    return {"id": "R1", "role": "requirement", "path": "material/requirement.html",
            "line": 1, "excerpt": "诊断日志不得输出测试标识原文"}


def _ev(eid: str, role: str, page: str, line: int, excerpt: str) -> dict:
    return {"id": eid, "role": role, "path": f"material/{page}.html",
            "line": line, "excerpt": excerpt}


def _base(mat: str, case: str) -> dict:
    alert = json.loads(_read(mat, "alert.json"))
    return {
        "id": alert.get("id") or case.upper(),
        "demo": True,
        "claim": alert.get("claim") or "诊断程序把测试标识原样写入诊断日志",
        "location": alert.get("location") or {},
        "evidence": [_req()],
        "gaps": [],
    }


def judge_a(mat: str) -> dict:
    """调用点没有遮盖，且同构建日志里出现了完整标识 → 缺陷成立。"""
    v = _base(mat, "a")
    code, log = _lines(mat, "decompiled.txt"), _lines(mat, "selftest.log")
    call = _find(code, "fprintf(g_log", "marker=")
    logged = _find(log, "marker=")
    if not call:
        v.update(status=V.UNFINISHED, reason="材料里没有定位到写入日志的调用。",
                 action="需要补齐反编译摘录。",
                 gaps=["写入测试标识的日志调用位置"])
        return v
    v["evidence"].append(_ev("E1", "support", "decompiled", call, code[call - 1].strip()))
    if logged:
        v["evidence"].append(_ev("E2", "support", "selftest", logged, log[logged - 1].strip()))
    raw = bool(logged and "redacted" not in log[logged - 1])
    if raw:
        v.update(
            status=V.VULNERABLE,
            reason=("写入日志的实参就是测试标识本身，调用点没有替换；"
                    "同构建的自检日志里出现了完整标识 `DEMO-TEST-MARKER`。"),
            action="可以把这项交给该组件维护者：位置、写入行为和实际输出都已定位。",
        )
    else:
        v.update(
            status=V.SUSPECTED,
            reason="调用点没有看到替换，但同构建日志里没有出现原文，无法确定这条路径是否真会被写入。",
            action="需要这个构建在触发条件下的运行日志。",
            gaps=["触发条件下的运行日志"],
        )
    v["coverage"] = "只覆盖 `log_marker()` 这一条写入路径；`log_boot()` 等其它路径没有核对。"
    v["decided_by"] = "rule（调用点有没有替换 + 同构建日志里是原文还是遮盖值）"
    return v


def judge_b(mat: str) -> dict:
    """调用点被遮盖函数包住，且该函数只返回固定串 → 告警排除。"""
    v = _base(mat, "b")
    code, log = _lines(mat, "decompiled.txt"), _lines(mat, "selftest.log")
    call = _find(code, "fprintf", "redact_marker(")
    ret = _find(code, "return", "redacted")
    if not call:
        v.update(status=V.UNFINISHED, reason="材料里没有找到写入测试标识的日志调用。",
                 action="需要补齐反编译摘录。", gaps=["写入测试标识的日志调用位置"])
        return v
    v["evidence"].append(_ev("E1", "counter", "decompiled", call, code[call - 1].strip()))
    if ret:
        v["evidence"].append(_ev("E2", "counter", "decompiled", ret, code[ret - 1].strip()))
    logged = _find(log, "marker=")
    if logged:
        v["evidence"].append(_ev("E3", "corroborate", "selftest", logged, log[logged - 1].strip()))
    if ret:
        v.update(
            status=V.REFUTED,
            reason=("写入日志的实参在调用点被 `redact_marker()` 包住，而这个函数只返回固定串 "
                    "`[redacted]`；同构建自检日志里也是 `marker=[redacted]`。"),
            action="无需处理；已排除的记录保留编号，日后可以重新打开。",
        )
    else:
        v.update(
            status=V.SUSPECTED,
            reason=("调用点看起来包了一层 `redact_marker()`，但材料里没有这个函数的实现，"
                    "无法确定它返回原文还是固定串。"),
            action="需要拿到 `redact_marker` 的实现，或这个构建的运行日志，再判一次。",
            gaps=["`redact_marker()` 的返回值：原文还是固定串"],
        )
    v["coverage"] = ("只覆盖 `log_marker()` 这一条写入路径；`log_boot()` 等其它日志路径没有核对，"
                     "不因本条排除而一并排除。")
    v["decided_by"] = "rule（调用点是否包住 + 被调函数是否返回固定串）"
    return v


def judge_c(mat: str) -> dict:
    """调用方把值交给一个实现不在材料里的函数 → 只能判「疑似」。"""
    v = _base(mat, "c")
    code, log = _lines(mat, "decompiled.txt"), _lines(mat, "selftest.log")
    call = _find(code, "fprintf(g_log", "marker=")
    impl = _find(code, "char *format_marker", "{")
    if not call:
        v.update(status=V.UNFINISHED, reason="材料里没有找到写入日志的调用。",
                 action="需要补齐反编译摘录。", gaps=["写入测试标识的日志调用位置"])
        return v
    v["evidence"].append(_ev("E1", "support", "decompiled", call, code[call - 1].strip()))
    logged = _find(log, "marker=")
    if logged:
        v["evidence"].append(_ev("E2", "corroborate", "selftest", logged, log[logged - 1].strip()))
    gaps = []
    if not impl:
        gaps.append("`format_marker()` 的实现：它返回原文还是遮盖值")
    if not logged:
        gaps.append("属于这个构建的运行日志")
    v.update(
        status=V.SUSPECTED,
        reason=("调用点把测试标识交给 `format_marker()` 再写日志，但材料里没有这个函数的实现，"
                "也没有能归属到该构建的运行日志，无法确定最终写出去的是什么。"),
        action="补齐上面两项材料后可以再判；在此之前不要当成已泄露，也不要当成已排除。",
        gaps=gaps,
    )
    v["coverage"] = "只覆盖 `log_marker()` 这一条写入路径；其它输出路径没有核对。"
    v["decided_by"] = "rule（调用方已定位，但关键实现与运行记录缺失）"
    return v


JUDGES = {"a": judge_a, "b": judge_b, "c": judge_c}


def material_pages(mat: str, out: str) -> None:
    for name in ("requirement.md", "decompiled.txt", "selftest.log"):
        src = os.path.join(mat, name)
        if os.path.isfile(src):
            V.render_material(src, os.path.join(out, "material",
                                                os.path.splitext(name)[0] + ".html"),
                              title=name)


def build_one(case: str, out_root: str, *, from_verdict: bool = False) -> dict:
    mat = os.path.join(HERE, "material", case)
    out = os.path.join(out_root, case)
    os.makedirs(out, exist_ok=True)
    vpath = os.path.join(out, "verdict.json")
    if from_verdict:
        v = V.load(vpath)
    else:
        v = JUDGES[case](mat)
        bad = V.validate(v)
        if bad:
            raise SystemExit(f"[!] 案例 {case} 的裁决不完整：{bad}")
        V.save(vpath, v)
        material_pages(mat, out)
    V.render_report(v, out, demo_note=DEMO_NOTE)
    return v


def write_index(out_root: str, results: dict) -> str:
    rows = []
    for case in CASES:
        v = results.get(case)
        if not v:
            continue
        label = V.STATUS_LABEL[v["status"]]
        rows.append(
            f'<li><a href="{case}/report.html"><b>案例 {case.upper()}：{label}</b></a>'
            f'<br><span class="claim">{v["claim"]}</span></li>')
    body = "\n".join(rows)
    page = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>三案例裁决</title>
<style>
 body{{font-family:"Microsoft YaHei",system-ui,sans-serif;max-width:820px;margin:36px auto;
      padding:0 18px;line-height:1.8;color:#1f2937}}
 h1{{font-size:22px;border-bottom:2px solid #e5e7eb;padding-bottom:8px}}
 .note{{background:#fff7ed;border-left:4px solid #f59e0b;padding:8px 12px}}
 li{{margin:14px 0}}
 .claim{{color:#475467;font-size:14px}}
 a{{color:#1d4ed8;text-decoration:none}}
</style></head><body>
<h1>三案例裁决</h1>
<p class="note"><b>自建示例</b>：材料、组件、测试标识均为虚构。三个案例外观相近，
结论分别应为「成立 / 已排除 / 存疑」，用来验收判断与证据链。</p>
<ul>{body}</ul>
</body></html>"""
    path = os.path.join(out_root, "index.html")
    os.makedirs(out_root, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)
    return path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", choices=CASES + ("all",), default="all")
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--from-verdict", action="store_true")
    a = ap.parse_args(argv)
    todo = CASES if a.case == "all" else (a.case,)
    results = {}
    for case in todo:
        v = build_one(case, a.out, from_verdict=a.from_verdict)
        results[case] = v
        print(f"[{case.upper()}] {V.STATUS_LABEL[v['status']]} — {v['claim']}")
    if a.case == "all":
        print(f"    索引：{write_index(a.out, results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
