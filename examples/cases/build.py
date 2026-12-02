"""三个案例：A 缺陷成立 / B 误报排除 / C 材料不足。

三例调用的是**同一条生产判断**（`fwmap.logcheck.judge`），材料不同，结论不同；
判断不依赖案例名、目录名或固定行号。

    python examples/cases/build.py              # 三例都判，写 preview/
    python examples/cases/build.py --case b     # 只判一例
    python examples/cases/build.py --from-verdict   # 只从已有裁决重新渲染
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from fwmap import logcheck  # noqa: E402
from fwmap import verdict as V  # noqa: E402

DEMO_NOTE = ("自建示例：材料、组件与测试标识均为虚构，用于验收"
             "「工具能否根据证据作出并说明判断」。")

DEFAULT_OUT = os.path.join(HERE, "preview")
CASES = ("a", "b", "c")
TITLE = {"a": "案例 A：缺陷成立", "b": "案例 B：误报被排除", "c": "案例 C：材料不足"}

ACTION = {
    V.VULNERABLE: "可以把这项交给该组件维护者：位置、写入行为和实际输出都已定位。",
    V.REFUTED: "无需处理；已排除的记录保留编号，日后可以重新打开。",
    V.SUSPECTED: "补齐上面缺的材料后可以再判；在此之前不要当成已泄露，也不要当成已排除。",
    V.UNFINISHED: "需要补齐材料（要求或写入位置）。",
}


def _read(mat: str, name: str) -> str:
    with open(os.path.join(mat, name), encoding="utf-8-sig") as fh:
        return fh.read()


def _lines(mat: str, name: str) -> list[str]:
    try:
        return _read(mat, name).splitlines()
    except OSError:
        return []


def judge_material(mat: str) -> dict:
    """从材料目录判一条：要求 + 代码 (+ 正常日志)。"""
    alert = json.loads(_read(mat, "alert.json"))
    requirement = json.loads(_read(mat, "requirement.json"))
    material = {
        "component": requirement.get("applies_to") or "diagd",
        "code": _lines(mat, "decompiled.txt"),
        "log": _lines(mat, "selftest.log"),
        "paths": {"code": "material/decompiled.html",
                  "log": "material/selftest.html",
                  "requirement": "material/requirement.html"},
    }
    core = logcheck.judge(material, requirement)
    field = requirement.get("field") or "字段"
    status = core["status"]
    return {
        "id": alert.get("id") or "?",
        "demo": True,
        "claim": alert.get("claim") or f"诊断日志把 `{field}` 原样写入",
        "status": status,
        "reason": core["reason"],
        "location": alert.get("location") or {},
        "evidence": core["evidence"],
        "gaps": core["gaps"],
        "coverage": (f"只覆盖 `{material['component']}` 的这条写入路径；"
                     "同一个程序里的其它日志路径没有核对，不因这一条而一并排除。"),
        "action": ACTION.get(status, "见判断依据。"),
        "decided_by": core["decided_by"],
    }


# 三例共用同一个判断函数：差异只来自材料，不来自案例名
JUDGES = {case: judge_material for case in CASES}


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
