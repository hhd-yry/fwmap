"""案例 B：一条看起来可疑的告警，被作用在该处的反证排除。

    python examples/case-b/build.py                     # 用本目录 material 判一次
    python examples/case-b/build.py --material <目录> --out <目录>

判与渲染分开：
1. 先判一次，把结论写进 `verdict.json`（状态、理由、证据位置、缺口）；
2. 再从 `verdict.json` 渲染报告（`--from-verdict`），不重新判断。
这样「打开报告」永远不会重新问模型，也不会因为材料变了而悄悄改口。
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from fwmap import verdict as V  # noqa: E402

DEMO_NOTE = ("自建示例：案例 B（误报被排除）。材料与测试标识均为虚构，"
             "用于验收「工具能否根据反证排除一条告警」。")

DEFAULT_MATERIAL = os.path.join(HERE, "material")
DEFAULT_OUT = os.path.join(HERE, "preview")

FILES = ("requirement.md", "alert.json", "decompiled.txt", "selftest.log")


def _read(d: str, name: str) -> str:
    with open(os.path.join(d, name), encoding="utf-8") as fh:
        return fh.read()


def _find(lines: list[str], *needles: str) -> int | None:
    """返回第一个同时包含所有 needle 的行号（1 开始）。"""
    for i, line in enumerate(lines, 1):
        if all(n in line for n in needles):
            return i
    return None


def judge(material_dir: str) -> dict:
    """确定性检查，不调用模型。返回一条裁决记录。"""
    alert = json.loads(_read(material_dir, "alert.json"))
    code = _read(material_dir, "decompiled.txt")
    log = _read(material_dir, "selftest.log")
    lines = code.splitlines()
    log_lines = log.splitlines()

    call = _find(lines, "fprintf", "redact_marker(")
    ret = _find(lines, "return", "redacted")
    evidence = [{
        "id": "R1", "role": "requirement", "path": "material/requirement.html",
        "line": 1, "excerpt": "诊断日志不得输出测试标识原文",
    }]
    gaps: list[str] = []

    if call:
        evidence.append({
            "id": "E1", "role": "counter", "path": "material/decompiled.html",
            "line": call,
            "excerpt": lines[call - 1].strip(),
        })
    if ret:
        evidence.append({
            "id": "E2", "role": "counter", "path": "material/decompiled.html",
            "line": ret,
            "excerpt": lines[ret - 1].strip(),
        })
    logged = _find(log_lines, "marker=")
    if logged:
        evidence.append({
            "id": "E3", "role": "corroborate", "path": "material/selftest.html",
            "line": logged, "excerpt": log_lines[logged - 1].strip(),
        })

    if call and ret:
        status = V.REFUTED
        reason = ("写入日志的实参在调用点被 `redact_marker()` 包住，"
                  "而这个函数只返回固定串 `[redacted]`；同构建自检日志里也是 `marker=[redacted]`。")
        action = "无需处理；已排除的记录保留编号，日后可以重新打开。"
    elif call:
        status = V.SUSPECTED
        reason = ("调用点看起来包了一层 `redact_marker()`，但材料里没有这个函数的实现，"
                  "无法确定它返回原文还是固定串。")
        action = "需要拿到 `redact_marker` 的实现，或这个构建的运行日志，再判一次。"
        gaps.append("`redact_marker()` 的返回值：原文还是固定串")
    else:
        status = V.UNFINISHED
        reason = "材料里没有找到写入测试标识的日志调用，无法就这条告警下结论。"
        action = "需要补齐反编译摘录。"
        gaps.append("写入测试标识的日志调用位置")

    return {
        "id": alert.get("id") or "A-1",
        "demo": True,
        "claim": alert.get("claim") or "诊断程序把测试标识原样写入诊断日志",
        "status": status,
        "reason": reason,
        "location": alert.get("location") or {},
        "evidence": evidence,
        "gaps": gaps,
        "coverage": ("只覆盖 `log_marker()` 这一条写入路径；`log_boot()` 等其它日志路径没有核对，"
                     "不因本条排除而一并排除。"),
        "action": action,
        "decided_by": "rule（调用点是否包住 + 被调函数是否返回固定串）",
    }


def material_pages(material_dir: str, out_dir: str) -> None:
    for name in ("requirement.md", "decompiled.txt", "selftest.log"):
        V.render_material(os.path.join(material_dir, name),
                          os.path.join(out_dir, "material",
                                       os.path.splitext(name)[0] + ".html"),
                          title=name)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--material", default=DEFAULT_MATERIAL)
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--from-verdict", action="store_true",
                    help="只从 out/verdict.json 重新渲染，不重新判断")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    vpath = os.path.join(a.out, "verdict.json")

    if a.from_verdict:
        if not os.path.isfile(vpath):
            print(f"[!] 没有 {vpath}，先跑一次判断")
            return 2
        v = V.load(vpath)
    else:
        v = judge(a.material)
        bad = V.validate(v)
        if bad:
            print(f"[!] 裁决记录不完整：{bad}")
            return 1
        V.save(vpath, v)
        material_pages(a.material, a.out)

    paths = V.render_report(v, a.out, demo_note=DEMO_NOTE)
    print(f"[{V.STATUS_LABEL[v['status']]}] {v['claim']}")
    print(f"    理由：{v['reason']}")
    print(f"    报告：{paths['html']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
