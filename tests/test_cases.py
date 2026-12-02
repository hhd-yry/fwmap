"""三案例验收：A 成立、B 排除、C 存疑，以及证据变化时结论要跟着变。

    python tests/test_cases.py
"""
import importlib.util
import json
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import verdict as V  # noqa: E402

CASES = os.path.join(ROOT, "examples", "cases")
MAT = os.path.join(CASES, "material")
SCRATCH = os.path.join(ROOT, "out", "_test_cases")


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def _load_build():
    spec = importlib.util.spec_from_file_location(
        "cases_build", os.path.join(CASES, "build.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _copy(case: str, name: str) -> str:
    dst = os.path.join(SCRATCH, name)
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    shutil.copytree(os.path.join(MAT, case), dst)
    return dst


def _patch(path: str, old: str, new: str) -> None:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text.replace(old, new))


def main() -> int:
    ok = True
    if os.path.isdir(SCRATCH):
        shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)
    mod = _load_build()

    # ---- A：要求 + 无替换的调用 + 显示原文的日志 → 成立
    va = mod.judge_material(os.path.join(MAT, "a"))
    ok &= check("A 判「缺陷成立」", va["status"] == V.VULNERABLE, va["status"])
    ok &= check("A 裁决完整", V.validate(va) == [], V.validate(va))
    ok &= check("A 的证据不复制原值，只写登记值",
                any("登记值" in e["excerpt"] for e in va["evidence"])
                and all("DEMO-TEST-MARKER" not in e["excerpt"] for e in va["evidence"]),
                va["evidence"])
    ok &= check("A 没有留下缺口", not va["gaps"], va["gaps"])
    ok &= check("A 说明可交付维护者", "维护者" in va["action"], va["action"])

    # ---- B：调用点被包住 + 被调函数返回固定串 → 排除
    vb = mod.judge_material(os.path.join(MAT, "b"))
    ok &= check("B 判「已排除」", vb["status"] == V.REFUTED, vb["status"])
    ok &= check("B 有调用行 + 返回值 + 日志三条反证",
                sum(1 for e in vb["evidence"] if e["role"] == "counter") == 3,
                vb["evidence"])
    ok &= check("B 写明排除范围", "其它日志路径" in vb["coverage"], vb["coverage"])

    # ---- C：缺实现、缺运行日志 → 存疑，且缺口写清楚
    vc = mod.judge_material(os.path.join(MAT, "c"))
    ok &= check("C 判「疑似漏洞」", vc["status"] == V.SUSPECTED, vc["status"])
    ok &= check("C 列出缺实现", any("format_marker" in g for g in vc["gaps"]), vc["gaps"])
    ok &= check("C 列出缺运行日志", any("日志" in g for g in vc["gaps"]), vc["gaps"])
    ok &= check("C 不声称已泄露", "已泄露" not in vc["reason"], vc["reason"])

    # ---- 去掉决定性材料：结论必须变弱
    a2 = _copy("a", "a-no-raw-log")
    _patch(os.path.join(a2, "selftest.log"), "marker=DEMO-TEST-MARKER", "marker=[redacted]")
    ok &= check("A 去掉原文日志 → 降为疑似",
                mod.judge_material(a2)["status"] == V.SUSPECTED, mod.judge_material(a2)["status"])

    b2 = _copy("b", "b-no-impl")
    _patch(os.path.join(b2, "decompiled.txt"), '    return "[redacted]";\n', "")
    vb2 = mod.judge_material(b2)
    ok &= check("B 去掉实现 → 降为疑似", vb2["status"] == V.SUSPECTED, vb2["status"])
    ok &= check("B 降级后写明缺什么", any("redact_marker" in g for g in vb2["gaps"]),
                vb2["gaps"])

    c2 = _copy("c", "c-with-log")
    with open(os.path.join(c2, "selftest.log"), "w", encoding="utf-8") as fh:
        fh.write("2026-11-28T10:00:01Z diagd: marker=[redacted]\n")
    vc2 = mod.judge_material(c2)
    ok &= check("C 补了日志仍缺实现 → 还是疑似",
                vc2["status"] == V.SUSPECTED and len(vc2["gaps"]) == 1, vc2["gaps"])
    ok &= check("C 缺口只剩实现", any("实现" in g for g in vc2["gaps"]), vc2["gaps"])

    # ---- 调换函数顺序：结论不变
    b3 = _copy("b", "b-reordered")
    p = os.path.join(b3, "decompiled.txt")
    with open(p, encoding="utf-8") as fh:
        text = fh.read()
    head, rest = text.split("char *redact_marker", 1)
    red_fn, tail = rest.split("void log_marker", 1)
    log_fn, boot = tail.split("void log_boot", 1)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(head + "void log_marker" + log_fn + "\nchar *redact_marker" + red_fn
                 + "void log_boot" + boot)
    ok &= check("调换函数顺序后 B 结论不变",
                mod.judge_material(b3)["status"] == V.REFUTED, mod.judge_material(b3)["status"])

    # ---- 三例一起生成，索引分清三种状态
    out = os.path.join(SCRATCH, "out")
    rc = mod.main(["--out", out])
    ok &= check("三例构建成功", rc == 0, rc)
    index = open(os.path.join(out, "index.html"), encoding="utf-8").read()
    for word in ("缺陷成立", "此条告警已排除", "疑似漏洞"):
        ok &= check(f"索引里出现「{word}」", word in index)
    ok &= check("索引标明自建示例", "自建示例" in index)

    # ---- 从裁决重建：结论不变，材料链接都能落到行
    for case in ("a", "b", "c"):
        rpt = os.path.join(out, case, "report.html")
        before = open(rpt, encoding="utf-8").read()
        os.remove(rpt)
        rc = mod.main(["--case", case, "--out", out, "--from-verdict"])
        after = open(rpt, encoding="utf-8").read()
        ok &= check(f"{case.upper()} 可从裁决重建", rc == 0 and len(after) > 500, rc)
        ok &= check(f"{case.upper()} 重建不改结论",
                    V.STATUS_LABEL[mod.build_one(case, out, from_verdict=True)["status"]]
                    in after)
        hrefs = re.findall(r'href="(material/[^"]+#L\d+)"', after)
        bad = []
        for h in hrefs:
            path, anchor = h.split("#", 1)
            fp = os.path.join(out, case, path)
            if not os.path.isfile(fp) or f'id="{anchor}"' not in open(fp, encoding="utf-8").read():
                bad.append(h)
        ok &= check(f"{case.upper()} 的 {len(hrefs)} 个材料链接都有效", hrefs and not bad, bad)

    # ---- 对照表（不加载模型时也要能出表）
    spec = importlib.util.spec_from_file_location(
        "cases_compare", os.path.join(CASES, "compare.py"))
    cmp_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cmp_mod)
    cmp_out = os.path.join(SCRATCH, "cmp")
    rc = cmp_mod.main(["--no-model", "--out", cmp_out])
    ok &= check("对照表能生成（不加载模型）", rc == 0, rc)
    table = open(os.path.join(cmp_out, "compare.md"), encoding="utf-8").read()
    ok &= check("三例各一行",
                all(f"| {c} |" in table for c in ("A", "B", "C")), table[:400])
    ok &= check("未跑模型时如实标注", table.count("（未运行）") == 3, table[:400])
    ok &= check("对照表落 JSON", os.path.isfile(os.path.join(cmp_out, "compare.json")))

    shutil.rmtree(SCRATCH, ignore_errors=True)
    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
