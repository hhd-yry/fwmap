"""案例 B 验收：看起来可疑的告警，被作用在该处的反证排除。

    python tests/test_case_b.py

检查四件事：结论对、证据能点开、去掉决定性材料后判断会变弱、从已有裁决重建不会改口。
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

CASE = os.path.join(ROOT, "examples", "case-b")
MAT = os.path.join(CASE, "material")
SCRATCH = os.path.join(ROOT, "out", "_test_case_b")


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def _load_build():
    spec = importlib.util.spec_from_file_location(
        "case_b_build", os.path.join(CASE, "build.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _copy_material(name: str) -> str:
    dst = os.path.join(SCRATCH, name)
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    shutil.copytree(MAT, dst)
    return dst


def main() -> int:
    ok = True
    if os.path.isdir(SCRATCH):
        shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)
    mod = _load_build()

    # ---- 1) 完整材料：应判「已排除」，且理由指向那条反证
    v = mod.judge(MAT)
    ok &= check("状态是「已排除」", v["status"] == V.REFUTED, v["status"])
    ok &= check("裁决记录字段完整", V.validate(v) == [], V.validate(v))
    ok &= check("理由说清是调用点被包住", "redact_marker" in v["reason"], v["reason"])
    roles = [e["role"] for e in v["evidence"]]
    ok &= check("给了要求 + 两条反证 + 佐证",
                roles.count("counter") == 2 and "requirement" in roles
                and "corroborate" in roles, roles)
    ok &= check("说明了排除的适用范围",
                "log_boot" in v["coverage"] and "没有核对" in v["coverage"], v["coverage"])
    ok &= check("没有留缺口", not v["gaps"], v["gaps"])

    # ---- 2) 去掉决定性材料（redact 的实现）：判断必须变弱
    mat2 = _copy_material("no-impl")
    p = os.path.join(mat2, "decompiled.txt")
    with open(p, encoding="utf-8") as fh:
        text = fh.read()
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text.replace('    return "[redacted]";\n', ""))
    v2 = mod.judge(mat2)
    ok &= check("缺实现 → 降为「疑似」", v2["status"] == V.SUSPECTED, v2["status"])
    ok &= check("缺口写明缺什么", any("redact_marker" in g for g in v2["gaps"]), v2["gaps"])
    ok &= check("不再声称已排除",
                "排除" not in v2["reason"], v2["reason"])
    ok &= check("反证只剩调用点一条",
                sum(1 for e in v2["evidence"] if e["role"] == "counter") == 1,
                v2["evidence"])

    # ---- 3) 连写入调用都找不到：未完成研判，不硬判
    mat3 = _copy_material("no-call")
    p = os.path.join(mat3, "decompiled.txt")
    with open(p, encoding="utf-8") as fh:
        text = fh.read()
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text.replace('fprintf(g_log, "marker=%s\\n", redact_marker(m));',
                              'puts("marker path not shown");'))
    v3 = mod.judge(mat3)
    ok &= check("没有调用 → 未完成研判", v3["status"] == V.UNFINISHED, v3["status"])
    ok &= check("未完成也说明缺什么", bool(v3["gaps"]), v3["gaps"])

    # ---- 4) 调换记录顺序：答案不变
    mat4 = _copy_material("reordered")
    p = os.path.join(mat4, "decompiled.txt")
    with open(p, encoding="utf-8") as fh:
        text = fh.read()
    head, rest = text.split("char *redact_marker", 1)
    red_fn, tail = rest.split("void log_marker", 1)
    log_fn, boot = tail.split("void log_boot", 1)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(head + "void log_marker" + log_fn + "\nchar *redact_marker" + red_fn
                 + "void log_boot" + boot)
    v4 = mod.judge(mat4)
    ok &= check("调换函数顺序后结论不变", v4["status"] == v["status"], v4["status"])

    # ---- 5) 生成报告，再只从 verdict.json 重建
    out = os.path.join(SCRATCH, "out")
    os.makedirs(out, exist_ok=True)
    rc = mod.main(["--material", MAT, "--out", out])
    ok &= check("构建成功", rc == 0, rc)
    vfile = os.path.join(out, "verdict.json")
    ok &= check("裁决落盘", os.path.isfile(vfile))
    with open(vfile, encoding="utf-8") as fh:
        saved = json.load(fh)
    ok &= check("落盘的就是判出来的", saved["status"] == v["status"], saved["status"])

    html = open(os.path.join(out, "report.html"), encoding="utf-8").read()
    ok &= check("报告标明自建示例", "自建示例" in html)
    ok &= check("报告写出「已排除」", "此条告警已排除" in html)
    os.remove(os.path.join(out, "report.html"))
    rc = mod.main(["--out", out, "--from-verdict"])
    ok &= check("可从既有裁决重建", rc == 0 and os.path.isfile(os.path.join(out, "report.html")), rc)
    rebuilt = open(os.path.join(out, "report.html"), encoding="utf-8").read()
    ok &= check("重建不改变结论",
                "此条告警已排除" in rebuilt and "redact_marker" in rebuilt
                and "只覆盖" in rebuilt)

    # ---- 6) 卡片里的材料链接都能落到具体行
    hrefs = re.findall(r'href="(material/[^"]+#L\d+)"', rebuilt)
    ok &= check("卡片给了 4 个可核对位置", len(hrefs) == 4, hrefs)
    bad = []
    for h in hrefs:
        path, anchor = h.split("#", 1)
        fp = os.path.join(out, path)
        if not os.path.isfile(fp) or f'id="{anchor}"' not in open(fp, encoding="utf-8").read():
            bad.append(h)
    ok &= check("每个链接都指向存在的那一行", not bad, bad)

    shutil.rmtree(SCRATCH, ignore_errors=True)
    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
