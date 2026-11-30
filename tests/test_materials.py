"""材料绑定与改判的端到端测试（不碰 VM，用合成运行目录）。"""
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import cli_auto, materials  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_materials")


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def make_run(name="run"):
    dst = os.path.join(SCRATCH, name)
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    os.makedirs(dst)
    rep = {"binaries": [{
        "path": "sbin/httpd",
        "agent_rows": [{
            "chain": {"function": "log_marker", "address": "0x401120",
                      "source_api": "fprintf", "source_param": "marker",
                      "sink": "fprintf", "sink_category": "fmt"},
            "evidence": {"check": 'fprintf(g_log, "marker=%s", m)'},
            "judge": {"verdict": "CONFIRMED", "reason": "未见检查"},
        }],
    }]}
    with open(os.path.join(dst, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(rep, fh, ensure_ascii=False)
    return dst


def add_material(run, name="diagd", bind=None, field="marker", code=None, log=None):
    base = os.path.join(run, "materials", name)
    os.makedirs(base, exist_ok=True)
    (open(os.path.join(base, "bind.json"), "w", encoding="utf-8")).write(
        json.dumps(bind or {"binary": "sbin/httpd", "function": "log_marker"},
                   ensure_ascii=False))
    (open(os.path.join(base, "requirement.json"), "w", encoding="utf-8")).write(
        json.dumps({"id": "R1", "field": field, "must": "redact",
                    "applies_to": "diagd"}, ensure_ascii=False))
    (open(os.path.join(base, "decompiled.txt"), "w", encoding="utf-8")).write(
        code if code is not None else
        'void log_marker(const char *m)\n{\n    fprintf(g_log, "marker=%s\\n", m);\n}\n')
    if log is not None:
        (open(os.path.join(base, "selftest.log"), "w", encoding="utf-8")).write(log)
    return base


def status(run):
    path = os.path.join(run, "verdicts.json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)["items"][0]["status"]


def main() -> int:
    ok = True
    os.makedirs(SCRATCH, exist_ok=True)

    # 1) 有材料 + 原值日志 → 成立
    run = make_run("full")
    add_material(run, log="2026-11-30T10:00:00Z diagd: marker=DEMO-TEST-MARKER")
    cli_auto.write_verdicts(run, "RUN-1")
    ok &= check("材料齐全 → 成立", status(run) == "vulnerable", status(run))

    # 2) 去掉日志 → 变弱
    run2 = make_run("nolog")
    add_material(run2, log=None)
    cli_auto.write_verdicts(run2, "RUN-2")
    ok &= check("去掉决定性日志 → 疑似", status(run2) == "suspected", status(run2))

    # 3) 材料绑定不上（函数不同）→ 不改判
    run3 = make_run("unbound")
    add_material(run3, bind={"binary": "sbin/httpd", "function": "other"},
                 log="diagd: marker=DEMO-TEST-MARKER")
    cli_auto.write_verdicts(run3, "RUN-3")
    ok &= check("绑定不上 → 保持原判", status(run3) == "suspected", status(run3))

    # 4) 停用规则 → 保持原判
    run4 = make_run("disabled")
    add_material(run4, log="diagd: marker=DEMO-TEST-MARKER")
    os.environ["FWMAP_MATERIALS"] = "off"
    try:
        cli_auto.write_verdicts(run4, "RUN-4")
    finally:
        os.environ.pop("FWMAP_MATERIALS", None)
    ok &= check("FWMAP_MATERIALS=off → 不改判", status(run4) == "suspected",
                status(run4))

    # 5) 材料文件被渲染成可点页面，且证据指向它
    run5 = make_run("rendered")
    add_material(run5, log="diagd: marker=DEMO-TEST-MARKER")
    cli_auto.write_verdicts(run5, "RUN-5")
    has_page = os.path.isfile(os.path.join(run5, "materials", "diagd", "decompiled.html"))
    ok &= check("材料渲染成页面", has_page)
    item = json.load(open(os.path.join(run5, "verdicts.json"), encoding="utf-8"))["items"][0]
    ok &= check("证据指向材料页",
                any("materials/diagd" in str(e.get("path")) for e in item["evidence"]),
                item["evidence"])
    ok &= check("裁决记录了材料名",
                json.load(open(os.path.join(run5, "verdicts.json"),
                               encoding="utf-8"))["materials"] == ["diagd"])

    # 5a) 材料规则自己的主张，不沿用数据流模板
    item0 = json.load(open(os.path.join(run5, "verdicts.json"), encoding="utf-8"))["items"][0]
    ok &= check("主张来自要求（遮盖），不是溢出模板",
                "遮盖" in item0["claim"] and "长度" not in item0["claim"], item0["claim"])
    ok &= check("主张写明组件", "diagd" in item0["claim"], item0["claim"])
    # 5b) requirement.json 带 BOM 也能读（Windows 记事本常见）
    for name in ("bind.json", "requirement.json"):
        path = os.path.join(run5, "materials", "diagd", name)
        data = open(path, encoding="utf-8").read()
        open(path, "w", encoding="utf-8-sig").write(data)
    cli_auto.write_verdicts(run5, "RUN-5b")
    ok &= check("BOM 材料仍能判成立", status(run5) == "vulnerable", status(run5))
    # 6) 提供者匹配逻辑本身
    items = materials.load(os.path.join(run5, "materials"))
    prov = materials.provider(items)
    ok &= check("provider 命中同函数",
                prov("sbin/httpd", {"chain": {"function": "log_marker"}}) is not None)
    ok &= check("provider 不命中别的函数",
                prov("sbin/httpd", {"chain": {"function": "x"}}) is None)

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
