"""材料绑定与改判的端到端测试（不碰 VM，用合成运行目录）。"""
import hashlib
import json
import os
import shutil
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import cli_auto, cli_materials, health, materials  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_materials")
RUN = "2026-12-02 10:00:00"
PROBE = "DEMO-TEST-MARKER"


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def make_run(name="run", binary="sbin/diagd", run_id=RUN):
    dst = os.path.join(SCRATCH, name)
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    rootfs = os.path.join(dst, "rootfs", "sbin")
    os.makedirs(rootfs)
    with open(os.path.join(rootfs, "diagd"), "wb") as fh:
        fh.write(b"\x7fELF" + b"demo-diagd")
    sha = hashlib.sha256(open(os.path.join(rootfs, "diagd"), "rb").read()).hexdigest()
    dst = os.path.join(dst)
    rep = {"rootfs": os.path.join(dst, "rootfs"), "binaries": [{
        "path": binary,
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
    with open(os.path.join(dst, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"started_at": run_id, "status": "completed",
                   "stages": [], "input_kind": "dir"}, fh, ensure_ascii=False)
    make_run.sha = sha          # type: ignore[attr-defined]
    return dst


def add_material(run, name="diagd", bind=None, field="marker", code=None, log=None,
                 requirement=None, proven=True):
    base = os.path.join(run, "materials", name)
    os.makedirs(base, exist_ok=True)
    payload = {"binary": "sbin/diagd", "function": "log_marker"}
    if proven:
        payload.update({"run": RUN, "program_sha256": make_run.sha,
                        "rule": "log.redaction",
                        "check": {"path": "decompiled.txt", "line": 6}})
    if bind is not None:
        payload = bind
    (open(os.path.join(base, "bind.json"), "w", encoding="utf-8")).write(
        json.dumps(payload, ensure_ascii=False))
    req = {"id": "R1", "field": field, "must": "redact", "param": "m",
           "probe": PROBE, "applies_to": "diagd"}
    req.update(requirement or {})
    (open(os.path.join(base, "requirement.json"), "w", encoding="utf-8")).write(
        json.dumps(req, ensure_ascii=False))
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


def payload(run):
    with open(os.path.join(run, "verdicts.json"), encoding="utf-8") as fh:
        return json.load(fh)


def main() -> int:
    ok = True
    os.makedirs(SCRATCH, exist_ok=True)

    # 1) 有来源 + 原值日志 → 成立
    run = make_run("full")
    add_material(run, log=f"2026-12-02T10:00:00Z diagd: marker={PROBE}")
    cli_auto.write_verdicts(run, RUN)
    ok &= check("full material -> vulnerable", status(run) == "vulnerable", status(run))
    mats = payload(run)["materials"]
    ok &= check("verdicts records read/bound",
                mats["read"][0]["name"] == "diagd"
                and mats["bound"][0]["verdicts"] == ["R1"], mats)

    # 2) 去掉日志 → 变弱
    run2 = make_run("nolog")
    add_material(run2, log=None)
    cli_auto.write_verdicts(run2, RUN)
    ok &= check("no log -> suspected", status(run2) == "suspected", status(run2))

    # 3) 绑定不上（函数不同）→ 不改判
    run3 = make_run("unbound")
    add_material(run3, bind={"binary": "sbin/diagd", "function": "other"},
                 log=f"diagd: marker={PROBE}")
    cli_auto.write_verdicts(run3, RUN)
    ok &= check("bind mismatch keeps verdict", status(run3) == "suspected", status(run3))
    ok &= check("unbound material is not reported as bound",
                not payload(run3)["materials"]["bound"], payload(run3)["materials"])

    # 4) 停用规则 → 保持原判
    run4 = make_run("disabled")
    add_material(run4, log=f"diagd: marker={PROBE}")
    os.environ["FWMAP_MATERIALS"] = "off"
    try:
        cli_auto.write_verdicts(run4, RUN)
    finally:
        os.environ.pop("FWMAP_MATERIALS", None)
    ok &= check("FWMAP_MATERIALS=off keeps verdict", status(run4) == "suspected",
                status(run4))

    # 5) 空绑定 / 只有未知字段 → 不匹配任何告警
    run5 = make_run("emptybind")
    add_material(run5, bind={"schema": 2, "rule": "log.redaction"},
                 log=f"diagd: marker={PROBE}")
    cli_auto.write_verdicts(run5, RUN)
    ok &= check("empty binding keeps verdict", status(run5) == "suspected",
                status(run5))
    skipped = payload(run5)["materials"]["skipped"]
    ok &= check("empty binding says why",
                any("绑定为空" in s["reason"] for s in skipped), skipped)
    ok &= check("matches() rejects empty binding",
                not materials.matches({"bind": {"rule": "x"}}, "sbin/diagd",
                                      {"chain": {"function": "log_marker"}}))

    # 6) 两份材料同时匹配 → 冲突，不用排序第一份
    run6 = make_run("conflict")
    add_material(run6, name="a", log=f"diagd: marker={PROBE}")
    add_material(run6, name="b", log=f"diagd: marker={PROBE}")
    cli_auto.write_verdicts(run6, RUN)
    ok &= check("conflict keeps verdict", status(run6) == "suspected", status(run6))
    skipped = payload(run6)["materials"]["skipped"]
    ok &= check("conflict names both", any("同时匹配" in s["reason"] for s in skipped),
                skipped)

    # 7) 旧运行材料：自动入口跳过；手动要 --import
    run7 = make_run("stale")
    stale = {"binary": "sbin/diagd", "function": "log_marker",
             "run": "2020-01-01 00:00:00", "program_sha256": make_run.sha}
    add_material(run7, bind=stale, log=f"diagd: marker={PROBE}")
    cli_auto.write_verdicts(run7, RUN)
    ok &= check("stale material skipped in auto", status(run7) == "suspected",
                status(run7))
    ok &= check("stale reason mentions the other run",
                any("另一次运行" in s["reason"]
                    for s in payload(run7)["materials"]["skipped"]),
                payload(run7)["materials"]["skipped"])
    cli_auto.write_verdicts(run7, RUN, strict=False, allow_stale=False)
    ok &= check("manual without import skips stale", status(run7) == "suspected",
                status(run7))
    cli_auto.write_verdicts(run7, RUN, strict=False, allow_stale=True)
    ok &= check("manual with import uses stale", status(run7) == "vulnerable",
                status(run7))

    # 8) 没有来源信息：自动跳过，手动可用
    run8 = make_run("nosource")
    add_material(run8, proven=False, log=f"diagd: marker={PROBE}")
    cli_auto.write_verdicts(run8, RUN)
    ok &= check("no provenance skipped in auto", status(run8) == "suspected",
                status(run8))
    ok &= check("no provenance says why",
                any("来源未记录" in s["reason"]
                    for s in payload(run8)["materials"]["skipped"]),
                payload(run8)["materials"]["skipped"])
    cli_auto.write_verdicts(run8, RUN, strict=False)
    ok &= check("manual accepts unverified material", status(run8) == "vulnerable",
                status(run8))

    # 9) 材料页与证据
    run9 = make_run("rendered")
    add_material(run9, log=f"diagd: marker={PROBE}")
    cli_auto.write_verdicts(run9, RUN)
    for name in ("decompiled.html", "selftest.html", "requirement.html"):
        ok &= check(f"material page {name}",
                    os.path.isfile(os.path.join(run9, "materials", "diagd", name)))
    item = payload(run9)["items"][0]
    ok &= check("evidence points at material pages",
                any("materials/diagd" in str(e.get("path")) for e in item["evidence"]),
                item["evidence"])
    ok &= check("requirement evidence is present",
                any(e.get("role") == "requirement" for e in item["evidence"]),
                item["evidence"])
    ok &= check("claim comes from the requirement",
                "遮盖" in item["claim"] and "长度" not in item["claim"], item["claim"])
    ok &= check("claim names the component", "diagd" in item["claim"], item["claim"])
    ok &= check("support is recorded", (item.get("support") or {}).get("name") == "diagd",
                item.get("support"))
    req_html = open(os.path.join(run9, "materials", "diagd", "requirement.html"),
                    encoding="utf-8").read()
    log_html = open(os.path.join(run9, "materials", "diagd", "selftest.html"),
                    encoding="utf-8").read()
    ok &= check("requirement page hides the probe value",
                PROBE not in req_html and "本次观察标记值" in req_html, req_html[:200])
    ok &= check("log page hides the probe value",
                PROBE not in log_html and "本次观察标记值" in log_html, log_html[:300])
    ok &= check("log page keeps line anchors", 'id="L1"' in log_html, log_html[:300])

    # 10) 重算后首页与明细一起更新
    args = types.SimpleNamespace(outdir=run9, import_=False)
    cli_materials.main(args)
    home = open(os.path.join(run9, "体检报告.md"), encoding="utf-8").read()
    ok &= check("recompute updates homepage count",
                "1 条成立" in home and "逐项裁决 1 条" in home, home[:600])
    ok &= check("recompute updates run.json stage",
                json.load(open(os.path.join(run9, "run.json"),
                               encoding="utf-8"))["stages"][-1]["detail"].startswith(
                                   "1 条：成立 1"),
                json.load(open(os.path.join(run9, "run.json"), encoding="utf-8")))

    # 11) 独立检查项：材料绑不上任何静态告警，规则也要自己出结论
    run11 = make_run("independent")
    code11 = ('void log_boot(const char *m)\n{\n'
              '    fprintf(g_log, "marker=%s\\n", m);\n}\n')
    add_material(run11, name="sec-log",
                 bind={"binary": "sbin/diagd", "function": "log_boot",
                       "run": RUN, "program_sha256": make_run.sha,
                       "rule": "log.redaction",
                       "check": {"path": "decompiled.txt", "line": 3,
                                 "addr": "0x401200"}},
                 code=code11, log=f"diagd: marker={PROBE}")
    cli_auto.write_verdicts(run11, RUN)
    items = payload(run11)["items"]
    ok &= check("independent check is generated", len(items) == 2, [i["id"] for i in items])
    indep = [i for i in items if i.get("_independent")]
    ok &= check("independent check is vulnerable",
                indep and indep[0]["status"] == "vulnerable", indep)
    ok &= check("independent check has its own id", indep and indep[0]["id"] == "R2", indep)
    ok &= check("independent check points at its function",
                indep and indep[0]["location"]["function"] == "log_boot", indep)
    ok &= check("independent check is marked verified",
                indep and (indep[0].get("support") or {}).get("verified") is True,
                indep)
    health.write(run11)
    home11 = open(os.path.join(run11, "体检报告.md"), encoding="utf-8").read()
    ok &= check("homepage lists independent checks",
                "独立安全检查" in home11 and "R2" in home11, home11[:1200])

    # 12) 独立检查也必须过来源核对：旧运行、摘要不符都跳过
    run12 = make_run("independent-stale")
    add_material(run12, name="sec-log",
                 bind={"binary": "sbin/diagd", "function": "log_boot",
                       "run": "2020-01-01 00:00:00",
                       "program_sha256": make_run.sha, "rule": "log.redaction"},
                 code=code11, log=f"diagd: marker={PROBE}")
    cli_auto.write_verdicts(run12, RUN)
    items12 = payload(run12)["items"]
    ok &= check("stale independent check is not generated",
                len(items12) == 1 and not any(i.get("_independent") for i in items12),
                [i["id"] for i in items12])
    ok &= check("stale independent check says why",
                any("另一次运行" in s["reason"]
                    for s in payload(run12)["materials"]["skipped"]),
                payload(run12)["materials"]["skipped"])

    run13 = make_run("independent-sha")
    add_material(run13, name="sec-log",
                 bind={"binary": "sbin/diagd", "function": "log_boot",
                       "run": RUN, "program_sha256": "0" * 64,
                       "rule": "log.redaction"},
                 code=code11, log=f"diagd: marker={PROBE}")
    cli_auto.write_verdicts(run13, RUN)
    items13 = payload(run13)["items"]
    ok &= check("sha-mismatched independent check is not generated",
                len(items13) == 1 and not any(i.get("_independent") for i in items13),
                [i["id"] for i in items13])
    ok &= check("sha-mismatched independent check says why",
                any("摘要" in s["reason"]
                    for s in payload(run13)["materials"]["skipped"]),
                payload(run13)["materials"]["skipped"])

    # 14) 手动导入且无法核对来源：单列并标「来源未核对」，不能冒充已核对
    run14 = make_run("independent-manual")
    add_material(run14, name="sec-log", proven=False,
                 bind={"binary": "sbin/diagd", "function": "log_boot",
                       "rule": "log.redaction"},
                 code=code11, log=f"diagd: marker={PROBE}")
    cli_auto.write_verdicts(run14, RUN, strict=False)
    indep14 = [i for i in payload(run14)["items"] if i.get("_independent")]
    ok &= check("manual independent check is generated",
                bool(indep14) and indep14[0]["status"] == "vulnerable", indep14)
    ok &= check("manual independent check is not marked verified",
                indep14 and (indep14[0].get("support") or {}).get("verified") is False,
                indep14)
    health.write(run14)
    home14 = open(os.path.join(run14, "体检报告.md"), encoding="utf-8").read()
    ok &= check("homepage labels unverified source",
                "来源未核对" in home14, home14[:1200])

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
