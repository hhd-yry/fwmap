"""诊断日志遮盖检查：生产代码本身的行为，不经过任何示例目录。

    python tests/test_logcheck.py
"""
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import adjudicate as A  # noqa: E402
from fwmap import logcheck  # noqa: E402
from fwmap import verdict as V  # noqa: E402

PROBE = "DEMO-TEST-MARKER"
REQ = {"id": "R1", "field": "marker", "must": "redact", "param": "m",
       "probe": PROBE}
PATHS = {"code": "material/code.html", "log": "material/log.html"}
SCRATCH = os.path.join(ROOT, "out", "_test_logcheck")


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def _mat(code, log=None, requirement=None):
    return {"component": "diagd", "code": code.splitlines(),
            "log": (log or "").splitlines(), "paths": PATHS}


def main() -> int:
    ok = True

    # 没有要求 → 未覆盖，不硬判
    v = logcheck.judge(_mat('fprintf(g_log, "marker=%s\\n", m);'), None)
    ok &= check("no requirement -> unfinished",
                v["status"] == V.UNFINISHED and "未覆盖" in v["reason"], v)

    # 有要求但找不到写入位置
    v = logcheck.judge(_mat('printf("hello\\n");'), REQ)
    ok &= check("no call site -> unfinished + gap",
                v["status"] == V.UNFINISHED and any("位置" in g for g in v["gaps"]), v)

    # 要求不完整：没有 must / must 不是遮盖类
    v = logcheck.judge(_mat('fprintf(g_log, "marker=%s\\n", m);'),
                       {"id": "R1", "field": "marker"})
    ok &= check("missing must -> unfinished", v["status"] == V.UNFINISHED
                and "must" in v["reason"], v)
    v = logcheck.judge(_mat('fprintf(g_log, "marker=%s\\n", m);'),
                       {"id": "R1", "field": "marker", "must": "encrypt"})
    ok &= check("non-redaction requirement -> unfinished",
                v["status"] == V.UNFINISHED and "不是遮盖类" in v["reason"], v)

    # 原样写入 + 登记值出现在日志 → 成立
    code = 'void log_marker(const char *m)\n{\n    fprintf(g_log, "marker=%s\\n", m);\n}'
    log = f"2026-11-28T10:00:01Z diagd: marker={PROBE}"
    v = logcheck.judge(_mat(code, log), REQ)
    ok &= check("raw write + registered probe -> vulnerable",
                v["status"] == V.VULNERABLE, v)
    ok &= check("vulnerable has call + log evidence",
                {e["role"] for e in v["evidence"]} >= {"requirement", "support",
                                                       "corroborate"}, v["evidence"])
    ok &= check("vulnerable has no gaps", not v["gaps"], v["gaps"])
    ok &= check("log excerpt does not copy the probe value",
                all(PROBE not in e["excerpt"] for e in v["evidence"]), v["evidence"])
    ok &= check("requirement is cited",
                any(e["role"] == "requirement" for e in v["evidence"]), v["evidence"])

    # 日志里出现非遮盖值，但要求没有登记观察标记值 → 不能判成立
    v = logcheck.judge(_mat(code, log), dict(REQ, probe=""))
    ok &= check("no probe -> suspected (value unverified)",
                v["status"] == V.SUSPECTED and "标记值" in v["reason"], v)
    ok &= check("no probe writes the gap",
                any("probe" in g or "标记值" in g for g in v["gaps"]), v["gaps"])

    # `***` 是遮盖值，不是原值
    v = logcheck.judge(_mat(code, "diagd: marker=***"), REQ)
    ok &= check("*** mask -> not vulnerable", v["status"] != V.VULNERABLE, v)
    ok &= check("*** mask is reported as conflict",
                v["status"] == V.SUSPECTED and "冲突" in v["reason"], v)

    # 包装函数所有分支都返回固定遮盖串 + 日志是遮盖值 → 排除
    code_b = ('char *redact_marker(const char *m)\n{\n    (void)m;\n'
              '    return "[redacted]";\n}\n\n'
              'void log_marker(const char *m)\n{\n'
              '    fprintf(g_log, "marker=%s\\n", redact_marker(m));\n}')
    v = logcheck.judge(_mat(code_b, "diagd: marker=[redacted]"), REQ)
    ok &= check("all returns masked + masked log -> refuted",
                v["status"] == V.REFUTED, v)
    ok &= check("refuted cites requirement + call + return + log",
                sum(1 for e in v["evidence"] if e["role"] == "counter") == 3,
                v["evidence"])

    # 缺日志时不能写「正常日志里也是遮盖值」
    v = logcheck.judge(_mat(code_b), REQ)
    ok &= check("all returns masked + no log -> refuted by code",
                v["status"] == V.REFUTED, v)
    ok &= check("no-log refuted says code only, not log",
                "未用运行输出印证" in v["reason"]
                and "正常日志里也是遮盖值" not in v["reason"], v["reason"])
    ok &= check("no-log refuted keeps the log gap",
                any("日志" in g for g in v["gaps"]), v["gaps"])

    # 代码只有一个固定返回值，但还有别的分支原样返回 → 不能判排除
    code_mixed = ('char *redact_marker(const char *m)\n{\n'
                  '    if (m[0] == 0) return "[redacted]";\n'
                  '    return m;\n}\n\n'
                  'void log_marker(const char *m)\n{\n'
                  '    fprintf(g_log, "marker=%s\\n", redact_marker(m));\n}')
    v = logcheck.judge(_mat(code_mixed, f"diagd: marker={PROBE}"), REQ)
    ok &= check("one fixed return is not enough -> not refuted",
                v["status"] == V.VULNERABLE, v)
    v = logcheck.judge(_mat(code_mixed, "diagd: marker=[redacted]"), REQ)
    ok &= check("mixed branches + masked log -> suspected",
                v["status"] == V.SUSPECTED, v)
    ok &= check("mixed branches write the branch gap",
                any("分支" in g for g in v["gaps"]), v["gaps"])

    # 只有声明、没有实现 → 疑似，两条缺口
    code_c = ('char *format_marker(const char *m);\n\n'
              'void log_marker(const char *m)\n{\n'
              '    fprintf(g_log, "marker=%s\\n", format_marker(m));\n}')
    v = logcheck.judge(_mat(code_c), REQ)
    ok &= check("missing implementation -> suspected", v["status"] == V.SUSPECTED, v)
    ok &= check("gaps say implementation + log",
                any("format_marker" in g for g in v["gaps"])
                and any("日志" in g for g in v["gaps"]), v["gaps"])

    # 代码说遮盖、日志却是登记值 → 冲突
    v = logcheck.judge(_mat(code_b, f"diagd: marker={PROBE}"), REQ)
    ok &= check("code masked vs log raw -> suspected conflict",
                v["status"] == V.SUSPECTED and "冲突" in v["reason"], v)

    # 包装函数原样返回 + 登记值日志 → 成立
    code_d = ('char *format_marker(const char *m)\n{\n    return m;\n}\n\n'
              'void log_marker(const char *m)\n{\n'
              '    fprintf(g_log, "marker=%s\\n", format_marker(m));\n}')
    v = logcheck.judge(_mat(code_d, f"diagd: marker={PROBE}"), REQ)
    ok &= check("wrapper returns input + probe log -> vulnerable",
                v["status"] == V.VULNERABLE, v)

    # 生产裁决：有同次材料时能给出「成立」，而不是把旧判词改名
    row = {"chain": {"function": "log_marker", "address": "0x401120",
                     "source_api": "fprintf", "source_param": "marker",
                     "sink": "fprintf", "sink_category": "fmt"},
           "evidence": {"check": 'fprintf(g_log, "marker=%s", m)'},
           "judge": {"verdict": "CONFIRMED", "reason": "模型认为未见检查"}}
    rep = {"binaries": [{"path": "bin/diagd", "agent_rows": [row]}]}
    plain = A.from_report(rep)
    ok &= check("no material keeps the legacy verdict", plain[0]["status"] == V.SUSPECTED,
                plain[0])
    wired = A.from_report(
        rep, material_for=lambda _b, _r: {"material": _mat(code, log),
                                         "requirement": REQ})
    ok &= check("same-run material yields vulnerable",
                wired[0]["status"] == V.VULNERABLE, wired[0])
    ok &= check("vulnerable passes validation", V.validate(wired[0]) == [],
                V.validate(wired[0]))
    ok &= check("location still points at this binary",
                wired[0]["location"]["path"] == "bin/diagd", wired[0]["location"])

    shutil.rmtree(SCRATCH, ignore_errors=True)
    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
