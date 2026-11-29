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

REQ = {"id": "R1", "field": "marker", "must": "redact"}
PATHS = {"code": "material/code.html", "log": "material/log.html"}
SCRATCH = os.path.join(ROOT, "out", "_test_logcheck")


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def _mat(code, log=None):
    return {"component": "diagd", "code": code.splitlines(),
            "log": (log or "").splitlines(), "paths": PATHS}


def main() -> int:
    ok = True

    # 没有要求 → 未覆盖，不硬判
    v = logcheck.judge(_mat('fprintf(g_log, "marker=%s\\n", m);'), None)
    ok &= check("没有要求 → 未完成（未覆盖此检查）",
                v["status"] == V.UNFINISHED and "未覆盖" in v["reason"], v)

    # 有要求但找不到写入位置
    v = logcheck.judge(_mat('printf("hello\\n");'), REQ)
    ok &= check("找不到写入调用 → 未完成，缺口写位置",
                v["status"] == V.UNFINISHED and any("位置" in g for g in v["gaps"]), v)

    # 原样写入 + 同构建日志出现原值 → 成立
    code = 'void log_marker(const char *m)\n{\n    fprintf(g_log, "marker=%s\\n", m);\n}'
    log = "2026-11-28T10:00:01Z diagd: marker=DEMO-TEST-MARKER"
    v = logcheck.judge(_mat(code, log), REQ)
    ok &= check("原样写入 + 原值日志 → 成立", v["status"] == V.VULNERABLE, v)
    ok &= check("成立时证据含调用行与日志行",
                {e["role"] for e in v["evidence"]} >= {"support", "corroborate"},
                v["evidence"])
    ok &= check("成立时没有缺口", not v["gaps"], v["gaps"])

    # 包装函数只返回固定串 + 日志是遮盖值 → 排除
    code_b = ('char *redact_marker(const char *m)\n{\n    (void)m;\n'
              '    return "[redacted]";\n}\n\n'
              'void log_marker(const char *m)\n{\n'
              '    fprintf(g_log, "marker=%s\\n", redact_marker(m));\n}')
    v = logcheck.judge(_mat(code_b, "diagd: marker=[redacted]"), REQ)
    ok &= check("包住 + 返回固定串 → 排除", v["status"] == V.REFUTED, v)
    ok &= check("排除时两条反证",
                sum(1 for e in v["evidence"] if e["role"] == "counter") == 2, v["evidence"])

    # 只有声明、没有实现 + 没有日志 → 疑似，两条缺口
    code_c = ('char *format_marker(const char *m);\n\n'
              'void log_marker(const char *m)\n{\n'
              '    fprintf(g_log, "marker=%s\\n", format_marker(m));\n}')
    v = logcheck.judge(_mat(code_c), REQ)
    ok &= check("实现缺失 → 疑似", v["status"] == V.SUSPECTED, v)
    ok &= check("缺口写实现与日志",
                any("format_marker" in g for g in v["gaps"])
                and any("日志" in g for g in v["gaps"]), v["gaps"])

    # 代码说遮盖、日志却是原值 → 冲突，不硬判
    v = logcheck.judge(_mat(code_b, "diagd: marker=DEMO-TEST-MARKER"), REQ)
    ok &= check("代码与日志冲突 → 疑似", v["status"] == V.SUSPECTED, v)
    ok &= check("冲突写明原因", "冲突" in v["reason"], v["reason"])

    # 包装函数原样返回 + 原值日志 → 成立
    code_d = ('char *format_marker(const char *m)\n{\n    return m;\n}\n\n'
              'void log_marker(const char *m)\n{\n'
              '    fprintf(g_log, "marker=%s\\n", format_marker(m));\n}')
    v = logcheck.judge(_mat(code_d, "diagd: marker=DEMO-TEST-MARKER"), REQ)
    ok &= check("包装函数原样返回 + 原值日志 → 成立",
                v["status"] == V.VULNERABLE, v)

    # 生产裁决：有同次材料时能给出「成立」，而不是把旧判词改名
    row = {"chain": {"function": "log_marker", "address": "0x401120",
                     "source_api": "fprintf", "source_param": "marker",
                     "sink": "fprintf", "sink_category": "fmt"},
           "evidence": {"check": 'fprintf(g_log, "marker=%s", m)'},
           "judge": {"verdict": "CONFIRMED", "reason": "模型认为未见检查"}}
    rep = {"binaries": [{"path": "bin/diagd", "agent_rows": [row]}]}
    plain = A.from_report(rep)
    ok &= check("没有材料时沿用旧判词（疑似）", plain[0]["status"] == V.SUSPECTED, plain[0])
    wired = A.from_report(
        rep, material_for=lambda _b, _r: {"material": _mat(code, log),
                                         "requirement": REQ})
    ok &= check("有同次材料时产出「成立」", wired[0]["status"] == V.VULNERABLE, wired[0])
    ok &= check("成立也要能通过校验", V.validate(wired[0]) == [], V.validate(wired[0]))
    ok &= check("位置仍指向本次程序",
                wired[0]["location"]["path"] == "bin/diagd", wired[0]["location"])

    shutil.rmtree(SCRATCH, ignore_errors=True)
    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
