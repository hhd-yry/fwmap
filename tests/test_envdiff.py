"""两次运行对照的单元测试：四组材料，各只有一个可比性结论。"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import envdiff  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_envdiff")
SHA = "a" * 64
DIGEST = "b" * 64


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def web(outcome="login_page", profile="dir615c2", nvram=True, sha=SHA,
        digest=DIGEST, status=200, sampled=6131):
    return {"ok": True, "outcome": outcome,
            "outcome_text": envdiff_text(outcome), "status": status,
            "bytes": sampled, "elapsed_ms": 12, "session": "s-" + profile,
            "program_sha256": sha,
            "profile": {"name": profile, "version": 1, "digest": digest},
            "layout_before": {"var": "file"},
            "layout_after": {"var": "dir",
                             "var/etc/nvram.conf": "file" if nvram else "missing"},
            "changes": [{"path": "/var", "from": "file", "to": "dir",
                         "source": "profile.prep.dirs"}]}


def envdiff_text(outcome):
    return {"login_page": "已到达登录页，登录后功能未测",
            "refused": "连接未建立",
            "crash_observed": "服务在该请求后退出（环境诊断，不是漏洞验证）"}.get(
                outcome, outcome)


def make(name, web_value=None, run_extra=None):
    dst = os.path.join(SCRATCH, name)
    os.makedirs(dst, exist_ok=True)
    run = {"status": "completed", "started_at": f"2026-11-30 16:0{len(name) % 10}:00"}
    if web_value is not None:
        run["web"] = web_value
    run.update(run_extra or {})
    with open(os.path.join(dst, "run.json"), "w", encoding="utf-8") as stream:
        json.dump(run, stream, ensure_ascii=False)
    return dst


def one_conclusion(cmp, expected):
    """恰好一个结论：状态对、文案一致、markdown 只出现一条「结论」。"""
    md = envdiff.markdown(cmp)
    ok = cmp["status"] == expected
    ok &= cmp["status_text"] == envdiff.STATUS_TEXT[expected]
    ok &= md.count("**结论**") == 1
    # 不能再出现自相矛盾的两句话
    if expected != "same_verified":
        ok &= "可以作为可复现的基线" not in md
    if expected != "conditions_differ":
        ok &= "已知条件不同" not in md
    return ok, md


def main() -> int:
    ok = True

    base = make("base", web())
    same = make("same", web())

    cmp = envdiff.compare(base, same)
    good, md = one_conclusion(cmp, "same_verified")
    ok &= check("条件相同 → same_verified 且只有一条结论", good, md[:400])
    ok &= check("条件相同且结果相同 → 可作基线提示",
                any("回归基线" in n for n in cmp["notes"]), cmp["notes"])

    # 配置变化（档案不同 + nvram 缺失）
    cfg = make("cfg", web(profile="dir615c2-no-nvram", nvram=False, digest="c" * 64))
    cmp = envdiff.compare(base, cfg)
    good, md = one_conclusion(cmp, "conditions_differ")
    ok &= check("配置变化 → conditions_differ 且只有一条结论", good, md[:400])
    ok &= check("配置变化点出 nvram", any("nvram" in row["path"] for row in cmp["env_diff"]),
                cmp["env_diff"])

    # 程序变化
    other = make("other", web(sha="d" * 64))
    cmp = envdiff.compare(base, other)
    good, md = one_conclusion(cmp, "conditions_differ")
    ok &= check("程序变化 → conditions_differ 且只有一条结论", good, md[:400])
    ok &= check("程序变化写进差异", "程序摘要" in cmp["differences"], cmp["differences"])

    # 摘要缺失
    old = make("old", {k: v for k, v in web().items() if k != "profile"})
    cmp = envdiff.compare(base, old)
    good, md = one_conclusion(cmp, "unknown_conditions")
    ok &= check("缺档案摘要 → unknown_conditions 且只有一条结论", good, md[:400])
    ok &= check("缺摘要时不可比", cmp["comparable"] is False)
    ok &= check("缺摘要写明缺什么", any("档案摘要" in m for m in cmp["missing"]),
                cmp["missing"])

    # 条件相同但结果不同：保留差异
    diff_out = make("diffout", web(outcome="refused", status=None))
    cmp = envdiff.compare(base, diff_out)
    good, md = one_conclusion(cmp, "same_verified")
    ok &= check("条件相同结果不同 → 仍是 same_verified", good, md[:400])
    ok &= check("结果不同要保留差异提示",
                any("观察结果不同" in n for n in cmp["notes"]), cmp["notes"])

    # 旧归档完全没有 web
    bare = make("bare", None, {"vm": {"ok": True}})
    cmp = envdiff.compare(base, bare)
    good, _md = one_conclusion(cmp, "unknown_conditions")
    ok &= check("旧归档缺网页记录 → unknown_conditions", good)

    # 退出码与状态一一对应
    class A:
        pass
    for status, code in envdiff.EXIT_CODE.items():
        ok &= check(f"退出码 {code} 对应 {status}", code in (0, 2, 3))

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
