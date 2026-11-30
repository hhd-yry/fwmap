"""两次运行对照的单元测试（用夹具，不碰 VM）。"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import envdiff  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_envdiff")
SHA = "a" * 64


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def make(name, web=None, run_extra=None):
    dst = os.path.join(SCRATCH, name)
    os.makedirs(dst, exist_ok=True)
    run = {"status": "completed", "started_at": f"2026-11-30 15:0{name[-1]}:00"}
    if web is not None:
        run["web"] = web
    run.update(run_extra or {})
    with open(os.path.join(dst, "run.json"), "w", encoding="utf-8") as stream:
        json.dump(run, stream, ensure_ascii=False)
    return dst


def web(outcome="login_page", profile="dir615c2", nvram=True, sha=SHA,
        status=200, bytes_=6131, digest="digest-a"):
    after = {"var": "dir", "dev/null": "file", "var/etc/nvram.conf":
             ("file" if nvram else "missing")}
    return {"ok": True, "outcome": outcome,
            "outcome_text": envdiff_text(outcome), "status": status,
            "bytes": bytes_, "elapsed_ms": 12, "session": "s-" + profile,
            "program_sha256": sha,
            "profile": {"name": profile, "version": 1, "digest": digest},
            "layout_before": {"var": "file", "var/etc/nvram.conf": "missing"},
            "layout_after": after,
            "changes": [{"path": "/var", "from": "file", "to": "dir",
                         "source": "profile.prep.dirs", "note": "先删除同名的文件"}]}


def envdiff_text(outcome):
    return {"login_page": "已到达登录页，登录后功能未测",
            "refused": "连接未建立",
            "page_ok": "管理首页已响应",
            "timeout": "等待响应超时（不等于安全）"}.get(outcome, "未知")


def main() -> int:
    ok = True

    a = make("a", web(profile="dir615c2-no-nvram", nvram=False))
    b = make("b", web(profile="dir615c2", nvram=True))
    cmp = envdiff.compare(a, b)
    ok &= check("识别输入相同", cmp["same_input"], cmp)
    ok &= check("识别环境差异", any(row["path"] == "var/etc/nvram.conf"
                                   for row in cmp["env_diff"]), cmp["env_diff"])
    ok &= check("环境不同但结果相同时给出说明",
                any("不敏感" in note for note in cmp["notes"]), cmp["notes"])
    md = envdiff.markdown(cmp)
    ok &= check("对照文本包含三问", all(s in md for s in
                ("输入是否相同", "环境变了什么", "观察是否可比")), md[:200])
    ok &= check("对照文本写出两边的档案名",
                "dir615c2-no-nvram" in md and "dir615c2" in md)

    c = make("c", web(outcome="refused", nvram=True, status=None))
    cmp2 = envdiff.compare(b, c)
    ok &= check("输入与环境都相同、结果不同 → 提示偶发",
                any("时序" in note for note in cmp2["notes"]), cmp2["notes"])
    ok &= check("结果不同时仍标记可比", cmp2["comparable"])

    d = make("d", web(sha="b" * 64))
    cmp3 = envdiff.compare(b, d)
    ok &= check("程序摘要不同 → 不可比", not cmp3["comparable"], cmp3)
    ok &= check("跨构建给出提示", any("跨构建" in note for note in cmp3["notes"]),
                cmp3["notes"])

    old = make("e", None, {"vm": {"ok": True}})
    cmp4 = envdiff.compare(b, old)
    ok &= check("旧归档缺网页记录 → 不可比", not cmp4["comparable"])
    ok &= check("旧归档提示补齐", any("没有网页服务记录" in note for note in cmp4["notes"]),
                cmp4["notes"])

    # 档案版本化：同一版准备 vs 不同版
    same = make("f", web(digest="digest-a"))
    cmp5 = envdiff.compare(b, same)
    ok &= check("同版档案不报版本差异",
                not any("不是同一版" in note for note in cmp5["notes"]), cmp5["notes"])
    newer = make("g", web(digest="digest-b"))
    cmp6 = envdiff.compare(b, newer)
    ok &= check("不同版档案给出提示",
                any("不是同一版服务准备配置" in note for note in cmp6["notes"]),
                cmp6["notes"])
    ok &= check("对照文本写出档案摘要", "档案摘要" in envdiff.markdown(cmp6))

    old_style = make("h", {k: v for k, v in web().items() if k != "profile"})
    cmp7 = envdiff.compare(b, old_style)
    ok &= check("缺档案摘要时写「当时未记录」",
                any("档案摘要当时未记录" in note for note in cmp7["notes"]),
                cmp7["notes"])

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
