"""组件 → 版本 → 公告：只有四种状态，每种都要给理由。

    python tests/test_advisories.py
"""
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import advisories as A  # noqa: E402
from fwmap import components as C  # noqa: E402

DEMO = os.path.join(ROOT, "examples", "advisory-demo")
SCRATCH = os.path.join(ROOT, "out", "_test_advisories")


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def _rec(**kw) -> dict:
    rec = {"id": "T-1", "publisher": "p", "product": {"name": "x", "vendor": None},
           "versions": {"introduced": "1.0", "fixed": "2.0",
                        "include_introduced": True, "include_fixed": False},
           "conditions": [], "source": {"snapshot": "2026-01-01"}}
    rec.update(kw)
    return rec


def main() -> int:
    ok = True

    # ---- 版本比较：只认数字点分
    ok &= check("普通版本", A.parse_version("2.0") == (2, 0))
    ok &= check("包修订号可比", A.parse_version("1.19.4-1") == (1, 19, 4, 1))
    ok &= check("日期式版本可比", A.parse_version("2010.11.4-1") == (2010, 11, 4, 1))
    ok &= check("两位小数段", A.parse_version("15.05") == (15, 5))
    for bad in ("2.0rc1", "1.2.3-beta", "", "v2", None):
        ok &= check(f"非数字版本判不可比：{bad!r}", A.parse_version(bad) is None)

    # ---- 区间边界
    comp = {"name": "x", "version": "1.5", "status": "confirmed"}
    st, _, _ = A.judge_one(comp, "1.5", _rec())
    ok &= check("区间内 → 匹配", st == A.MATCHED, st)
    st, why, _ = A.judge_one(comp, "2.0", _rec())
    ok &= check("等于修复版本 → 范围外", st == A.OUT_OF_RANGE, st)
    ok &= check("理由说明是修复版本", "修复版本" in why, why)
    st, _, _ = A.judge_one(comp, "0.9", _rec())
    ok &= check("早于引入版本 → 范围外", st == A.OUT_OF_RANGE, st)
    st, _, _ = A.judge_one(comp, "1.0", _rec(versions={"introduced": "1.0", "fixed": "2.0",
                                                      "include_introduced": False}))
    ok &= check("开区间起点 → 范围外", st == A.OUT_OF_RANGE, st)
    st, _, _ = A.judge_one(comp, "2.0", _rec(versions={"introduced": "1.0", "fixed": "2.0",
                                                      "include_fixed": True}))
    ok &= check("含终点 → 匹配", st == A.MATCHED, st)

    # ---- 版本不可比 / 没有区间 / 条件 / 厂商
    st, _, short = A.judge_one(comp, "2.0rc1", _rec())
    ok &= check("带后缀版本 → 待核对", st == A.NEEDS_CHECK and short == "版本后缀不可比",
                (st, short))
    st, _, short = A.judge_one(comp, "1.5", _rec(versions={}))
    ok &= check("公告没区间 → 待核对", st == A.NEEDS_CHECK and short == "公告没给区间")
    st, _, short = A.judge_one(comp, "1.5", _rec(conditions=["需要开启 WAN 管理"]))
    ok &= check("有额外条件 → 待核对", st == A.NEEDS_CHECK and short == "有未核实条件",
                (st, short))
    st, _, short = A.judge_one(comp, "1.5",
                               _rec(product={"name": "x", "vendor": "Other"}))
    ok &= check("厂商缺失 → 身份待核对", st == A.NEEDS_CHECK and short == "身份待核对",
                (st, short))

    # ---- 先判身份，再比版本：不同厂商不能报「版本范围不匹配」
    other = {"name": "x", "vendor": "B", "version": "3.0", "status": "confirmed"}
    rec_a = _rec(product={"name": "x", "vendor": "A"},
                 versions={"introduced": "1.0", "fixed": "2.0"})
    st, why, short = A.judge_one(other, "3.0", rec_a)
    ok &= check("同名不同厂商 + 版本在区间外 → 产品不匹配（不是版本不匹配）",
                st == A.PRODUCT_MISMATCH, (st, why))
    ok &= check("理由说清是厂商不同", "不同，不是同一个产品" in why, why)
    st, _, _ = A.judge_one({"name": "x", "vendor": "A", "version": "3.0",
                            "status": "confirmed"}, "3.0", rec_a)
    ok &= check("厂商一致 + 版本在区间外 → 版本范围不匹配", st == A.OUT_OF_RANGE, st)
    st, _, _ = A.judge_one({"name": "x", "vendor": "A", "version": "1.5",
                            "status": "confirmed"}, "1.5", rec_a)
    ok &= check("厂商一致 + 版本在区间内 → 匹配", st == A.MATCHED, st)
    st, _, _ = A.judge_one({"name": "x", "vendor": "a", "version": "1.5",
                            "status": "confirmed"}, "1.5", rec_a)
    ok &= check("厂商比较不分大小写", st == A.MATCHED, st)

    # ---- 四种状态：缺版本 / 冲突 / 无公告 / 匹配
    st = A.match_one({"name": "demo-unknown", "version": None, "status": "name_only"}, [])
    ok &= check("没有版本 → 待核对（缺版本）", st["status"] == A.NEEDS_CHECK
                and "缺版本" in st["text"], st)
    st = A.match_one({"name": "demo-conflict", "version": None, "status": "conflict"}, [])
    ok &= check("版本冲突 → 待核对（版本冲突）", st["status"] == A.NEEDS_CHECK
                and "冲突" in st["text"], st)
    st = A.match_one({"name": "nobody", "version": "9.9", "status": "confirmed"}, [])
    ok &= check("没有公告记录 → 未覆盖", st["status"] == A.NOT_COVERED, st)

    # ---- 聚合：一条匹配 + 一条待核对 → 整体待核对
    recs = [_rec(id="T-1"), _rec(id="T-2", conditions=["需要条件"])]
    st = A.match_one({"name": "x", "version": "1.5", "status": "confirmed"}, recs)
    ok &= check("多条公告时宁可待核对", st["status"] == A.NEEDS_CHECK, st)
    st = A.match_one({"name": "x", "version": "1.5", "status": "confirmed"}, [_rec()])
    ok &= check("单条匹配 → 匹配", st["status"] == A.MATCHED and "T-1" in st["text"], st)

    # ---- 记录加载：单条对象 / 数组 / 带 advisories 的对象
    os.makedirs(SCRATCH, exist_ok=True)
    for name, data in {
        "one.json": _rec(id="ONE"),
        "list.json": [_rec(id="L1"), _rec(id="L2")],
        "wrapped.json": {"advisories": [_rec(id="W1")]},
        "broken.json": None,
    }.items():
        p = os.path.join(SCRATCH, name)
        if data is None:
            open(p, "w", encoding="utf-8").write("{not json")
        else:
            json.dump(data, open(p, "w", encoding="utf-8"))
    ids = {r["id"] for r in A.load(SCRATCH)}
    ok &= check("三种记录写法都能读", ids == {"ONE", "L1", "L2", "W1"}, ids)
    ok &= check("坏文件跳过不炸", len(A.load(os.path.join(SCRATCH, "broken.json"))) == 0)

    # ---- 端到端：演示固件的八种情形（含行号回归）
    comp = C.scan(os.path.join(DEMO, "rootfs"))
    for c in comp["components"]:
        if c["name"] == "demo-fork":
            c["vendor"] = "Some Other Vendor"     # 与 build.py 一致：演示已知厂商
    A.attach(comp, A.load(os.path.join(DEMO, "advisories")))
    got = {c["name"]: comp["advisories"][c["name"].lower()]["status"] for c in comp["components"]}
    want = {"demo-component": A.MATCHED, "demo-edge": A.OUT_OF_RANGE,
            "demo-twin": A.NEEDS_CHECK, "demo-cond": A.NEEDS_CHECK,
            "demo-unknown": A.NEEDS_CHECK, "demo-conflict": A.NEEDS_CHECK,
            "demo-fork": A.PRODUCT_MISMATCH, "demo-other": A.NOT_COVERED}
    ok &= check("演示固件八种状态都能出现", got == want, got)
    ok &= check("厂商缺失显示「身份待核对」",
                comp["advisories"]["demo-twin"]["text"] == "身份待核对",
                comp["advisories"]["demo-twin"])
    ok &= check("厂商不同显示「产品不匹配」",
                comp["advisories"]["demo-fork"]["text"] == "`DEMO-003` 产品不匹配",
                comp["advisories"]["demo-fork"])
    lines = {c["name"]: c["evidence"][0]["line"] for c in comp["components"]}
    ok &= check("没有 Version 的包不沿用上一块的行号", lines.get("demo-unknown") == 21, lines)
    ok &= check("有 Version 的包指向 Version 行", lines.get("demo-cond") == 18, lines)

    md = C.render_markdown(comp, heading=None)
    for word in ("与 `DEMO-001` 匹配", "版本范围不匹配", "待核对（缺版本）", "本次数据未覆盖"):
        ok &= check(f"页面写出「{word}」", word in md, md[:600])
    ok &= check("公告来源是相对路径", "advisories/DEMO-001.json" in md and "C:\\" not in md)
    ok &= check("组件侧给出处", "`usr/lib/opkg/status : 第 2 行`" in md)
    ok &= check("公告侧给区间", "适用区间 >= 1.0 且 < 2.1" in md)
    ok &= check("条件未核实要说出来", "额外适用条件未核实" in md
                and "额外条件：仅当 WAN 管理页开启远程访问时可达" in md)

    # ---- 真实公告：录入之后，真实固件的 busybox（无版本）仍应判「缺版本」
    real = A.load()
    ok &= check("真实公告已录入", any(r.get("id") == "CVE-2021-42374" for r in real),
                [r.get("id") for r in real])
    if any(r.get("id") == "CVE-2021-42374" for r in real):
        busy = {"name": "busybox", "version": None, "status": "name_only"}
        m = A.match_one(busy, real)
        ok &= check("真实固件缺版本时仍判待核对",
                    m["status"] == A.NEEDS_CHECK and "缺版本" in m["text"], m)
        ok &= check("缺版本时也要把公告本身列出来",
                    any(i["id"] == "CVE-2021-42374" for i in m["items"]), m)
        ver = {"name": "busybox", "version": "1.19.4-1", "status": "confirmed",
               "vendor": "busybox"}
        m = A.match_one(ver, real)
        ok &= check("1.19.4 在受影响区间内，但有未核实条件",
                    m["status"] == A.NEEDS_CHECK and "未核实条件" in m["text"], m)
        m = A.match_one({"name": "busybox", "version": "1.34.0", "status": "confirmed",
                         "vendor": "busybox"}, real)
        ok &= check("1.34.0 是修复版本 → 范围外",
                    m["status"] == A.OUT_OF_RANGE, m)
        m = A.match_one({"name": "busybox", "version": "1.19.4-1", "status": "confirmed"},
                        real)
        ok &= check("没确认厂商时先停在身份待核对",
                    m["status"] == A.NEEDS_CHECK and m["text"] == "身份待核对", m)

    shutil.rmtree(SCRATCH, ignore_errors=True)
    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
