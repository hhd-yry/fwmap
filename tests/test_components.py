"""组件识别：三种验收材料（明确版本 / 只有名称 / 冲突来源）。"""
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import components as K  # noqa: E402


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def main() -> int:
    ok = True
    tmp = tempfile.mkdtemp(prefix="fwmap-comp-")

    # 材料一：带明确包名与版本的记录 → 要能指回原字段与行号
    a = os.path.join(tmp, "a")
    os.makedirs(os.path.join(a, "usr", "lib", "opkg"))
    status = os.path.join(a, "usr", "lib", "opkg", "status")
    open(status, "w", encoding="utf-8").write(
        "Package: ntpclient\nVersion: 2010.11.4-1\n\n"
        "Package: busybox\nVersion: 1.19.4-1\n\n")
    r = K.scan(a)
    names = {c["name"]: c for c in r["components"]}
    ok &= check("读到包清单标记", r["structural"] is True and
                r["sources"]["package_db"] == "usr/lib/opkg/status", r["sources"])
    ok &= check("版本解析正确", names["ntpclient"]["version"] == "2010.11.4-1",
                names["ntpclient"])
    ok &= check("证据指回原文件与行号",
                names["ntpclient"]["evidence"][0]["path"] == "usr/lib/opkg/status"
                and names["ntpclient"]["evidence"][0]["line"] == 2,
                names["ntpclient"]["evidence"])
    ok &= check("状态为有版本", names["ntpclient"]["status"] == "confirmed")

    # 材料二：只有名称、没有版本 → 名称候选，版本未知
    b = os.path.join(tmp, "b")
    os.makedirs(os.path.join(b, "bin"))
    open(os.path.join(b, "bin", "httpd"), "wb").write(b"\x7fELF" + b"\x00" * (70 * 1024))
    r2 = K.scan(b)
    ok &= check("没有元数据时不当成有版本", r2["structural"] is False, r2["coverage"])
    ok &= check("给出名称候选且版本未知",
                len(r2["components"]) == 1
                and r2["components"][0]["name"] == "httpd"
                and r2["components"][0]["status"] == "name_only"
                and r2["components"][0]["version"] is None, r2["components"])

    # 材料三：两个来源都能读到时，各自成条目
    c = os.path.join(tmp, "c")
    os.makedirs(os.path.join(c, "usr", "lib", "opkg"))
    os.makedirs(os.path.join(c, "etc"))
    open(os.path.join(c, "usr", "lib", "opkg", "status"), "w", encoding="utf-8").write(
        "Package: busybox\nVersion: 1.19.4-1\n\n")
    open(os.path.join(c, "etc", "openwrt_release"), "w", encoding="utf-8").write(
        "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='15.05'\n")
    r3 = K.scan(c)
    comps = {x["name"]: x for x in r3["components"]}
    ok &= check("包清单与系统版本分别成条目",
                "busybox" in comps and "OpenWrt" in comps, list(comps))
    ok &= check("OpenWrt 版本来自 openwrt_release",
                comps["OpenWrt"]["version"] == "15.05", comps["OpenWrt"])

    # 材料三续：同名不同版本 → conflict，两个出处都留，且不替用户选版本
    tmpdir = os.path.join(tmp, "d")
    os.makedirs(os.path.join(tmpdir, "usr", "lib", "opkg"))
    open(os.path.join(tmpdir, "usr", "lib", "opkg", "status"), "w",
         encoding="utf-8").write("Package: busybox\nVersion: 1.19.4-1\n\n")
    os.makedirs(os.path.join(tmpdir, "etc"))
    open(os.path.join(tmpdir, "etc", "openwrt_release"), "w", encoding="utf-8").write(
        "DISTRIB_ID='busybox'\nDISTRIB_RELEASE='1.24.0'\n")
    r4 = K.scan(tmpdir)
    hit = [x for x in r4["components"] if x["name"].lower() == "busybox"][0]
    ok &= check("同名不同版本判冲突", hit["status"] == "conflict", hit)
    ok &= check("冲突时两个出处都保留", len(hit["evidence"]) == 2, hit["evidence"])
    ok &= check("冲突时不替用户选版本", hit["version"] is None, hit)

    # 渲染：没有公告数据时不能写成"已匹配"；有版本 / 版本冲突要分开说
    md = K.render_markdown(r)
    ok &= check("有版本但没有公告数据 → 本次数据未覆盖",
                "本次数据未覆盖" in md, md[:500])
    md4 = K.render_markdown(r4)
    ok &= check("版本冲突 → 公告适用性待核对",
                "待核对（版本冲突）" in md4, md4[:500])
    ok &= check("不再断言没做组件级版本识别",
                "没有做组件级版本识别" not in md)

    shutil.rmtree(tmp, ignore_errors=True)
    print()
    print("PASS（组件识别）" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
