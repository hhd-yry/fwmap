"""命令行入口。

用法：
    python -m fwmap scan <rootfs目录>            # 生成 report.html
    python -m fwmap scan <rootfs> -o out.html --json out.json --top 20
    python -m fwmap scan <单个ELF文件>
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .check import check, format_report
from .report import render_html
from .scan import scan

ROLE_LABEL = {
    "http_server": "HTTP服务",
    "network_service": "网络服务",
    "cgi_binary": "CGI",
    "library": "库",
    "tool": "工具",
    "busybox": "busybox",
    "other": "其他",
}


def _setup_console() -> None:
    """Windows 控制台默认走 GBK，打印 `✓` 和中文会直接 UnicodeEncodeError 崩掉
    （`fwmap check` 在 cmd/PowerShell 里必崩）。这里把代码页切到 UTF-8，
    并让 stdout/stderr 用 UTF-8 输出；真有编码问题也只会显示成替代字符，不会崩。
    """
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _fmt(n: int) -> str:
    if n >= 1048576:
        return f"{n/1048576:.1f}M"
    if n >= 1024:
        return f"{n/1024:.0f}K"
    return f"{n}B"


def _pad(s: str, width: int) -> str:
    """按显示宽度补空格（中文算 2 列）。"""
    w = sum(2 if ord(c) > 0x2E80 else 1 for c in s)
    return s + " " * max(0, width - w)


def cmd_triage(args) -> int:
    from .triage import triage

    def log(m):
        print(m, file=sys.stderr, flush=True)

    out = triage(args.rootfs, args.outdir, binaries=args.binaries, limit=args.limit,
                 use_agent=(not args.no_llm), top_chains=args.top_chains,
                 samples=args.samples,
                 force=args.force, use_auth=not args.no_auth,
                 use_verify=not args.no_verify, context=args.context or "",
                 log=log,
                 use_dyn=getattr(args, "dyn", False),
                 dyn_top=getattr(args, "dyn_top", 5),
                 dyn_port=getattr(args, "dyn_port", 80),
                 dyn_cmd=getattr(args, "dyn_cmd", "") or "",
                 dyn_check=getattr(args, "dyn_check", "") or "")
    # 全挂也要有非 0 退出码：否则 CI / 断网验收会把「四层一层都没跑成」当成通过。
    bins = out.get("binaries") or []
    dead = [b for b in bins if b.get("error") and not b.get("chain_list")]
    if bins and len(dead) == len(bins):
        print("[!] 所有二进制都分析失败，报告里的空结果不代表「没有漏洞」", file=sys.stderr)
        for b in dead[:3]:
            print(f"    {b.get('binary')}: {str(b.get('error'))[:100]}", file=sys.stderr)
        return 1
    return 0


def cmd_check(args) -> int:
    res = check(args.target)
    print(format_report(res))
    return 0 if res["ok"] else 1


def cmd_scan(args) -> int:
    if not os.path.exists(args.target):
        print(f"路径不存在: {args.target}", file=sys.stderr)
        return 2

    # 先自检：解包不完整时，扫描结果会"看起来很合理但其实是假的"
    if os.path.isdir(args.target):
        pre = check(args.target)
        if pre["issues"]:
            print("[!] rootfs 自检未通过，结果不可信：", file=sys.stderr)
            for i in pre["issues"]:
                print(f"    - {i}", file=sys.stderr)
            print("    运行 `fwmap check <rootfs>` 看完整报告", file=sys.stderr)

    print(f"[*] 扫描 {args.target} …", file=sys.stderr)
    res = scan(args.target, max_size=args.max_size * 1024 * 1024)
    print(f"[*] 文件 {res.files_seen} · ELF {res.elf_count}", file=sys.stderr)

    # 可选的 M2：对排名前 N 个二进制跑 Ghidra，把完整端点清单补进报告。
    # 每个二进制都要起一次 headless，很慢，所以默认关闭。
    if getattr(args, "m2", 0):
        from .m2 import extract

        for t in res.targets[: args.m2]:
            try:
                r = extract(t.abs_path)
                t.m2 = {"strategy": r["strategy"], "endpoints": r["endpoints"]}
                print(f"[*] M2 {t.rel_path}: {len(r['endpoints'])} 端点 "
                      f"({r['strategy']})", file=sys.stderr)
            except Exception as e:                      # noqa: BLE001
                t.m2 = {"strategy": "error", "endpoints": [], "error": str(e)}
                print(f"[!] M2 {t.rel_path} 失败: {e}", file=sys.stderr)

    out_html = args.output or os.path.join(
        os.path.dirname(os.path.abspath(args.target)) or ".",
        "fwmap-report.html",
    )
    render_html(res, out_html)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(res.to_dict(), fh, ensure_ascii=False, indent=2)

    top = res.targets[: args.top]
    if top:
        print()
        print(f"{_pad('分数', 6)}{_pad('角色', 12)}{_pad('架构', 12)}{_pad('大小', 8)}路径")
        print("-" * 88)
        for t in top:
            print(f"{_pad(str(t.score), 6)}"
                  f"{_pad(ROLE_LABEL.get(t.role, t.role), 12)}"
                  f"{_pad(t.arch, 12)}"
                  f"{_pad(_fmt(t.size), 8)}"
                  f"{t.rel_path}")
    else:
        print("\n未发现 ELF 文件。检查解包路径是否正确。")

    print(f"\n[+] 报告: {os.path.abspath(out_html)}")
    if args.json:
        print(f"[+] JSON: {os.path.abspath(args.json)}")
    return 0


def cmd_m2(args) -> int:
    from .m2 import main as m2_main

    return m2_main([args.binary] + (["-o", args.output] if args.output else []))


def cmd_m3(args) -> int:
    from .m3 import main as m3_main

    argv = [args.binary, "--top", str(args.top)]
    if args.output:
        argv += ["-o", args.output]
    if getattr(args, "induce", False):
        argv.append("--induce")
    if getattr(args, "profile", None):
        argv += ["--profile", args.profile]
    if getattr(args, "flow", False):
        argv.append("--flow")
        if getattr(args, "limit", None):
            argv += ["--limit", str(args.limit)]
    return m3_main(argv)


def cmd_auth(args) -> int:
    from .auth import main as auth_main

    argv = [args.binary, "--limit", str(args.limit)]
    if args.input:
        argv += ["-i", args.input]
    if args.output:
        argv += ["-o", args.output]
    return auth_main(argv)


def _cmd_summary(args) -> int:
    """从已有的 report.json 生成一页中文体检首页（不重跑分析）。"""
    from . import health

    if not os.path.isdir(args.outdir):
        print(f"[!] 这个目录不存在：{args.outdir}")
        print("    传 fwmap 的输出目录（里面有 report.json / run.json）。")
        return 2
    paths = health.write(args.outdir)
    print(f"[+] 体检首页：{paths['html']}")
    print(f"    同源 Markdown：{paths['md']}")
    return 0


def _cmd_components(args) -> int:
    """组件清单 + 公告适用性。解析参数在子命令里做，这里只拼给模块入口。"""
    from .components import main as comp_main

    argv = [args.rootfs]
    if getattr(args, "advisories", None):
        argv += ["--advisories", args.advisories]
    if getattr(args, "json", None):
        argv += ["--json", args.json]
    return comp_main(argv)


def main(argv: list[str] | None = None) -> int:
    _setup_console()
    p = argparse.ArgumentParser(prog="fwmap", description="固件攻击面地图")
    sub = p.add_subparsers(dest="cmd", required=True)

    tri = sub.add_parser("triage", help="一条命令跑完四层，出 HTML 报告")
    tri.add_argument("rootfs", help="解包后的 rootfs 目录")
    tri.add_argument("-o", "--outdir", default="fwmap-out", help="输出目录（默认 fwmap-out）")
    tri.add_argument("--binaries", type=int, default=2, help="对排名前 N 个二进制跑 M2/M3（默认 2）")
    tri.add_argument("--limit", type=int, help="M3 分析函数数上限（默认按大小自适应）")
    tri.add_argument("--no-llm", action="store_true",
                     help="关掉 LLM 复核（默认开启；模型不可用时会自动降级）")
    tri.add_argument("--agent", action="store_true", help=argparse.SUPPRESS)
    tri.add_argument("--top-chains", type=int, default=8, help="LLM 复核多少条链（默认 8）")
    tri.add_argument("--samples", type=int, default=3, help="每条链采样几次（默认 3）")
    tri.add_argument("--force", action="store_true", help="丢弃 profile 缓存，重新归纳")
    tri.add_argument("--no-auth", action="store_true", help="跳过 M2.5 端点鉴权检查")
    tri.add_argument("--no-verify", action="store_true",
                     help="跳过新颖性核对（默认会查 CVE 库，断网时用离线库）")
    tri.add_argument("--context", help="目标厂商/型号关键词，逗号分隔（如 Edimax,BR-6478AC）")
    tri.add_argument("--dyn", action="store_true",
                     help="动态验证：真发请求（需要 Linux + qemu-user；Windows 上只生成 PoC）")
    tri.add_argument("--dyn-top", type=int, default=5, help="拿前几条链去打（默认 5）")
    tri.add_argument("--dyn-port", type=int, default=80, help="固件服务端口（默认 80）")
    tri.add_argument("--dyn-cmd", help="命令注入类：要执行的命令（如 \"id > /tmp/pwned\"）")
    tri.add_argument("--dyn-check", help="执行后去固件里查这个文件作为证据（如 /tmp/pwned）")
    tri.set_defaults(func=cmd_triage)

    s = sub.add_parser("scan", help="扫描已解包的 rootfs")
    s.add_argument("target", help="rootfs 目录，或单个 ELF 文件")
    s.add_argument("-o", "--output", help="HTML 报告路径")
    s.add_argument("--json", help="同时导出 JSON")
    s.add_argument("--top", type=int, default=15, help="控制台显示前 N 条（默认 15）")
    s.add_argument("--max-size", type=int, default=40, help="单文件大小上限 MB（默认 40）")
    s.add_argument("--m2", type=int, default=0,
                   help="对前 N 个二进制跑 M2（Ghidra，很慢），把完整端点清单写进报告")
    s.set_defaults(func=cmd_scan)

    c = sub.add_parser("check", help="解包后自检：结构是否合理、有没有嵌套压缩包")
    c.add_argument("target", help="rootfs 目录")
    c.set_defaults(func=cmd_check)

    d = sub.add_parser("doctor", help="环境自检：Ghidra / 模型 / 依赖 能不能找到")
    d.add_argument("--agent", action="store_true", help="连本地模型一起检查")
    d.set_defaults(func=cmd_doctor)

    v = sub.add_parser("verify", help="新颖性核对：按函数名 + 路由名查 CVE 库")
    v.add_argument("input", help="m3 --flow 的 flow.json，或 triage 的 report.json")
    v.add_argument("--m2", help="端点映射（输入是 flow.json 时需要）")
    v.add_argument("--out", "-o", help="输出 markdown（默认 <输入>.verify.md）")
    v.add_argument("--source", choices=["auto", "api", "online", "local"], default="auto",
                   help="检索源：auto=有网走 API、断网用离线库（默认）；api=强制联网；local=强制离线")
    v.add_argument("--db", help="离线库路径（默认 包目录/data/nvd/nvd.sqlite）")
    v.add_argument("--no-scan", action="store_true",
                   help="离线模式只做整词匹配，跳过子串兜底扫描（快，但可能漏）")
    v.add_argument("--update-index", action="store_true",
                   help="走完 API 后顺手把离线库刷到最新（只下变了的年包）")
    v.add_argument("--context", help="目标厂商/型号关键词，逗号分隔（如 Edimax,BR-6478AC）；"
                                     "命中里提到它的标【同厂商】")
    v.add_argument("--all-handlers", action="store_true",
                   help="把 M2 里所有 handler 都拉进来核对，不只核对出过链的函数")
    v.add_argument("--limit", type=int, default=0, help="只核对前 N 个函数")
    v.add_argument("--only", help="只核对函数名包含该子串的")
    v.add_argument("--delay", type=float, default=6.5, help="在线模式的请求间隔秒（NVD 无 key 有限流）")
    v.add_argument("--refresh", action="store_true", help="忽略缓存重新查询（仅在线模式）")
    v.add_argument("--dry-run", action="store_true", help="只列出关键词，不发请求")
    v.add_argument("--allow-stale", action="store_true",
                   help="结果里的二进制哈希对不上也照跑（默认拒绝，因为对着错版本查 CVE 没有意义）")
    v.set_defaults(func=lambda a: __import__("fwmap.verify", fromlist=["run"]).run(a))

    nv = sub.add_parser("nvd", help="离线 NVD 索引：下载 / 建索引 / 查询（断网验收靠它）")
    nsub = nv.add_subparsers(dest="nvd_cmd")

    def _nvd_dir(p):
        p.add_argument("--dir", "-d", help="索引目录（默认 包目录/data/nvd）")
        return p

    nf = _nvd_dir(nsub.add_parser("fetch", help="下载 NIST 官方 CVE feed（约 240 MB）"))
    nf.add_argument("--from-year", dest="from_year", type=int, help="起始年份（默认 2002）")
    nf.add_argument("--to-year", dest="to_year", type=int, help="结束年份（默认今年）")
    nf.add_argument("--proxy", help="HTTP 代理，如 http://127.0.0.1:7897")

    _nvd_dir(nsub.add_parser("build", help="把年包合成 nvd.sqlite"))
    nu = _nvd_dir(nsub.add_parser("update", help="有网时增量更新：只下变了的年包，再重建"))
    nu.add_argument("--from-year", dest="from_year", type=int, help="从哪年起查（默认 2002）")
    nu.add_argument("--proxy", help="HTTP 代理，如 http://127.0.0.1:7897")

    nc = _nvd_dir(nsub.add_parser("check", help="只看有没有新数据，不下载"))
    nc.add_argument("--from-year", dest="from_year", type=int)
    nc.add_argument("--proxy")

    ns = _nvd_dir(nsub.add_parser("search", help="手工查一个关键词"))
    ns.add_argument("keywords", nargs="+")
    ns.add_argument("--limit", type=int, default=40)
    ns.add_argument("--db")
    ns.add_argument("--no-scan", action="store_true")

    _nvd_dir(nsub.add_parser("status", help="索引状态（条数 / 快照日期 / 大小）"))
    nv.set_defaults(func=lambda a: __import__("fwmap.nvd", fromlist=["run"]).run(a))

    dy = sub.add_parser("dyn", help="动态验证：把 PoC 打进模拟器里的二进制，看它崩不崩")
    dy.add_argument("flow", help="m3 --flow 的 flow.json")
    dy.add_argument("--m2", help="端点映射（用来确定打哪个 URL）")
    dy.add_argument("--binary", required=True, help="要跑的 ELF")
    dy.add_argument("--rootfs", help="解包后的 rootfs（给 qemu -L 用）")
    dy.add_argument("--arch", help="目标架构（默认从 ELF 头读）")
    dy.add_argument("--port", type=int, default=8080, help="服务端口（默认 8080）")
    dy.add_argument("--only", help="只验证函数名包含该子串的链")
    dy.add_argument("--cmd", help="命令注入类：要执行的 shell 命令（默认只发探测载荷）")
    dy.add_argument("--check", help="命令执行后去固件里查这个文件（如 /tmp/pwned）作为证据")
    dy.add_argument("--max-payloads", type=int, default=3, help="每条链最多试几个载荷")
    dy.add_argument("--auth", help="HTTP Basic 凭据 user:pass（后台需要登录的固件）")
    dy.add_argument("--one-shot", action="store_true",
                    help="每一发都用独立进程跑（慢，但排除服务实例状态的影响）")
    dy.add_argument("--timeout", type=float, default=8.0, help="单个请求等待秒数")
    dy.add_argument("--dry-run", action="store_true", help="只生成 PoC，不执行")
    dy.add_argument("--allow-stale", action="store_true",
                    help="flow 里的二进制哈希对不上也照打（默认拒绝：把 A 的链接打给 B 是最坏的结论）")
    dy.add_argument("-o", "--out", help="输出 markdown")
    dy.add_argument("--json", help="输出 JSON")
    dy.set_defaults(func=lambda a: __import__("fwmap.dyn", fromlist=["run"]).run(a))

    bf = sub.add_parser("bof", help="栈溢出：自动定位偏移并验证返回地址可控（要 gdb-multiarch）")
    bf.add_argument("flow", help="m3 --flow 的 flow.json")
    bf.add_argument("--m2", help="端点映射")
    bf.add_argument("--binary", required=True, help="要跑的 ELF")
    bf.add_argument("--rootfs", required=True, help="解包后的 rootfs（chroot 用）")
    bf.add_argument("--arch", help="目标架构（默认从 ELF 头读）")
    bf.add_argument("--port", type=int, default=80, help="服务端口（默认 80）")
    bf.add_argument("--only", help="只测函数名包含该子串的链")
    bf.add_argument("--lengths", help="逗号分隔的载荷长度（默认 64..4096 递进）")
    bf.add_argument("--threshold", action="store_true",
                    help="改用二分找「最小崩溃长度」（不依赖 gdb，适用于 fork 型目标）")
    bf.add_argument("--hi", type=int, default=8192, help="阈值二分的上界（默认 8192）")
    bf.add_argument("--timeout", type=float, default=10.0, help="单轮等待秒数")
    bf.add_argument("-o", "--out", help="输出 markdown")
    bf.set_defaults(func=lambda a: __import__("fwmap.exploit", fromlist=["run"]).run(a))

    pl = sub.add_parser("plugin", help="插件对接：生成模板 / 自测外部工具能不能接进来")
    psub = pl.add_subparsers(dest="plugin_cmd")
    pi = psub.add_parser("init", help="生成一份可直接改的对接模板")
    pi.add_argument("dir", help="生成到哪个目录")
    pi.add_argument("--name", default="my_tool", help="工具名")
    pi.add_argument("--desc", help="一句话说明")
    pt = psub.add_parser("test", help="自测：加载 manifest 并真跑一次")
    pt.add_argument("manifest", help="manifest.json 路径")
    pt.add_argument("--target", required=True, help="用一个真实 rootfs 试跑")
    pl.set_defaults(func=lambda a: __import__("fwmap.plugins", fromlist=["run"]).run(a))

    ap = sub.add_parser("autopilot", help="智能体：自己决定调哪个工具，一路跑到结论")
    ap.add_argument("rootfs", help="解包后的 rootfs 目录")
    ap.add_argument("--binary", help="直接指定目标 ELF（不指定就先 scan 选）")
    ap.add_argument("--limit", type=int, default=20, help="M3 最多分析多少函数（默认 20）")
    ap.add_argument("--port", type=int, default=80, help="动态验证端口（默认 80）")
    ap.add_argument("--context", help="目标厂商/型号关键词，逗号分隔")
    ap.add_argument("--max-steps", type=int, default=8, help="最多走几步（默认 8）")
    ap.add_argument("--skip-ghidra", action="store_true",
                    help="跳过 M2/M3，只做不依赖 Ghidra 的步骤")
    ap.add_argument("--flow", help="已有的 flow.json（有它就不再跑 M2/M3，直接核对+动态验证）")
    ap.add_argument("--llm", action="store_true",
                    help="让本地模型提议下一步（规则兜底）")
    ap.add_argument("--llm-model", help="模型目录（默认按 FWMAP_LLM_MODEL / 常见路径找）")
    ap.add_argument("--plugin", action="append", metavar="PATH",
                    help="加载外部工具（manifest JSON，或含 json 的目录），可多次指定")
    ap.add_argument("-o", "--out", help="把调查日志写成 JSON")
    ap.set_defaults(func=lambda a: __import__("fwmap.planner", fromlist=["run"]).run(a))

    tl = sub.add_parser("tools", help="列出智能体能调用的工具（名字 / 用途 / 参数）")
    tl.set_defaults(func=cmd_tools)

    rt = sub.add_parser("routes", help="自己判断固件用哪种注册方式，抽出 URL→参数名")
    rt.add_argument("binary", help="Web 服务的 ELF（如 bin/webs）")
    rt.add_argument("--rootfs", help="解包后的 rootfs（有网页就能抽表单字段）")
    rt.add_argument("--no-llm", action="store_true",
                    help="不问模型，直接用最便宜的机制（扫网页 → 字符串表）")
    rt.add_argument("--probe", action="store_true",
                    help="把路由发过去，让固件自己验收（需要 Linux + qemu）")
    rt.add_argument("--rounds", type=int, default=3, help="最多试几种机制（默认 3）")
    rt.add_argument("--no-policy", action="store_true",
                    help="关闭经验驱动的机制排序（消融实验用）")
    rt.add_argument("--json", help="把结果写到这个文件")
    rt.set_defaults(func=cmd_routes)

    kn = sub.add_parser("knowledge", help="看经验库：厂商画像 / 经验卡 / 机制成功率")
    kn.add_argument("--json", action="store_true", help="输出原始 JSON")
    kn.add_argument("--reset", choices=["all", "vendors", "lessons", "stats"],
                    help="清空某个库（调试用）")
    kn.set_defaults(func=lambda a: __import__(
        "fwmap.cli_knowledge", fromlist=["cmd_knowledge"]).cmd_knowledge(a))

    ex = sub.add_parser("extract", help="用工具总线解包/拆壳（模型排顺序，验收定成败）")
    ex.add_argument("image", help="固件镜像")
    ex.add_argument("-o", "--out", required=True, help="解到哪个目录")
    ex.add_argument("--capability", default="unpack", help="工具类别（默认 unpack）")
    ex.add_argument("--no-llm", action="store_true", help="不问模型，按兜底顺序")
    ex.add_argument("--scope", help="失败了把经验记到哪个厂商名下")
    ex.add_argument("--external", help="外部工具描述（JSON 文件），用于厂商解密脚本")
    ex.add_argument("--json", help="结果写到这个文件")
    ex.set_defaults(func=lambda a: __import__(
        "fwmap.cli_extract", fromlist=["cmd_extract"]).cmd_extract(a))

    an = sub.add_parser("analyze", help="对一个二进制跑静态分析工具（readelf/rabin2/rizin/lief）")
    an.add_argument("binary", help="要分析的 ELF")
    an.add_argument("--tool", help="只跑某一个工具")
    an.add_argument("-o", "--out", help="工具输出放哪")
    an.add_argument("--json", help="汇总写到这个文件")
    an.set_defaults(func=lambda a: __import__(
        "fwmap.cli_extract", fromlist=["cmd_analyze"]).cmd_analyze(a))

    em = sub.add_parser("emulate", help="全系统模拟：按 profile 起 qemu-system，判到底起来没有")
    em.add_argument("image", help="固件镜像（或 rootfs 镜像）")
    em.add_argument("-o", "--out", required=True, help="日志/结果放哪")
    em.add_argument("--profile", required=True, help="启动 profile（JSON）")
    em.add_argument("--json", help="结果写到这个文件")
    em.set_defaults(func=lambda a: __import__(
        "fwmap.cli_extract", fromlist=["cmd_emulate"]).cmd_emulate(a))

    pl = sub.add_parser("plan", help="让模型决定下一步：观察→决策→执行→验收（agent 循环）")
    pl.add_argument("binary", help="目标二进制")
    pl.add_argument("--rootfs", help="固件 rootfs（没有就只能分析二进制）")
    pl.add_argument("--arch", default="", help="架构（可选，写进状态）")
    pl.add_argument("--max-steps", type=int, default=8, help="最多几步（默认 8）")
    pl.add_argument("--no-llm", action="store_true", help="不用模型，走固定策略")
    pl.add_argument("--temperature", type=float, default=0.0,
                    help="采样温度（0=贪心，可复现；>0 用来测鲁棒性）")
    pl.add_argument("--anonymize", action="store_true",
                    help="挑端点时隐藏 uri 和参数（测「靠名字还是靠行为」）")
    pl.add_argument("--probe", action="store_true",
                    help="真把候选端点发给固件（要 Linux + qemu-user + rootfs）")
    pl.add_argument("--probe-port", type=int, default=80, help="固件服务端口（默认 80）")
    pl.add_argument("--json", help="把 trace 写到这个文件")
    pl.add_argument("--out-dir", default="",
                    help="结果目录（handoff.md 写这里；默认与 --json 同目录）")
    pl.set_defaults(func=lambda a: __import__(
        "fwmap.agent.loop_cli", fromlist=["cmd_plan"]).cmd_plan(a))

    pa = sub.add_parser("params", help="列出某个 URI 的字段（静态 + 模型补全，编造的会被丢弃）")
    pa.add_argument("rootfs", help="固件 rootfs")
    pa.add_argument("--uri", required=True, help="例如 /goform/formStaDrvSetup")
    pa.add_argument("--no-llm", action="store_true", help="只用静态抽取")
    pa.add_argument("--json", help="结果写到这个文件")
    pa.set_defaults(func=lambda a: __import__(
        "fwmap.agent.params_cli", fromlist=["cmd_params"]).cmd_params(a))

    up = sub.add_parser("unpack", help="解包/拆壳：模型挑工具，解完用「像不像 rootfs」验收")
    up.add_argument("image", help="固件镜像（.bin/.img/.trx）")
    up.add_argument("-o", "--out", required=True, help="解到哪个目录")
    up.add_argument("--no-llm", action="store_true",
                    help="不问模型，按 binwalk→7z→unsquashfs 兜底")
    up.add_argument("--json", help="结果写到这个文件")
    up.set_defaults(func=lambda a: __import__(
        "fwmap.cli_unpack", fromlist=["cmd_unpack"]).cmd_unpack(a))

    ru = sub.add_parser(
        "resume-unpack",
        help="从解包失败的父归档里选一个候选目录，生成新的主机分析归档")
    ru.add_argument("parent", help="含 unpack.json / 候选目录的父归档")
    ru.add_argument("--candidate", required=True, help="候选编号，如 1")
    ru.add_argument("-o", "--out", required=True, help="新的子归档目录")
    ru.set_defaults(func=lambda a: __import__(
        "fwmap.recover", fromlist=["main"]).main([
            a.parent, "--candidate", str(a.candidate), "-o", a.out]))

    au = sub.add_parser("auto",
                        help="一个入口：固件镜像或已解包目录 → 自动出 HTML 报告")
    au.add_argument("input", help="固件镜像（.bin/.img/.trx）或已解包目录")
    au.add_argument("-o", "--out", required=True, help="输出目录")
    au.add_argument("--binaries", type=int, default=1,
                    help="深入分析几个目标二进制（默认 1，最省时间）")
    au.add_argument("--llm", action="store_true",
                    help="允许本地模型参与复核（没有模型也能跑，只是不出复核意见）")
    au.add_argument("--llm-model", default=None,
                    help="模型目录（默认按 FWMAP_LLM_MODEL / config.json / 常见路径找）")
    au.add_argument("--no-verify", action="store_true", help="跳过离线 CVE 查重")
    au.add_argument("--vm-only", action="store_true", help="只做固件运行检查并生成体检首页")
    au.add_argument("--no-web", action="store_true",
                    help="跳过网页服务健康检查（只做 BusyBox 与静态分析）")
    au.add_argument("--host-only", action="store_true",
                    help="只生成主机报告，不运行 VM；之后可导出离线观察包")
    au.add_argument("--web-profile", default=None,
                    help="指定服务档案名（默认按程序摘要自动匹配）")
    au.set_defaults(func=lambda a: __import__(
        "fwmap.cli_auto", fromlist=["cmd_auto"]).cmd_auto(a))

    ob = sub.add_parser(
        "observation", help="离线动态观察：导出包 / 导入 VM 回传结果")
    osub = ob.add_subparsers(dest="observation_cmd", required=True)
    ref = osub.add_parser("pack-reference", help="为 TinyEMU RV64 整机参考板生成离线包")
    ref.add_argument("assets", help="官方 diskimage-linux-riscv-2018-09-23.tar.gz")
    ref.add_argument("outdir", help="新的参考板报告目录")
    op = osub.add_parser("pack", help="从已生成的主机报告导出观察包")
    op.add_argument("outdir", help="auto 的输出目录")
    op.add_argument("-o", "--out", help="输出 tar.gz 路径（默认写在输出目录）")
    oa = osub.add_parser("attach", help="把 VM 回传的结果合并回原报告")
    oa.add_argument("outdir", help="auto 的输出目录")
    oa.add_argument("result", help="VM 生成的 observation-result-*.tar.gz")
    os_ = osub.add_parser("share", help="生成只含脱敏观察的可分享报告")
    os_.add_argument("outdir", help="auto 的输出目录")
    os_.add_argument("-o", "--out", help="分享 ZIP 或目录（默认输出目录下 share-*.zip）")
    ob.set_defaults(func=lambda a: __import__(
        "fwmap.observation", fromlist=["main"]).main(a))

    su = sub.add_parser("summary", help="从已有 report.json 生成一页中文体检报告")
    su.add_argument("outdir", help="auto/triage 的输出目录（含 report.json）")
    su.set_defaults(func=lambda a: _cmd_summary(a))

    mt = sub.add_parser("materials", help="把 materials/ 里的材料应用到已有裁决（可停用）")
    mt.add_argument("outdir", help="auto/triage 的输出目录（含 report.json 与 materials/）")
    mt.add_argument("--import", dest="import_", action="store_true",
                    help="导入旧运行留下的材料（默认跳过并写明原因）")
    mt.set_defaults(func=lambda a: __import__(
        "fwmap.cli_materials", fromlist=["main"]).main(a))

    ed = sub.add_parser("envdiff", help="对照两次运行的环境与观察（网页服务记录）")
    ed.add_argument("a", help="第一次运行的输出目录")
    ed.add_argument("b", help="第二次运行的输出目录")
    ed.add_argument("-o", "--out", default=None, help="把对照写成 Markdown 文件")
    ed.add_argument("--json", default=None, help="把对照的结构化结果写成 JSON")
    ed.set_defaults(func=lambda a: __import__(
        "fwmap.envdiff", fromlist=["main"]).main(a))

    cp = sub.add_parser("components", help="识别组件与版本，并给出每条版本的原始出处")
    cp.add_argument("rootfs")
    cp.add_argument("--advisories", help="公告记录目录（默认 data/advisories）")
    cp.add_argument("--json", help="把结果写到这个文件")
    cp.set_defaults(func=lambda a: _cmd_components(a))

    sv = sub.add_parser("serve", help="把本机模型变成 HTTP 服务，给别的机器用（如虚拟机）")
    sv.add_argument("--host", default="127.0.0.1",
                    help="监听地址（默认只本机；给虚拟机用得用 0.0.0.0）")
    sv.add_argument("--port", type=int, default=11434, help="端口（默认 11434）")
    sv.add_argument("--model", help="模型目录（默认按 FWMAP_LLM_MODEL / 包内 tools/models 找）")
    sv.set_defaults(func=lambda a: __import__("fwmap.agent.serve", fromlist=["run"]).run(a))

    ga = sub.add_parser("app", help="打开图形界面（选一个目录，按一个按钮）")
    ga.add_argument("rootfs", nargs="?", help="解包后的根目录（可选，界面里也能选）")
    ga.set_defaults(func=lambda a: __import__("fwmap.app", fromlist=["run"]).run(
        [a.rootfs] if getattr(a, "rootfs", None) else []))

    sr = sub.add_parser(
        "special-review",
        help="用专项适配器复核已有归档：最多读 3 条材料，写 reviews/<id>/review.json")
    sr.add_argument("archive", help="已有归档目录（含 run.json 与观察记录：本机 observations/ 或离线 offline/evidence/）")
    sr.add_argument("--base", required=True, help="专项适配器对应的基座模型目录")
    sr.add_argument("--adapter", required=True, help="本轮适配器目录（adapter_config.json）")
    sr.add_argument("--max-new-tokens", type=int, default=160,
                    help="每回合最多新 token（默认 160）")
    sr.add_argument("--read-budget", type=int, default=3,
                    help="读取次数上限（默认 3）")
    sr.set_defaults(func=lambda a: __import__(
        "fwmap.special_review", fromlist=["run"]).run(a))

    ex = sub.add_parser("export", help="把链导出成别人的工具能直接吃的格式（目前是 Mango）")
    ex.add_argument("--to", choices=["mango"], default="mango", help="目标格式（默认 mango）")
    ex.add_argument("input", help="m3 --flow 的 flow.json")
    ex.add_argument("-o", "--output", help="输出路径（默认 <输入>.mango.json）")
    ex.add_argument("--binary", help="同一个 ELF：用来算 sha256，对方会拿它比对 IDA 里的库")
    ex.add_argument("--top", type=int, default=0, help="只导出前 N 条（默认全部）")
    ex.add_argument("--all", action="store_true", help="连被降级的链也导出（默认只要 keep）")
    ex.set_defaults(func=lambda a: __import__("fwmap.export_mango", fromlist=["run"]).run(a))

    mg = sub.add_parser("merge", help="把别人的审查结论并进来（目前支持 Mango-Agent 的 report.json）")
    mg.add_argument("--from", dest="frm", choices=["mango"], default="mango",
                    help="来源格式（默认 mango）")
    mg.add_argument("input", help="她的 report.json，或整个 runs/<时间>-<id>/ 目录")
    mg.add_argument("-o", "--output", help="输出 markdown（默认 <报告>.merged.md）")
    mg.add_argument("--db", help="离线库路径（默认 包目录/data/nvd/nvd.sqlite）")
    mg.add_argument("--limit", type=int, default=6, help="每个名字最多列几条 CVE")
    mg.add_argument("--no-query", action="store_true", help="只做结构解析，不查库")
    mg.set_defaults(func=lambda a: __import__("fwmap.merge_mango", fromlist=["run"]).run(a))

    st = sub.add_parser("setup", help="下载安装 Ghidra / JDK（换机器后先跑这个）")
    st.add_argument("--ghidra", action="store_true", help="只装 Ghidra")
    st.add_argument("--jdk", action="store_true", help="只装 JDK")
    st.add_argument("--all", action="store_true", help="两个都装（默认）")
    st.add_argument("--dir", help="装到哪里（默认 包目录\\tools）")
    st.add_argument("--java", default="25", help="JDK 主版本（Ghidra 12.2 要求 25）")
    st.add_argument("--force", action="store_true", help="已存在也重装")
    st.add_argument("--dry-run", action="store_true", help="只打印计划，不下载")
    st.add_argument("--from", dest="from_zip", help="已手动下好的 Ghidra zip 路径（网络不通时用）")
    st.set_defaults(func=lambda a: __import__("fwmap.setup", fromlist=["run"]).run(a))

    m = sub.add_parser("m2", help="端点 → handler 映射（需要 Ghidra）")
    m.add_argument("binary", help="M1 排在前面的单个 ELF")
    m.add_argument("-o", "--output", help="输出 JSON")
    m.set_defaults(func=cmd_m2)

    m3 = sub.add_parser("m3", help="源/汇提取（需要 Ghidra）")
    m3.add_argument("binary", help="M1 排在前面的单个 ELF")
    m3.add_argument("-o", "--output", help="输出 JSON")
    m3.add_argument("--top", type=int, default=15)
    m3.add_argument("--induce", action="store_true", help="先做框架归纳，生成该固件的 source profile")
    m3.add_argument("--profile", help="使用已有的 source profile")
    m3.add_argument("--flow", action="store_true", help="跑 M3.2：数据流")
    m3.add_argument("--limit", type=int, default=40, help="数据流最多分析多少个函数（默认 40）")
    m3.set_defaults(func=cmd_m3)

    au = sub.add_parser("auth", help="端点鉴权检查：handler 及调用者里有没有认证（需要 Ghidra）")
    au.add_argument("binary", help="单个 ELF 文件")
    au.add_argument("-i", "--input", help="已有 M2 JSON（跳过 M2）")
    au.add_argument("-o", "--output", help="输出 JSON")
    au.add_argument("--limit", type=int, default=0, help="最多检查多少个已定位 handler（默认全部）")
    au.set_defaults(func=cmd_auth)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

def cmd_tools(args) -> int:
    """打印工具注册表 —— 让人和被调用的模型都知道手上有什么。"""
    from .tools_api import catalog

    cat = catalog()
    print(f"可调用工具 {len(cat)} 个：")
    for t in cat:
        print(f"\n  {t['name']}\n    {t['desc']}")
        for k, v in (t["args"] or {}).items():
            print(f"      - {k}: {v}")
    return 0


def cmd_routes(args) -> int:
    """自己判断「这台固件用哪种注册方式」，再抽出 URL → 参数名。

    模型只负责选机制（枚举里的一个），抽路由是确定性代码干的，
    抽完能不能用由固件自己回答（三对照探测）。
    """
    from . import discover

    chat = None
    if getattr(args, "no_llm", False):
        def chat(messages, **kw):                          # noqa: E306
            return '{"mechanism": "page_derived", "confidence": 0.5, "reason": "--no-llm"}'

    try:
        probe = discover.firmware_probe(args.binary, args.rootfs, log=print) \
            if getattr(args, "probe", False) else None
        if args.probe and probe is None:
            print("[!] 这台机器没有能跑该固件的 qemu —— 只能抽路由，不能验收")
        out = discover.discover(args.binary, args.rootfs, chat=chat, probe=probe,
                                log=print, rounds=getattr(args, "rounds", 3),
                                use_policy=not getattr(args, "no_policy", False))
    except Exception as ex:                                # noqa: BLE001
        print(f"[!] 发现失败：{ex}")
        return 1

    print(f"\n机制：{out['plan']['mechanism']}（置信 {out['plan']['confidence']:.2f}）")
    print(f"路由：{out['routes_count']} 条")
    for r in out["routes"][:20]:
        params = ", ".join(r["params"][:4]) or "（没有字段）"
        print(f"  {r['uri']:44s} {params}")
    if out["routes_count"] > 20:
        print(f"  …… 还有 {out['routes_count'] - 20} 条")
    if args.json:
        import json as _json

        with open(args.json, "w", encoding="utf-8") as fh:
            _json.dump(out, fh, ensure_ascii=False, indent=1)
        print(f"\n已写出：{args.json}")
    return 0


def cmd_doctor(args) -> int:
    """把「换一台机器能不能跑」这件事变成一条命令。"""
    import os as _os
    import sys as _sys
    root = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
    ok_all = True

    def line(name, ok, detail="", soft=False):
        nonlocal ok_all
        mark = "[OK]  " if ok else ("[WARN]" if soft else "[MISS]")
        if not ok and not soft:
            ok_all = False
        print(f"{mark} {name:<10} {detail}")

    print(f"Python      {_sys.version.split()[0]}  ({_sys.executable})")
    line("包目录", _os.path.isdir(_os.path.join(root, "fwmap")), root)
    cat = _os.path.join(root, "fwmap", "data", "taint.txt")
    line("汇词表", _os.path.exists(cat), cat)

    from .m2 import find_ghidra
    g = find_ghidra()
    line("Ghidra", bool(g), g or "没找到（跑 py -3.13 -m fwmap setup）")

    # Ghidra 自己的 launch.properties 里，`LaunchSupport -save` 会写入 JAVA_HOME_OVERRIDE，
    # 某些安装还会带 settingsdir/cachedir。这些都是**绝对路径**，换台机器就废：
    # 轻则报 "Failed to find a supported JDK"，重则 Directory not found。
    if g:
        import re as _re
        lp = _os.path.join(g, "support", "launch.properties")
        bad = []
        if _os.path.exists(lp):
            for ln in open(lp, encoding="utf-8", errors="replace"):
                m = _re.match(r"(JAVA_HOME_OVERRIDE|VMARGS=.*application\.(?:settingsdir|cachedir))=(.*)",
                              ln.strip())
                if not m:
                    continue
                val = m.group(2).split("=", 1)[-1].strip()
                if val and not _os.path.isdir(val):
                    bad.append(val)
        if bad:
            line("Ghidra配置", False,
                 f"launch.properties 指向本机路径（这台机器上不存在）：{bad[0]}", soft=True)
            print("       § 换机器前请删掉 support/launch.properties 里的 "
                  "JAVA_HOME_OVERRIDE / application.settingsdir / application.cachedir 三行")

    # 随包 JDK（setup 装的）与系统 JDK 分开看：Ghidra 12.2 要求 25
    jdk_dir, jdk_ver = None, ""
    tools = _os.path.join(root, "tools")
    if _os.path.isdir(tools):
        for name in sorted(_os.listdir(tools)):
            p = _os.path.join(tools, name)
            if name.lower().startswith("jdk") and _os.path.isdir(p):
                jdk_dir = p
                rel = _os.path.join(p, "release")
                if _os.path.exists(rel):
                    for ln in open(rel, encoding="utf-8", errors="replace"):
                        if ln.startswith("JAVA_VERSION="):
                            jdk_ver = ln.split("=", 1)[1].strip().strip('"')
                break
    line("JDK", bool(jdk_dir), f"{jdk_ver}  {jdk_dir}" if jdk_dir else "没找到（setup 会装 Temurin 25）")

    # 离线 NVD 库：断网机器上 verify 全靠它，没有就明确报出来
    try:
        from .nvd import Index, find_db

        nd = find_db()
        if nd:
            _i = Index(nd)
            try:
                line("离线NVD", True,
                     f"{_i.count} 条 CVE，快照 {_i.built_at}，"
                     f"{_os.path.getsize(nd)/1048576:.0f} MB  {nd}")
            finally:
                _i.close()
        else:
            line("离线NVD", False,
                 "没有（verify 会回退联网；断网机器要跑 nvd fetch + nvd build）")
    except Exception as _e:                              # noqa: BLE001
        line("离线NVD", False, f"打不开：{_e}")

    if getattr(args, "agent", False):
        from .agent.llm import find_model
        m = find_model(verbose=True)
        line("本地模型", _os.path.isdir(m), m)
        try:
            import accelerate  # noqa: F401
            line("accelerate", True, accelerate.__version__)
        except Exception as ex:
            line("accelerate", False, f"{ex}（设 FWMAP_AGENT_LIBS 指向依赖目录）")

    print()
    print("结论：" + ("可以跑（M1 一定行；Ghidra 在的话 M2/M3 也行）" if ok_all
                     else "有缺项，见上面 MISS 行；M1（scan）仍可用"))
    return 0 if ok_all else 1
