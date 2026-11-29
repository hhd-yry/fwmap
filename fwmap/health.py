"""把 report.json 翻译成一页中文「体检报告」。

给第一次用的人看：他不需要懂 ELF、不需要知道 M2/M3 是什么，
只需要知道 **检查了什么、发现了什么、我该怎么办、哪些没查到**。

    fwmap summary <输出目录>        # 从已有的 report.json 生成
"""
import json
import os
import time


def _load(path):
    try:
        with open(path, encoding="utf-8-sig") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _cat_label(cat: str) -> str:
    return {"ci": "命令注入", "bof": "缓冲区溢出", "fmt": "格式化字符串"}.get(cat, cat or "未知")


def build(outdir: str) -> str:
    rep = _load(os.path.join(outdir, "report.json"))
    unp = _load(os.path.join(outdir, "unpack.json"))
    if not rep:
        return "# 体检报告\n\n还没跑过分析（缺 report.json）。请先运行 `fwmap auto <固件>`。\n"

    st = rep.get("stats") or {}
    bins = rep.get("binaries") or []
    rows = rep.get("agent_rows") or []
    lines = ["# 固件体检报告", ""]
    lines.append(f"- 生成时间：{rep.get('time') or time.strftime('%Y-%m-%d %H:%M')}")
    if unp and unp.get("image"):
        lines.append(f"- 输入固件：`{os.path.basename(str(unp['image']))}`"
                     f"（{unp.get('size_kb', '—')} KB，用 {unp.get('tool') or '未知工具'} 解包）")
    lines.append(f"- 分析对象：{len(bins)} 个二进制")

    # 一、检查了什么
    lines += ["", "## 一、检查了什么", ""]
    lines.append(f"- 固件文件系统：`{rep.get('rootfs')}`")
    lines.append(f"- 候选链 {st.get('chains', '—')} 条，过滤后保留 {st.get('kept', '—')} 条")
    eps = sum(int(b.get("endpoints") or 0) for b in bins)
    lines.append(f"- 识别到网页入口（路由）{eps} 个")
    lines.append(f"- 查重：命中已公开漏洞 {st.get('known', '—')} 个函数")
    if bins:
        lines.append("")
        lines.append("| 二进制 | 角色 | 入口数 | 候选链 |")
        lines.append("|---|---|---|---|")
        for b in bins:
            lines.append(f"| `{b.get('path')}` | {b.get('role') or '—'} | "
                         f"{b.get('endpoints', '—')} | {b.get('chains', '—')} |")

    # 二、发现了什么
    lines += ["", "## 二、发现了什么", ""]
    # 链在 binaries[].chain_list 里；agent_rows 只有开了模型才有，别只认后者。
    chains = []
    for b in bins:
        for ch in (b.get("chain_list") or []):
            chains.append({**ch, "_bin": b.get("path")})
    if not chains:
        for r in rows:
            ch = r.get("chain") or {}
            chains.append({**ch, "_bin": "—"})
    by_cat = {}
    for ch in chains:
        by_cat.setdefault(_cat_label(ch.get("sink_category")), []).append(ch)
    if by_cat:
        for cat, items in sorted(by_cat.items(), key=lambda kv: -len(kv[1])):
            lines.append(f"- **{cat}候选 {len(items)} 条**")
        lines.append("")
        lines.append("其中值得先看的（每条都能回查到二进制与函数地址）：")
        lines.append("")
        lines.append("| 类型 | 二进制 | 函数 | 参数来源 | 危险调用 |")
        lines.append("|---|---|---|---|---|")
        seen = set()
        for ch in chains:
            key = (ch.get("sink_category"), ch.get("_bin"), ch.get("function"))
            if key in seen:
                continue
            seen.add(key)
            lines.append(f"| {_cat_label(ch.get('sink_category'))} | `{ch.get('_bin')}` | "
                         f"`{ch.get('function')}` @ {ch.get('address') or '—'} | "
                         f"{ch.get('source_api') or '—'} · {ch.get('source_param') or '—'} | "
                         f"`{ch.get('sink')}` |")
    else:
        lines.append("- 这一轮没有产生需要人工看的链（可能是入口没被识别，不等于安全）。")

    # 三、我该怎么办
    lines += ["", "## 三、我该怎么办", ""]
    steps = []
    if st.get("known"):
        steps.append(f"**先排除已公开的**：{st['known']} 个函数在公开 CVE 库里有对应记录，"
                     "可以先去核对版本与适用条件，别重复劳动。")
    if by_cat:
        first = max(by_cat.items(), key=lambda kv: len(kv[1]))[0]
        steps.append(f"**优先看{first}**：这类在这个固件里最多，先按上表第一条函数翻反编译代码，"
                     "确认外部输入真的能到危险调用。")
    if not st.get("confirmed"):
        steps.append("**不要当成已确认漏洞**：本轮没有 CONFIRMED 结论；这些是待人工验证的候选链。")
    steps.append("**想跑起来验证**：动态验证需要 Linux + qemu（Windows 上做不了），"
                 "报告里会标「未验证」而不是「没有漏洞」。")
    for i, s in enumerate(steps, 1):
        lines.append(f"{i}. {s}")

    # 四、没查到什么（这一节和结论一样重要）
    lines += ["", "## 四、哪些没查到 / 不能当结论的地方", ""]
    if unp:
        rp = unp.get("repaired") or {}
        if rp.get("copied"):
            lines.append(f"- Windows 建不了符号链接，{rp['copied']} 个链接用副本替代；"
                         "静态分析不受影响，动态验证需要在 Linux 上。")
        if rp.get("exec_bits"):
            lines.append(f"- 补了 {rp['exec_bits']} 个执行位（7z 不保留执行位）。")
    if not rep.get("agent"):
        lines.append("- 本轮**没有开启模型复核**（`--llm` 可开）：报告只有规则结论。")
    lines.append("- 查重只覆盖离线 NVD 快照；「未命中」**不等于新漏洞**，也可能只是没人报过。")
    lines.append("- 组件版本：本轮没有做组件级版本识别，无法给出版本级的公告匹配。")
    lines.append("- 覆盖范围取决于输入：解包不全、脚本驱动的固件、陌生框架都会缩小覆盖。")

    # 五、怎么看细节
    lines += ["", "## 五、要看细节", ""]
    lines.append(f"- 完整技术报告：`{os.path.join(outdir, 'report.html')}`")
    lines.append(f"- 机器可读结果：`{os.path.join(outdir, 'report.json')}`")
    if unp:
        lines.append(f"- 解包过程证据：`{os.path.join(outdir, 'unpack.json')}`")
    lines.append("")
    lines.append("> 一句话：**上面每一条结论都能点回原文件与函数地址**；"
                 "标「未验证」的地方是真没跑，不是没问题。")
    return "\n".join(lines) + "\n"


def write(outdir: str) -> str:
    text = build(outdir)
    path = os.path.join(outdir, "体检报告.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path
