"""把 report.json 翻译成一页中文「体检报告」。

给第一次用的人看：他不需要懂 ELF、不需要知道 M2/M3 是什么，
只需要知道 **检查了什么、哪些值得先看、依据在哪、哪些没查到**。

这一页刻意把「模型复核」说成**额度**而不是筛选：
静态保留 35 条，模型只看了其中 8 条，剩下 27 条**没有判词**，不是被排除了。

    fwmap summary <输出目录>        # 从已有的 report.json 生成
"""
import json
import os
import time

CAT_LABEL = {"ci": "命令注入", "bof": "缓冲区溢出", "fmt": "格式化字符串"}

# 内部枚举 → 用户能读的「这一条现在该怎么对待」。
# CONFIRMED 只表示「模型没找到它要的那种检查、规则放行」，
# 不等于漏洞已确认；首页一律叫「优先人工核对」。
VERDICT_LABEL = {
    "CONFIRMED": "优先人工核对",
    "REVIEW": "需人工判断",
    "REFUTED": "已有检查（规则排除）",
    "UNPROVEN": "未判定",
}

DEMOTE_LABEL = {
    "taint-in-destination": "污染只出现在目标参数里",
    "induced-sink-unreachable": "数据到不了内部 sink",
    "bounded-source": "来源缓冲自己有上界",
    "sscanf-input-not-destination": "污染在 sscanf 的输入串上",
    "numeric-format-only": "格式串只取数值",
    "bounded-copy": "拷贝本身长度有界",
    "fixed-record-copy": "定长记录拷贝",
    "length-checked": "前面已有长度上界检查",
    "literal-only-args": "其余实参全是常量",
    "numeric-format-arg": "该实参被 %d 之类吃掉",
    "taint-not-in-format": "污染值没进格式化串",
    "via-not-in-sink-args": "污染变量没出现在实参里",
}


def _load(path):
    try:
        with open(path, encoding="utf-8-sig") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _cat_label(cat: str) -> str:
    return CAT_LABEL.get(cat, cat or "未知")


def _chain_key(c: dict) -> tuple:
    return (c.get("function") or "", c.get("sink") or "",
            c.get("source_param") or "")


def _has_verdict(row: dict) -> bool:
    """这一行是不是**模型真的回答过**。

    `facts` 为空的是流程兜底（反编译失败 / JSON 解析失败 / 找不到 sink），
    它们也有 verdict 字段（UNPROVEN），但不能算「有模型判词」。
    """
    facts = row.get("facts")
    return isinstance(facts, dict) and bool(facts) and bool(
        (row.get("judge") or {}).get("verdict"))


def _short_model(name: str) -> str:
    import re
    m = re.search(r"(\d+(?:\.\d+)?)\s*[-_ ]?[Bb]\b", name or "")
    return f"{m.group(1)}B" if m else (os.path.basename(name or "") or "模型")


def _model_state(rep: dict, run: dict | None, judged: int) -> dict:
    """本次模型到底处于什么状态：实际加载 / 只配置了 / 没开 / 开了没结果 / 无记录。"""
    run = run or {}
    llm = run.get("llm") or {}
    loaded = str(llm.get("loaded") or "").strip()
    configured = str(llm.get("configured") or "").strip()
    if loaded and loaded not in ("(未知)", "(未记录)"):
        return {"kind": "loaded", "name": _short_model(loaded),
                "path": loaded, "detail": "本次运行实际加载的权重"}
    if judged:
        if configured:
            return {"kind": "requested", "name": _short_model(configured),
                    "path": configured,
                    "detail": "运行记录只留下配置请求，没记下实际加载的权重"}
        return {"kind": "unrecorded", "name": "模型", "path": "",
                "detail": "有判词，但本次运行没有记录加载了哪个权重"}
    if rep.get("agent"):
        errs = [str(b.get("agent_error") or "") for b in (rep.get("binaries") or [])
                if b.get("agent_error")]
        return {"kind": "no_result", "name": _short_model(configured) if configured else "模型",
                "path": configured,
                "detail": (errs[0][:120] if errs else "开启了复核，但没有产出判词")}
    return {"kind": "off", "name": "", "path": "",
            "detail": "本次没有把候选交给模型，只有规则结论"}


def collect(outdir: str, state: dict | None = None) -> dict:
    """把这一页需要的数字和条目先算出来，渲染只负责排版。

    `state` 是**本次运行**的状态快照（cli_auto 传内存里的 run），
    不传时才读磁盘上的 run.json —— 正常入口是先出首页、后写最终状态，
    直接读盘会把「运行中」当成结论，或者读到复用目录里上一次的记录。
    """
    rep = _load(os.path.join(outdir, "report.json"))
    unp = _load(os.path.join(outdir, "unpack.json"))
    if state is None:
        state = _load(os.path.join(outdir, "run.json")) or {}
    comps = _load(os.path.join(outdir, "components.json"))
    if comps and "advisories" not in comps:
        # 旧归档的 components.json 没有公告判断：渲染时按当前本地公告数据补一次，
        # 这样「事后重建」也能看到新录入的公告，而不用重跑固件分析。
        try:
            from . import advisories as _A

            comps = _A.attach(dict(comps), _A.load())
        except Exception:                                      # noqa: BLE001
            pass
    if not rep:
        return {"empty": True, "rep": None, "unp": unp, "run": state, "comps": comps}

    st = rep.get("stats") or {}
    bins = rep.get("binaries") or []
    chains = [c for b in bins for c in (b.get("chain_list") or [])]
    kept = [c for c in chains if (c.get("verdict") or "keep") == "keep"]
    demoted = [c for c in chains if (c.get("verdict") or "keep") != "keep"]
    rows = list(rep.get("agent_rows") or [])
    if not rows:
        rows = [r for b in bins for r in (b.get("agent_rows") or [])]
    # 编号必须和技术详情一致：详情按**全部** agent_rows 编号（含未完成复核的行），
    # 首页若把未完成的行过滤掉再重新编号，链接会整体错位一条。
    judged, unfinished = [], []
    for idx, r in enumerate(rows, 1):
        (judged if _has_verdict(r) else unfinished).append({**r, "_idx": idx})
    with_ev = [r for r in judged
               if str(((r.get("evidence") or {}).get("check")) or "").strip()]

    # 数字优先用本次 report.json 的 stats；缺字段就写「本次未记录」，不猜。
    candidates = st.get("chains")
    kept_n = st.get("kept")
    if not isinstance(candidates, int):
        candidates = len(chains) if chains else None
    if not isinstance(kept_n, int):
        kept_n = len(kept) if kept else None

    # 未复核数只在**同一份保留集合**里相减；对不上就报可确认的数量，不硬凑。
    unreviewed, gap_note = None, ""
    if kept_n is not None and judged:
        keys = {_chain_key(c) for c in kept}
        jkeys = [_chain_key(r.get("chain") or {}) for r in judged]
        matched = sum(1 for k in jkeys if k in keys)
        if matched == len(jkeys) and len(set(jkeys)) <= kept_n:
            unreviewed = kept_n - len(set(jkeys))
        elif matched < len(jkeys):
            gap_note = (f"{len(jkeys) - matched} 条判词在保留集合里找不到对应候选，"
                        f"本轮不做相减")

    judged_keys = {_chain_key(r.get("chain") or {}) for r in judged}
    pending = [c for c in kept if _chain_key(c) not in judged_keys]

    by_cat = {}
    for ch in kept:
        by_cat.setdefault(_cat_label(ch.get("sink_category")), []).append(ch)

    return {
        "empty": False,
        "rep": rep, "unp": unp, "run": state or {}, "comps": comps,
        "stats": st, "bins": bins,
        "candidates": candidates, "kept_n": kept_n,
        "kept": kept, "demoted": demoted, "by_cat": by_cat,
        "rows": judged, "unfinished": unfinished,
        "judged_n": len(judged), "with_ev": len(with_ev),
        "unreviewed": unreviewed, "gap_note": gap_note, "pending": pending,
        "model": _model_state(rep, state, len(judged)),
    }


def _num(v, suffix: str = " 条") -> str:
    return f"{v}{suffix}" if isinstance(v, int) else "本次未记录"


def _phrase(v, unit: str = "条") -> str:
    return f"{v} {unit}" if isinstance(v, int) else "若干"


def _clip(text: str, width: int = 90) -> str:
    """表格里的一句代码：压成一行、转义竖线、过长截断。"""
    s = " ".join(str(text or "").split())
    s = s.replace("|", "¦")
    return (s[:width] + "…") if len(s) > width else s


def build(outdir: str, state: dict | None = None) -> str:
    d = collect(outdir, state)
    if d["empty"]:
        why = str((d.get("run") or {}).get("status") or "")
        if why in ("partial", "failed"):
            return ("# 固件体检报告\n\n这次分析没有产出结果（中途失败）。\n\n"
                    "输出目录里保留了已经做出来的部分；换一台装了 7-Zip / binwalk 的机器"
                    "再试，或者把日志发出来。\n")
        return "# 体检报告\n\n还没跑过分析（缺 report.json）。请先运行 `fwmap auto <固件>`。\n"

    rep, unp, run = d["rep"], d["unp"], d["run"]
    st, bins = d["stats"], d["bins"]
    model = d["model"]
    lines = ["# 固件体检报告", ""]
    demo = str(rep.get("demo_notice") or "").strip()
    if demo:
        # 合成样例必须一眼看出来：这不是真实固件的结论
        lines += [f"> **演示数据**：{demo}", ""]
    t = rep.get("time") or time.strftime("%Y-%m-%d %H:%M")
    elapsed = st.get("elapsed")
    lines.append(f"- 分析时间：{t} 起" + (f"，用时 {elapsed} 秒" if elapsed else ""))
    if unp and unp.get("image"):
        kb = unp.get("size_kb") or (unp.get("evidence") or {}).get("size_kb")
        size_txt = f"{kb} KB，" if kb else ""
        lines.append(f"- 输入固件：`{os.path.basename(str(unp['image']))}`"
                     f"（{size_txt}用 {unp.get('tool') or '未知工具'} 解包）")
    status = str(run.get("status") or "")
    status_txt = {"completed": "已完成", "partial": "部分完成",
                  "failed": "未完成"}.get(status, "")
    if status_txt:
        fin = str(run.get("finished_at") or "")
        lines.append(f"- 本次状态：{status_txt}" + (f"（{fin[-8:]} 结束）" if fin else ""))
    lines.append(f"- 分析对象：{len(bins)} 个二进制")
    if model["kind"] == "loaded":
        lines.append(f"- 模型：`{os.path.basename(model['path'])}`（{model['detail']}）")
    elif model["kind"] == "off":
        lines.append("- 模型：**未开启**（本次只有规则结论）")
    elif model["kind"] == "no_result":
        lines.append(f"- 模型：开启了复核，但**没有产出判词**（{model['detail']}）")
    elif model["kind"] == "requested":
        lines.append(f"- 模型：`{os.path.basename(model['path'])}`"
                     f"（{model['detail']}）")
    elif model["kind"] == "unrecorded":
        lines.append(f"- 模型：{model['detail']}")

    # ---- 一句话结论（用户最先读到的三行）
    lines += ["", "## 一句话结论", ""]
    kept_txt = f"{_phrase(d['kept_n'])}候选" if d["kept_n"] is not None \
        else "若干条候选（本次未记录条数）"
    who = f"{model['name']} " if model["name"] != "模型" else "模型"
    if d["judged_n"]:
        s = f"本轮静态保留 {kept_txt}，{who}复核其中 {d['judged_n']} 条。"
        if d["with_ev"] == d["judged_n"]:
            s += f"这 {d['judged_n']} 条都写明了依据位置，建议优先人工核对。"
        elif d["with_ev"]:
            s += (f"其中 {d['with_ev']} 条附了依据位置，"
                  f"{d['judged_n'] - d['with_ev']} 条没有记录依据语句。")
        else:
            s += (f"这 {d['judged_n']} 条**没有记录依据语句**，"
                  "没法按依据复核，只能当历史记录。")
        if d["unreviewed"] is not None:
            s += f"其余 {d['unreviewed']} 条本轮未由模型复核。"
        if d["unfinished"]:
            s += f"另有 {len(d['unfinished'])} 条连模型回答都没拿到，单列为「未完成复核」。"
        lines.append(s)
        lines.append("")
        if d["with_ev"] == d["judged_n"]:
            lines.append("> 「优先人工核对」是**排序**，不是结论：这 %d 条都还没有动态验证，"
                         "也没有人逐条读过。" % d["judged_n"])
        else:
            lines.append("> 这批判词是历史记录，**没有依据语句**，不能按依据复核；"
                         "「优先人工核对」只表示规则当时放行了它们。")
    elif model["kind"] == "no_result":
        lines.append(f"本轮静态保留 {kept_txt}，但模型复核**没有产出判词**"
                     f"（{model['detail']}）。下面的条目都只有规则结论。")
    else:
        lines.append(f"本轮静态保留 {kept_txt}，**没有开启模型复核**："
                     "下面的条目都只有规则结论，没有模型判词。")

    # ---- 一、检查了什么
    lines += ["", "## 一、检查了什么", ""]
    root_txt = str(rep.get("rootfs") or "")
    rel = os.path.relpath(root_txt, os.path.abspath(outdir)) if root_txt else ""
    if rel and not rel.startswith(".."):
        lines.append(f"- 固件文件系统：`{rel.replace(os.sep, '/')}`（本输出目录内）")
    else:
        lines.append("- 固件文件系统：`rootfs/`（本输出目录内）")
    line = f"- 候选链 {_num(d['candidates'])}，静态过滤后保留 {_phrase(d['kept_n'])}"
    if d["demoted"]:
        reasons = {}
        for c in d["demoted"]:
            r = c.get("reason") or "其他静态规则"
            label = DEMOTE_LABEL.get(r, r)
            reasons[label] = reasons.get(label, 0) + 1
        top = "、".join(f"{k} {v} 条" for k, v in
                        sorted(reasons.items(), key=lambda kv: -kv[1])[:3])
        if len(reasons) == 1:
            top = next(iter(reasons))
        line += f"（静态过滤另降级 {len(d['demoted'])} 条：{top}）"
    lines.append(line)
    if d["by_cat"]:
        dist = "、".join(f"{k} {len(v)} 条" for k, v in
                         sorted(d["by_cat"].items(), key=lambda kv: -len(kv[1])))
        lines.append(f"- 保留的候选：{dist}")
    eps = sum(int(b.get("endpoints") or 0) for b in bins)
    lines.append(f"- 识别到网页入口（路由）{eps} 个")
    lines.append(f"- 查重：命中已公开漏洞 {st.get('known', '—')} 个函数")
    if d["judged_n"] or d["unreviewed"] is not None:
        tail = (f"未复核 {d['unreviewed']} 条" if d["unreviewed"] is not None
                else "未复核数本次未记录（保留集合对不上）")
        lines.append(f"- 模型复核：已复核 {d['judged_n']} 条，{tail}")
    elif model["kind"] == "off":
        lines.append(f"- 模型复核：未开启（{_phrase(d['kept_n'])}候选都没有模型判词）")
    if bins:
        lines.append("")
        lines.append("| 二进制 | 角色 | 入口数 | 候选链 |")
        lines.append("|---|---|---|---|")
        for b in bins:
            lines.append(f"| `{b.get('path')}` | {b.get('role') or '—'} | "
                         f"{b.get('endpoints', '—')} | {b.get('chains', '—')} |")

    # ---- 二、模型给了判词的条目
    lines += ["", "## 二、模型给了判词的条目", ""]
    if not d["rows"]:
        if model["kind"] == "off":
            lines.append("- 本轮没有开启模型复核，这一节为空（不是「检查过、没问题」）。")
        elif model["kind"] == "no_result":
            lines.append(f"- 本轮开启了复核，但没有拿到判词：{model['detail']}")
        else:
            lines.append("- 本轮没有产生模型判词。")
    else:
        if d["with_ev"] == d["judged_n"]:
            lines.append("点序号能跳到技术详情里的同一条记录；从「依据语句」往下读，就是复核的起点：")
        elif not d["with_ev"]:
            lines.append("这批判词没有留下依据语句，只能看规则当时记录了什么：")
        else:
            lines.append("有几条判词没有留下依据语句（表里已标出），其余从「依据语句」往下读：")
        if d["unfinished"]:
            lines.append("")
            lines.append("序号沿用本次复核记录的原始编号：未完成复核的行也占一个号，"
                         "所以下表可能不从 1 开始（与详情页一致）。")
        lines.append("")
        lines.append("| # | 函数（类型） | 数据流 | 判词 · 依据语句 |")
        lines.append("|---|---|---|---|")
        for i, r in enumerate(d["rows"], 1):
            rid = r.get("_idx") or i
            c = r.get("chain") or {}
            j = r.get("judge") or {}
            ev = r.get("evidence") or {}
            verdict = VERDICT_LABEL.get(j.get("verdict"), j.get("verdict") or "—")
            check = str(ev.get("check") or "").strip()
            idx = ev.get("check_idx")
            if check:
                pos = f"（语句 #{idx}）" if isinstance(idx, int) and idx >= 0 else ""
                ev_txt = f"`{_clip(check, 70)}`{pos}"
            else:
                ev_txt = "**（未记录依据语句）**"
            kind = (c.get("source_api") or "?") + (
                f"({c.get('source_param')})" if c.get("source_param") else "")
            fn = (f"`{c.get('function')}` @ {c.get('address') or '—'}"
                  f" · {_cat_label(c.get('sink_category'))}")
            lines.append(f"| [{rid}](report.html#agent-{rid}) | {fn} | "
                         f"`{kind}` → `{c.get('sink')}` | "
                         f"**{verdict}**：{ev_txt} |")
        lines.append("")
        if d["with_ev"] == d["judged_n"]:
            lines.append("> 「依据语句」证明的是**模型从哪里开始看**；它不能证明整条路径"
                         "没有别的检查，也不代表漏洞已经确认。")
        elif not d["with_ev"]:
            lines.append(f"> 这 {d['judged_n']} 条**都没有留下依据语句**："
                         "判词仍可读，但无法按依据复核。")
        else:
            lines.append(f"> 这 {d['judged_n']} 条里有 {d['judged_n'] - d['with_ev']} 条"
                         "**没有留下依据语句**：判词仍可读，但无法按依据复核。")
        if d["unfinished"]:
            lines.append(">")
            lines.append(f"> 另有 {len(d['unfinished'])} 条模型没有返回可用回答"
                         "（材料没取到或解析失败），单列为「未完成复核」，不当作判词。")

    # ---- 三、没有模型判词的候选
    lines += ["", "## 三、没有模型判词的候选", ""]
    if not d["pending"]:
        lines.append("- 保留的候选都有模型判词。")
        if model["kind"] == "off":
            lines.append("- 但本轮没有开启模型复核，这一节为空不代表已排除。")
    else:
        lines.append(f"这 {_phrase(len(d['pending']))}只有静态规则结论，模型没有看过。")
        if model["kind"] == "off":
            lines.append("**没有判词不等于已排除**：本轮没有开模型，不是模型看过后把它们否掉了。")
        else:
            lines.append("**没有判词不等于已排除**：复核额度（默认 8 条）用完了，"
                         "不是模型读完剩下的条目后把它们否掉了。")
        if d["gap_note"]:
            lines.append(f"（{d['gap_note']}）")
        lines.append("")
        lines.append("| 类型 | 函数 | 参数来源 | 危险调用 |")
        lines.append("|---|---|---|---|")
        distinct = []
        seen = set()
        for c in d["pending"]:
            key = (c.get("sink_category"), c.get("function"), c.get("sink"),
                   c.get("source_param"))
            if key in seen:
                continue
            seen.add(key)
            distinct.append(c)
        for c in distinct[:20]:
            src = (c.get("source_api") or "?") + (
                f"({c.get('source_param')})" if c.get("source_param") else "")
            lines.append(f"| {_cat_label(c.get('sink_category'))} | "
                         f"`{c.get('function')}` @ {c.get('address') or '—'} | "
                         f"`{src}` | `{c.get('sink')}` |")
        if len(distinct) > 20:
            lines.append(f"| … | 另有 {len(distinct) - 20} 个函数/汇组合 | | |")

    # ---- 四、组件与版本
    lines += ["", "## 四、组件与版本", ""]
    if d["comps"]:
        from . import components as _C
        lines.append(_C.render_markdown(d["comps"], heading=None))
    else:
        lines.append("- 本次没有生成组件清单（旧归档或未跑组件识别）。")

    # ---- 五、我该怎么办
    lines += ["", "## 五、我该怎么办", ""]
    steps = []
    if d["judged_n"]:
        steps.append(f"**先核对上面 {d['judged_n']} 条**：按「依据语句」在技术详情 ③ 里"
                     "找到同一条记录，从那一行往下读，确认外部输入真的能到危险调用。")
    if d["pending"]:
        biggest = max(d["by_cat"].items(), key=lambda kv: len(kv[1]))[0] if d["by_cat"] else ""
        head = "**逐条看这 %d 条**" % len(d["pending"]) if model["kind"] == "off" \
            else "**再看没有判词的 %d 条**" % len(d["pending"])
        steps.append(head + "：按类型挑"
                     + (f"，{biggest}这一类最多" if biggest else "")
                     + "；它们只有规则结论，需要自己翻代码。")
    steps.append("**不要当成已确认漏洞**：本轮没有动态验证；"
                 "「优先人工核对」只是先看哪里的排序。")
    steps.append("**想跑起来验证**：动态验证需要 Linux + qemu（Windows 上做不了），"
                 "报告里会标「未验证」而不是「没有漏洞」。")
    for i, s in enumerate(steps, 1):
        lines.append(f"{i}. {s}")

    # ---- 六、哪些没查到 / 不能当结论的地方
    lines += ["", "## 六、哪些没查到 / 不能当结论的地方", ""]
    if d["unreviewed"]:
        lines.append(f"- **复核额度**：只有 {d['judged_n']} 条交给了模型"
                     f"（默认上限 8 条），其余 {d['unreviewed']} 条没有模型判词，"
                     "不能当成已排除。")
    elif model["kind"] == "off":
        lines.append(f"- **没有模型判词**：本轮没有开启模型复核，"
                     f"{_phrase(d['kept_n'])}候选都只有规则结论，不能当成已排除。")
    if d["unfinished"]:
        lines.append(f"- **未完成复核**：{len(d['unfinished'])} 条没有拿到模型回答，"
                     "这几条既不是「有判词」也不是「已排除」。")
    lines.append("- **没有动态验证**：本轮没有真的把请求打给固件，"
                 "所以没有一条是「已证实可利用」。")
    lines.append("- 查重只覆盖离线 NVD 快照；「未命中」**不等于新漏洞**，也可能只是没人报过。")
    if d["comps"]:
        comps = d["comps"].get("components") or []
        ver = sum(1 for c in comps if c.get("status") == "confirmed")
        if comps:
            ver_txt = f"{ver} 个有可靠版本" if ver else "都还没有可靠版本"
            lines.append(f"- **组件版本**：识别到 {len(comps)} 个组件名称，{ver_txt}；"
                         "没有版本的组件，公告适用性只能「待核对」。")
        ad = d["comps"].get("advisory_data") or {}
        if ad.get("count"):
            matched = sum(1 for m in (d["comps"].get("advisories") or {}).values()
                          if m.get("status") == "matched")
            lines.append(f"- **公告**：本地有 {ad['count']} 条结构化公告记录，"
                         f"本轮 {matched} 个组件与公告适用条件匹配；"
                         "匹配只说明版本落在公告区间内，不等于漏洞可利用。")
        else:
            lines.append("- **公告**：本轮没有公告数据源，没有做公告匹配。")
    if unp:
        rp = unp.get("repaired") or {}
        if rp.get("copied"):
            lines.append(f"- Windows 建不了符号链接，{rp['copied']} 个链接用副本替代；"
                         "静态分析不受影响，动态验证需要在 Linux 上。")
        if rp.get("exec_bits"):
            lines.append(f"- 补了 {rp['exec_bits']} 个执行位（7z 不保留执行位）。")
    lines.append("- 覆盖范围取决于输入：解包不全、脚本驱动的固件、陌生框架都会缩小覆盖。")

    # ---- 七、要看细节（相对链接：整个目录搬走也能打开）
    lines += ["", "## 七、要看细节", ""]
    lines.append("- 完整技术报告：[report.html](report.html)")
    lines.append("- 机器可读结果：[report.json](report.json)")
    if unp:
        lines.append("- 解包过程证据：[unpack.json](unpack.json)")
    lines.append("")
    lines.append("> 一句话：每条判词都能指回一句真实代码；"
                 "「未复核」和「未验证」都是真没做，不是没问题。")
    return "\n".join(lines) + "\n"


def _md_to_html(md: str, title: str) -> str:
    """够用的 Markdown → HTML：标题、列表、粗体、行内代码、链接、表格。

    刻意不引第三方库：这一页要在**普通用户机器**上直接打开，
    不能因为少装一个包就白屏。固件里的字符串一律转义后当普通文本渲染。
    """
    import html as _html
    import re as _re

    out, in_table = [], False
    for raw in md.splitlines():
        line = raw.rstrip()
        if line.startswith("|") and line.count("|") >= 2:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if all(set(c) <= set("-: ") and c for c in cells):
                continue
            tag = "th" if not in_table else "td"
            if not in_table:
                out.append('<table><tr>')
                in_table = True
            else:
                out.append("<tr>")
            out.extend(f"<{tag}>{_inline(c, _html)}</{tag}>" for c in cells)
            out.append("</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        if not line.strip():
            continue
        if line.startswith("# "):
            out.append(f"<h1>{_inline(line[2:], _html)}</h1>")
        elif line.startswith("## "):
            out.append(f"<h2>{_inline(line[3:], _html)}</h2>")
        elif line.startswith("### "):
            out.append(f"<h3>{_inline(line[4:], _html)}</h3>")
        elif line.startswith("> "):
            out.append(f"<blockquote>{_inline(line[2:], _html)}</blockquote>")
        elif line.strip() == ">":
            out.append("<blockquote></blockquote>")
        elif line.lstrip().startswith("- "):
            indent = len(line) - len(line.lstrip(" "))
            sub = ' class="sub"' if indent >= 2 else ""
            out.append(f"<li{sub}>{_inline(line.lstrip()[2:], _html)}</li>")
        elif _re.match(r"^\d+\. ", line.strip()):
            out.append(f"<li>{_inline(_re.sub(r'^\d+\. ', '', line.strip()), _html)}</li>")
        else:
            out.append(f"<p>{_inline(line, _html)}</p>")
    if in_table:
        out.append("</table>")
    body = "\n".join(out)
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>{_html.escape(title)}</title>
<style>
 body{{font-family:"Microsoft YaHei",system-ui,sans-serif;max-width:900px;margin:32px auto;
      padding:0 18px;line-height:1.7;color:#1f2937}}
 h1{{font-size:24px;border-bottom:2px solid #e5e7eb;padding-bottom:8px}}
 h2{{font-size:19px;margin-top:28px;color:#111827}}
 table{{border-collapse:collapse;width:100%;margin:10px 0;font-size:14px}}
 th,td{{border:1px solid #e5e7eb;padding:6px 9px;text-align:left;vertical-align:top;
       word-break:break-word;overflow-wrap:anywhere}}
 th{{background:#f9fafb;white-space:nowrap}}
 td:first-child{{white-space:nowrap}}
 code{{background:#f3f4f6;padding:1px 5px;border-radius:4px;font-size:13px}}
 blockquote{{margin:12px 0;padding:10px 14px;background:#f9fafb;border-left:4px solid #d1d5db}}
 li{{margin:4px 0}}
 li.sub{{margin-left:22px;color:#374151}}
 a{{color:#1d4ed8}}
 .meta{{color:#6b7280;font-size:13px}}
</style></head><body>
{body}
</body></html>
"""


def _inline(text: str, esc) -> str:
    import re as _re
    text = esc.escape(text)
    text = _re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = _re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)

    def _link(m):
        label, href = m.group(1), m.group(2)
        if href.lower().startswith(("javascript:", "data:", "vbscript:")):
            return label
        return f'<a href="{href}">{label}</a>'

    return _re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", _link, text)


def write(outdir: str, state: dict | None = None) -> dict:
    """写出两个文件：一页中文体检报告（HTML 首页）与同源 Markdown。"""
    text = build(outdir, state)
    md_path = os.path.join(outdir, "体检报告.md")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(text)
    html_path = os.path.join(outdir, "体检报告.html")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(_md_to_html(text, "固件体检报告"))
    return {"md": md_path, "html": html_path}
