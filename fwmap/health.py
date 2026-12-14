"""把 report.json 翻译成一页中文「体检报告」。

给第一次用的人看：他不需要懂 ELF、不需要知道 M2/M3 是什么，
读完开头就能回答三件事——**查到了什么、有没有运行时证据、现在要不要自己读代码**。
要深入的人再从后面的判词表与技术详情拿到原始依据。

这一页刻意把「模型复核」说成**额度**而不是筛选：
静态保留 35 条，模型只看了其中 8 条，剩下 27 条**没有判词**，不是被排除了。

    fwmap summary <输出目录>        # 从已有的 report.json 生成
"""
import json
import os
import re
import time

from . import evidencefacts, timing

CAT_LABEL = {"ci": "命令注入", "bof": "缓冲区溢出", "fmt": "格式化字符串"}

# 内部枚举 → 用户能读的「这一条现在该怎么对待」。
# CONFIRMED 只表示「模型没找到它要的那种检查、规则放行」，
# 不等于漏洞已确认；首页一律叫「优先人工核对」。
VERDICT_LABEL = {
    "CONFIRMED": "疑似（优先核对）",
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
        name = _short_model(loaded)
        conf = _short_model(configured) if configured else ""
        degraded = bool(conf and conf != name)
        detail = "本次运行实际加载的权重"
        if degraded:
            detail += f"；配置的是 {conf}，本次加载的是 {name}"
        return {"kind": "loaded", "name": name, "path": loaded,
                "detail": detail, "configured": conf, "degraded": degraded}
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
    # 目录输入没有本次 unpack.json；复用输出目录时，旧文件的 image/rootfs
    # 不能当成当前分析的证据。
    if state:
        if str(state.get("input_kind") or "") == "dir":
            unp = None
        elif isinstance(state.get("unpack"), dict):
            unp = {**(unp or {}), **state["unpack"]}
            if state.get("input"):
                unp["image"] = state["input"]
    comps = _load(os.path.join(outdir, "components.json"))
    from . import verdict as _V
    run_id = str((state or {}).get("run_id")
                 or (state or {}).get("started_at") or "")
    vs = _V.load_items(os.path.join(outdir, "verdicts.json"), run_id)
    legacy = str((state or {}).get("legacy_run_id") or "")
    if not vs and legacy:
        vs = _V.load_items(os.path.join(outdir, "verdicts.json"), legacy)
    if vs and not os.path.isfile(os.path.join(outdir, "verdicts.html")):
        try:
            _V.render_list(vs, outdir)
        except Exception:                                      # noqa: BLE001
            pass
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
        "runtime": _runtime_state(rep, state),
        "vm_obs": dict((state or {}).get("vm") or {}),
        "web_obs": dict((state or {}).get("web") or {}),
        "log_obs": dict((state or {}).get("observation") or {}),
        "observations": list((state or {}).get("observations")
                              or ([state.get("observation")]
                                  if (state or {}).get("observation") else [])),
        "verdicts": vs,
        "verdict_counts": {k: sum(1 for v in vs if v.get("status") == k)
                           for k in ("vulnerable", "suspected", "refuted", "unfinished")},
        "supported": [v for v in vs if v.get("support")],
        "independent": [v for v in vs if v.get("_independent")],
        "findings": _findings({
            "rows": judged, "pending": pending,
        }),
    }


def _num(v, suffix: str = " 条") -> str:
    return f"{v}{suffix}" if isinstance(v, int) else "本次未记录"


def _phrase(v, unit: str = "条") -> str:
    return f"{v} {unit}" if isinstance(v, int) else "若干"


def _rootfs_line(root_txt: str, outdir: str) -> str:
    """目录来源只写真实位置，不把外部目录伪装成输出目录内的 rootfs/。"""
    if not root_txt:
        return "- 固件文件系统：未记录（旧归档）"
    try:
        root_abs = (os.path.abspath(root_txt) if os.path.isabs(root_txt)
                    else os.path.abspath(os.path.join(outdir, root_txt)))
        out_abs = os.path.abspath(outdir)
        common = os.path.commonpath([root_abs, out_abs])
    except (OSError, ValueError):
        return "- 固件文件系统：使用所选的外部解包目录"
    if os.path.normcase(common) == os.path.normcase(out_abs):
        rel = os.path.relpath(root_abs, out_abs)
        if rel != ".":
            return (f"- 固件文件系统：`{rel.replace(os.sep, '/')}`"
                    "（本输出目录内）")
    return "- 固件文件系统：使用所选的外部解包目录"


def _clip(text: str, width: int = 90) -> str:
    """表格里的一句代码：压成一行、转义竖线、过长截断。"""
    s = " ".join(str(text or "").split())
    s = s.replace("|", "¦")
    return (s[:width] + "…") if len(s) > width else s


def _slug(text: str) -> str:
    """标题 → 页内锚点。链接和标题都走同一个函数，改文案也不会指错地方。"""
    return re.sub(r"[\s、，。：；·（）()【】\[\]「」\"'#?]+", "", str(text))


LOG_EVENT_LABEL = {
    "plaintext": "明文与标记一致",
    "masked": "字段按约定遮盖",
    "unverified": "字段值无法核对",
    "field_missing": "字段没有出现",
}

STAGE_LABEL = {"unpack": "解包", "triage": "静态分析", "components": "组件识别",
               "vm": "正常观察", "web": "网页服务", "log_obs": "运行观察",
               "host_only": "主机报告", "forensics": "规则取证",
               "adjudicate": "逐项裁决", "summary": "体检首页",
               "dyn": "动态检查", "llm": "模型复核"}


def _sec_judged(n: int) -> str:
    return f"二、{n} 条带代码依据的线索" if n else "二、模型判词"


def _sec_pending(n: int) -> str:
    return f"三、其余 {n} 条静态线索" if n else "三、静态线索"


def _partial_line(run: dict) -> str:
    """部分完成时，说清做出了什么、缺了什么；不把「没做」说成「没问题」。"""
    stages = run.get("stages") or []
    if not stages:
        return "**本次没有全部完成**：运行记录里没有阶段明细，只能看已经生成的文件。"
    done = [STAGE_LABEL.get(str(s.get("name")), str(s.get("name")))
            for s in stages if s.get("ok")]
    miss = [STAGE_LABEL.get(str(s.get("name")), str(s.get("name")))
            for s in stages if not s.get("ok")]
    text = "**本次没有全部完成**："
    text += f"已产出 {'、'.join(done)}；" if done else "没有产出任何阶段；"
    if miss:
        text += f"{'、'.join(miss)} 没有完成。"
    text += "已生成的部分仍可查看，未完成的阶段没有结果，不代表没有问题。"
    return text


def _uniq(seq):
    seen, out = set(), []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _findings(d: dict) -> dict:
    """把判词压成「这台设备有什么问题」，而不是「有几条线索」。

    只聚合模型给出判断、规则放行的条目（CONFIRMED）；其余判词另计。
    每组说清：几条、落在哪些函数、模型在依据行上没看到什么。
    """
    rows = d["rows"]
    ci, bof, other = [], [], []
    confirmed = unevidenced = 0
    other_verdict = {}
    for r in rows:
        c, j = r.get("chain") or {}, r.get("judge") or {}
        v = j.get("verdict")
        if v != "CONFIRMED":
            other_verdict[v] = other_verdict.get(v, 0) + 1
            continue
        if not str(((r.get("evidence") or {}).get("check")) or "").strip():
            # 没有依据语句的旧判词不进结论：指不出哪一行，就不能说「没看到检查」
            unevidenced += 1
            continue
        confirmed += 1
        cat = c.get("sink_category")
        (ci if cat == "ci" else bof if cat in ("bof", "fmt") else other).append(c)

    groups = []
    if ci:
        groups.append({
            "kind": "ci", "n": len(ci),
            "where": "把网页参数拼进 `_system` 命令串",
            "fns": _uniq([c.get("function") for c in ci if c.get("function")]),
            "missing": "没有看到转义或白名单",
        })
    if bof:
        groups.append({
            "kind": "bof", "n": len(bof),
            "where": "把网页参数拼进 `sprintf` 这类固定长度写操作",
            "fns": _uniq([c.get("function") for c in bof if c.get("function")]),
            "missing": "没有看到长度上界检查",
        })

    pend = d["pending"]
    p_ci = [c for c in pend if c.get("sink_category") == "ci"]
    p_bof = [c for c in pend if c.get("sink_category") in ("bof", "fmt")]
    p_cfg = [c for c in p_ci
             if str(c.get("source_api") or "").startswith(("nvram", "acosNvram"))]
    return {
        "confirmed": confirmed,
        "unevidenced": unevidenced,
        "groups": groups,
        "fns": _uniq([f for g in groups for f in g["fns"]]),
        "other_verdict": other_verdict,
        "refuted": other_verdict.get("REFUTED", 0),
        "review": other_verdict.get("REVIEW", 0),
        "pending": {"n": len(pend), "ci": len(p_ci), "bof": len(p_bof),
                    "ci_config": len(p_cfg)},
    }


WEB_OUTCOMES_OBSERVED = (
    "page_ok", "login_page", "other_page", "auth_page_ok", "auth_failed",
    "auth_page_login", "crash_observed", "no_crash", "process_alive",
    "process_exit", "process_signaled", "process_unknown", "disconnected",
    "resource_ok", "resource_mismatch", "resource_partial", "resource_missing",
)


def _web_observed(web: dict) -> bool:
    """这次运行到底有没有取得服务观察（不是「有没有成功」）。"""
    if not web:
        return False
    outcome = str(web.get("outcome") or "not_run")
    if outcome == "not_run":
        return False
    if web.get("connected") or web.get("sent") or web.get("service"):
        return True
    return outcome in WEB_OUTCOMES_OBSERVED


def _log_sentence(obs: dict) -> str:
    """把一次登记观察压成一句话（日志观察或静态资源观察）。"""
    result = obs.get("result") or {}
    text = str(result.get("text") or "本次运行观察未记录结果")
    if str(obs.get("kind") or "") == "resource":
        return f"本次在受控环境执行了静态资源检查：{text}。"
    return f"本次在 VM 中执行了一次正常操作并采集系统日志：{text}。"


def _web_sentence(web: dict) -> str:
    """把一次服务观察压成一句话：启动了谁、发了什么、之后进程怎样。"""
    prog = str(web.get("program") or "").strip()
    arch = str(web.get("arch") or "").strip()
    who = f"`{prog}`" + (f"（{arch}）" if arch else "") if prog else "固件自带的网页服务"
    outcome = str(web.get("outcome_text") or "").strip()
    bits = [f"本次在 VM 中启动了 {who}" if prog else f"本次在 VM 中启动了{who}"]
    checks = web.get("checks") or []
    n = (sum(1 for c in checks if c.get("sent")) if checks
         else (1 if web.get("sent") else 0))
    if n:
        bits.append(f"并发出 {n} 项正常请求")
    elif web.get("connected") is False:
        bits.append("但连接没有建立，请求没有发出")
    if web.get("status"):
        bits.append(f"主请求返回 HTTP {web['status']}（采样 {web.get('bytes') or 0} 字节）")
    service = web.get("service") or {}
    # 进程状态已经单独写一句时，不再重复 outcome_text 里的同一件事；
    # outcome_text 里已经带了同一个状态码时也不重复。
    if outcome and not (service.get("signal") or service.get("exit") is not None):
        if not (web.get("status") and str(web["status"]) in outcome):
            bits.append(outcome)
    if service.get("signal"):
        bits.append(f"请求之后服务进程收到信号 {service['signal']} 退出")
    elif service.get("alive_after") is True:
        bits.append("观察时服务进程仍在运行")
    elif service.get("exit") is not None:
        bits.append(f"服务进程已退出（退出码 {service['exit']}）")
    return "，".join(bits) + "。"


def _runtime_state(rep: dict, run: dict | None) -> dict:
    """本次到底有没有运行时证据：分开写观察来源，不把缺失当「没有」。

    只看记录里写了什么：
    - 有动态结果 / 有网页服务观察 → 写清观察了什么、支持哪些结论；
    - 明确请求过但没结果 → 「执行结果未记录」；
    - 明确没请求 → 「未运行动态检查」；
    - 请求标志与结果冲突 → 「记录不一致」；
    - 字段缺失 → 「旧归档未记录」。
    """
    run = run or {}
    obs_list = list(run.get("observations") or
                    ([run["observation"]] if run.get("observation") else []))
    obs_seen = any(bool(o.get("observation_ok")) for o in obs_list)
    if run.get("host_only"):
        obs = obs_list[0] if obs_list else {}
        if obs_seen:
            return {"kind": "observed", "short": "有离线运行观察",
                    "sources": ["offline"],
                    "detail": "本次在离线 VM 中执行了登记观察："
                              + str((obs.get("result") or {}).get("text") or "未记录")}
        if obs:
            return {"kind": "failed", "short": "离线观察未完成", "sources": [],
                    "detail": "离线 VM 已回传结果，但观察未完成："
                              + str((obs.get("result") or {}).get("text") or "未记录")}
        return {"kind": "not_run", "short": "仅主机报告", "sources": [],
                "detail": "本次选择仅生成主机报告，未运行 VM/网页/日志观察；"
                          "可在输出目录导出观察包，交给离线 VM 运行后再回传。"}
    bins = rep.get("binaries") or []
    dyn = [b["dyn"] for b in bins if b.get("dyn")]
    errs = [str(b.get("dyn_error")) for b in bins if b.get("dyn_error")]
    requested = rep.get("dyn_requested")
    entry = str(run.get("input_kind") or "")
    web = run.get("web") or {}
    web_seen = _web_observed(web)
    log_obs = obs_list[0] if obs_list else {}
    log_seen = obs_seen

    if requested is False and dyn:
        return {"kind": "inconsistent", "short": "归档记录不一致", "sources": [],
                "detail": "报告里一处写没请求动态检查，一处又有动态结果；"
                          "无法判定本次到底执行了什么，以下结论按静态部分看。"}
    if dyn:
        counts: dict = {}
        for d in dyn:
            for k, v in (d.get("counts") or {}).items():
                counts[k] = counts.get(k, 0) + int(v or 0)
        label = dyn[0].get("label") or "未知运行时"
        obs = "、".join(f"{k} {v}" for k, v in sorted(counts.items())) or "无计数"
        detail = (f"本次在 {label} 上真发了请求，记录到的结果：{obs}。"
                  "这些观察只支持被观察的那几条链，不能提升其余线索的结论。")
        if web_seen:
            detail += "另外，" + _web_sentence(web)
        if log_seen:
            detail += "另外，" + _log_sentence(log_obs)
        return {"kind": "observed", "short": "有运行时观察",
                "sources": ["dyn"] + (["web"] if web_seen else [])
                           + (["observation"] if log_seen else []),
                "detail": detail}
    if web_seen or log_seen:
        sources = ((["web"] if web_seen else [])
                   + (["observation"] if log_seen else []))
        detail = ""
        if web_seen:
            detail += _web_sentence(web)
        if log_seen:
            detail += _log_sentence(log_obs)
        detail += ("这是对服务状态和登记观察的观察，不是动态漏洞验证；"
                   "它只覆盖这次请求和这次采集的日志/资源，不改变其它告警的裁决。")
        return {"kind": "observed", "short": "有运行时观察", "sources": sources,
                "detail": detail}
    if errs:
        return {"kind": "failed", "short": "动态检查未完成", "sources": [],
                "detail": f"本次尝试了动态检查但没跑完：{errs[0][:160]}。"
                          "静态结果仍然有效，不要把它当成「没有运行时问题」。"}
    if requested is True:
        return {"kind": "requested", "short": "动态检查结果未记录", "sources": [],
                "detail": "本次已请求动态检查，执行结果未记录；"
                          "这不等于检查过，也不等于没检查。"}
    if requested is False:
        detail = ("本次没有取得任何运行时观察。"
                  "现有记录无法判定上述线索是否会在设备运行时造成影响。")
        if entry == "image":
            detail += "本次从原始镜像入口运行，该入口不接入动态检查。"
        return {"kind": "not_run", "short": "未运行动态检查", "sources": [],
                "detail": detail}
    return {"kind": "unknown", "short": "动态检查状态未记录", "sources": [],
            "detail": "旧归档没有记录本次是否运行动态检查，无法判断有没有运行时证据。"}



def _vm_lines(vm: dict) -> list[str]:
    if not vm:
        return []
    if "layout" not in vm and vm.get("ok"):
        raw = " ".join(str(vm.get("output") or "").split())
        m = re.search(r"(BusyBox v[\d.]+ \([^)]*\))", raw)
        seen = m.group(1) if m else raw[:120]
        return ["", f"**程序运行校验**　在 Linux VM 里运行了 `{vm.get('program')}`，"
                f"它报告 `{seen}`。这条校验只说明程序能在该环境启动，"
                "不改变上面的静态结论，也不是对固件行为的运行时观察。"]
    if vm.get("ok"):
        lines = ["", "**程序运行校验**　BusyBox 在 VM 中返回了本次 echo 校验值。"]
    else:
        lines = ["", "**程序运行校验未完成**　" + _clip(vm.get("reason") or "未记录原因", 200)]
    for label, field in (("程序架构", "arch"), ("BusyBox 版本", "output"),
                         ("模拟器", "qemu_version"), ("程序 SHA-256", "program_sha256")):
        if vm.get(field):
            lines.append(f"- {label}　`{_clip(vm[field], 180)}`")
    if vm.get("layout"):
        lines += ["", "**解包目录中的文件**", "", "| 路径 | 实际类型 |", "| --- | --- |"]
        lines += [f"| `{name}` | {kind} |" for name, kind in vm["layout"].items()]
    if vm.get("cleanup_note"):
        lines += ["", _clip(vm["cleanup_note"], 160)]
    return lines


def _bytes_text(value) -> str:
    return f"{value:,}" if isinstance(value, int) else "未记录"


def _indep_lines(vs: list[dict]) -> list[str]:
    """独立安全检查：规则自己生成的结论，不依赖模型判词。"""
    status = {"vulnerable": "缺陷成立", "suspected": "疑似漏洞",
              "refuted": "已排除", "unfinished": "未完成"}
    lines = ["", "### 独立安全检查（规则生成，不依赖模型）", "",
             "| # | 程序 · 函数 | 结论 | 判断依据 |", "|---|---|---|---|"]
    for v in vs:
        loc = v.get("location") or {}
        where = f"`{loc.get('path') or '—'}` · `{loc.get('function') or '—'}`"
        support = v.get("support") or {}
        if support and not support.get("verified"):
            where += "（来源未核对）"
        label = status.get(v.get("status"), v.get("status") or "—")
        reason = _clip(v.get("reason") or "", 80)
        lines.append(f"| [{v.get('id')}](verdicts.html#{v.get('id')}) | {where} "
                     f"| **{label}** | {reason} |")
    lines += ["", "点编号打开逐项裁决卡，卡里的「可核对材料」直达材料行；"
                  "这些结论只覆盖登记的那一处检查位置。"]
    return lines


def _resource_line(check: dict) -> str:
    """一条「固件自带资源是否被正确提供」的观察。"""
    path = str(check.get("path") or "?")
    exp = check.get("expect_bytes")
    got = check.get("bytes")
    outcome = str(check.get("outcome") or "")
    expect_file = str(check.get("expect_file") or "")
    link = "（[运行记录](run.json)）"
    if outcome == "resource_ok":
        return (f"- 资源 `{path}`：与解包文件一致"
                f"（{_bytes_text(exp)} 字节，SHA-256 相同）{link}")
    if outcome == "resource_partial":
        return (f"- 资源 `{path}`：应答被截断，只取得部分内容"
                f"（收到 {_bytes_text(got)} / 固件 {_bytes_text(exp)} 字节，未做完整比对）"
                f"{link}")
    if outcome == "resource_mismatch":
        same = "相同" if check.get("same_sha256") else "不同"
        return (f"- 资源 `{path}`：与解包文件**不一致**"
                f"（应答 {_bytes_text(got)} / 固件 {_bytes_text(exp)} 字节，SHA-256 {same}）"
                f"{link}")
    if outcome == "resource_missing":
        return (f"- 资源 `{path}`：固件里找不到期望文件"
                f"（`{expect_file or '未记录'}`），无法比对{link}")
    return ""


def _log_obs_lines(obs: dict, recorded: bool = False,
                   attempted: bool = False) -> list[str]:
    """一次「正常操作 → 指定系统日志」的观察：只讲事实与覆盖，不改判词。"""
    if not obs:
        if attempted:
            return ["", "**系统日志观察**　本次没有适用于这份固件的登记观察。"]
        if recorded:
            return ["", "**系统日志观察**　当时未记录（这次运行早于该检查）。"]
        return []
    result = obs.get("result") or {}
    kind = str(result.get("kind") or "")
    title = str(obs.get("title") or "运行观察")
    op = obs.get("operation") or {}
    log = obs.get("log") or {}
    source = str(log.get("source") or "")
    if kind == "incomplete":
        lines = ["", f"**系统日志观察未完成**　{result.get('text') or '未记录原因'}"]
        if obs.get("binary"):
            lines.append(f"- 操作：`{obs['binary']}` {op.get('path') or ''}".rstrip())
        if source:
            lines.append(f"- 日志源：`{source}`")
        if log.get("bytes"):
            lines.append(f"- 本次读取：{log.get('bytes')} 字节"
                         f"（{log.get('lines', 0)} 行）")
        channel = log.get("channel") or {}
        if channel:
            if channel.get("ok"):
                lines.append("- 采集通道自检：通过")
            elif channel.get("configured"):
                lines.append(f"- 采集通道自检：未通过"
                             f"（{channel.get('reason') or '未记录原因'}）")
            else:
                lines.append("- 采集通道自检：档案没有声明，有效性未核实")
        lines.append("- 四项事实："
                     + evidencefacts.summary_text(
                         evidencefacts.facts_from_observation(obs))
                     + "（未完成观察只列已有字段）")
        if obs.get("coverage"):
            lines.append(f"- 覆盖范围：{obs['coverage']}")
        return lines

    channel = log.get("channel") or {}
    win = log.get("window") or {}
    body: list[str] = []
    body.append(f"- 操作：`{obs.get('binary')}` {op.get('path') or ''}".rstrip())
    req = op.get("request") or {}
    if req:
        if req.get("responded"):
            body.append(f"- 请求：已收到响应（HTTP {req.get('status')}，"
                        f"{req.get('bytes') or 0} 字节）")
        else:
            body.append("- 请求：没有收到响应")
        if req.get("authenticated"):
            body.append("- 认证结果：成功（响应里出现成功标记）")
        else:
            body.append("- 认证结果：未确认（响应里没有成功标记；"
                        "HTTP 200 只证明请求被处理，不能证明认证逻辑执行到了写日志的代码）")
    else:
        # 旧归档没有拆开请求与认证，保留当时的依据，但不再写「操作完成：是」。
        body.append(f"- 请求：已发出并收到记录；{op.get('basis') or '依据未记录'}")
        body.append("- 认证结果：未确认（归档没有单独记录认证结果）")

    # 旧归档没有采集通道自检：最准确的说法是「读取了多少字节，但通道未核实」。
    if not channel:
        who = "登录请求" if op.get("kind") == "login" else "请求"
        sentence = (f"{who}收到响应，认证结果未确认；"
                    f"本次读取日志 {log.get('bytes', 0)} 字节，"
                    "采集通道有效性未核实。")
        lines = ["", f"**系统日志观察**　{title}", "", f"> {sentence}", ""]
        lines += body
        lines.append(f"- 日志源：`{source}`（归档记录 {log.get('bytes', 0)} 字节，"
                     f"{log.get('lines', 0)} 行；窗口 "
                     f"{log.get('window_text') or '未记录'}）")
        collector = log.get("collector") or {}
        if collector.get("cmd"):
            lines.append(f"- 采集器：`{collector['cmd']}`（退出码 "
                         f"{collector.get('exit')}）")
            lines.append("- 退出码 0 只说明采集进程正常结束，"
                         "不能证明请求期间应用日志能写入该文件。")
        lines.append("- 归档当时写的是「未观察到该操作的记录」，但没有采集自检，"
                     "不能区分「确实没有记录」与「没有采到」。")
        lines.append(f"- 关联事件：{obs.get('related_events', 0)} 条")
        ev = obs.get("evidence") or {}
        if ev.get("path"):
            href = str(ev["path"]) + (f"#L{ev['line']}" if ev.get("line") else "")
            lines.append(f"- 依据：[脱敏日志]({href}) · [运行记录](run.json)")
        if obs.get("coverage"):
            lines.append(f"- 覆盖范围：{obs['coverage']}")
        lines.append("- 这条观察不改变任何安全判词，也不增加「已排除」计数；"
                     "没观察到不等于不会写日志。")
        return lines

    trusted = kind not in ("channel_unverified", "window_partial")
    heading = "**系统日志观察**" if trusted else "**系统日志观察未完成**"
    if trusted and obs.get("observation_ok") is False:
        heading = "**系统日志观察（采集通道未核实）**"
    lines = ["", f"{heading}　{title}"]
    lines += body
    lines.append(f"- 日志源：`{source}`（本次读取 {log.get('bytes', 0)} 字节，"
                 f"{log.get('lines', 0)} 行，其中应用行 "
                 f"{log.get('app_lines', 0)} 行；窗口 "
                 f"{log.get('window_text') or '未记录'}）")
    facts = evidencefacts.facts_from_observation(obs)
    lines.append(f"- 四项事实：{evidencefacts.summary_text(facts)}"
                 "（通道、范围、时间关系、应用事件分开核对）")
    created = log.get("created") or []
    cleared = [item for item in created
               if isinstance(item, dict) and item.get("from_bytes")]
    if cleared:
        kept = "、".join(f"`{item.get('path')}` 原有 {item.get('from_bytes')} 字节"
                        for item in cleared)
        lines.append(f"- 采集前处理：清空 {kept}，只保留本次新增内容")
    if log.get("read_full") is False:
        lines.append(f"- 读取范围：日志共 {log.get('bytes', 0)} 字节，"
                     f"本次只取末尾 {log.get('read_bytes', 0)} 字节；"
                     f"操作窗口{'完整' if win.get('complete') else '不完整'}")
    elif log.get("read_full") is True:
        lines.append("- 读取范围：完整读取日志文件")
    collector = log.get("collector") or {}
    if collector.get("cmd"):
        state = ("已启动" if collector.get("alive") or collector.get("exit") == 0
                 else "启动异常")
        lines.append(f"- 采集器：`{collector['cmd']}` {state}"
                     f"（退出码 {collector.get('exit')}）")

    if not channel.get("configured"):
        lines.append("- 采集通道自检：档案没有声明，采集通道有效性未核实")
    elif channel.get("ok"):
        pre_line = channel.get("pre_line")
        post_line = channel.get("post_line")
        seg = "保留段" if log.get("read_full") is False else ""
        where = ""
        if pre_line and post_line:
            where = (f"（请求前{seg}第 {pre_line} 行、"
                     f"请求后{seg}第 {post_line} 行各一条控制记录）")
        lines.append(f"- 采集通道自检：通过{where}")
    else:
        reason = str(channel.get("reason") or "控制记录没有落盘")
        lines.append(f"- 采集通道自检：未通过（{reason}）")
    if win:
        if win.get("complete"):
            lines.append(f"- 操作窗口：请求前偏移之后新增 {win.get('lines', 0)} 行"
                         f"（含控制记录，已单列）")
        else:
            lines.append("- 操作窗口：读取不完整，不输出「未观察到」")
        if win.get("start_aligned") is False:
            lines.append("- 窗口起点落在一条日志中间，已回退到该行行首读取。")

    lines.append(f"- 本次观察：{result.get('text') or '未记录'}")
    extra = obs.get("unattributed_events", 0)
    lines.append(f"- 关联事件：{obs.get('related_events', 0)} 条"
                 + (f"；另有 {extra} 行无法归属" if extra else ""))
    ev = obs.get("evidence") or {}
    events = obs.get("events") or []
    if events:
        lines += ["", "| 行 | 字段 | 判断 |", "|---|---|---|"]
        for event in events[:10]:
            line_no = event.get("line")
            href = (f"{ev['path']}#L{line_no}" if ev.get("path") and line_no
                    else f"#L{line_no or 1}")
            lines.append(f"| [#L{line_no}]({href}) | `{event.get('field') or '—'}` | "
                         f"{LOG_EVENT_LABEL.get(event.get('kind'), event.get('kind') or '—')} |")
        if len(events) > 10:
            lines.append(f"| … | 另有 {len(events) - 10} 条事件 | |")
    loc = obs.get("location") or {}
    if loc.get("path"):
        lines.append(f"- 位置：`{loc['path']}`"
                     + (f"（{loc.get('function')}）" if loc.get("function") else ""))
    if ev.get("path"):
        href = str(ev["path"]) + (f"#L{ev['line']}" if ev.get("line") else "")
        lines.append(f"- 依据：[脱敏日志]({href}) · [运行记录](run.json)")
    if obs.get("coverage"):
        lines.append(f"- 覆盖范围：{obs['coverage']}")
    if kind == "plaintext":
        lines.append("- 这条明文只支持本次操作和该日志源；黑盒观察没有定位写入点。")
    if kind in ("channel_unverified", "window_partial"):
        lines.append("- 这次没有有效的「未观察到」结论：先确认采集通道和窗口完整，"
                     "再谈日志里有没有记录。")
    lines.append("- 这条观察不改变任何安全判词，也不增加「已排除」计数；"
                 "没观察到不等于不会写日志。")
    return lines


def _resource_obs_lines(obs: dict) -> list[str]:
    """第二类观察：静态资源一致性。"""
    rec = obs.get("result") or {}
    lines = ["", f"**静态资源一致性**　{obs.get('title') or '静态资源检查'}"]
    if obs.get("binary"):
        lines.append(f"- 操作：`{obs['binary']}`")
    for check in obs.get("checks") or []:
        lines.append(f"- `{check.get('id')}`：{check.get('text') or '未记录'}")
    lines.append(f"- 本次观察：{rec.get('text') or '未记录'}")
    ev = obs.get("evidence") or {}
    if ev.get("path"):
        href = str(ev["path"]) + (f"#L{ev['line']}" if ev.get("line") else "")
        lines.append(f"- 依据：[资源检查记录]({href}) · [运行记录](run.json)")
    if obs.get("coverage"):
        lines.append(f"- 覆盖范围：{obs['coverage']}")
    lines.append("- 这条观察只说明服务是否按固件内容提供资源，"
                 "不改变任何安全判词，也不增加「已排除」计数。")
    return lines


def _observation_lines(records: list[dict], recorded: bool = False,
                       attempted: bool = False) -> list[str]:
    if not records:
        return _log_obs_lines({}, recorded=recorded, attempted=attempted)
    lines = []
    for rec in records:
        if str(rec.get("kind") or "") == "resource":
            lines += _resource_obs_lines(rec)
        else:
            lines += _log_obs_lines(rec, recorded=recorded, attempted=attempted)
    return lines


def _offline_lines(run: dict) -> list[str]:
    """主机报告与离线动态包之间的衔接：只讲包在哪里、跑没跑、怎么回传。"""
    if not run:
        return []
    host_only = bool(run.get("host_only"))
    export = run.get("offline_export") or {}
    imported = run.get("offline_import") or {}
    if not host_only and not export and not imported:
        return []
    lines = ["", "**动态观察（离线）**"]
    if host_only:
        lines.append("- 本次仅生成主机报告，未在主机运行 VM/网页/日志观察。")
    if export:
        bundle = str(export.get("bundle") or "")
        size = export.get("bundle_bytes")
        size_txt = f"{size / 1048576:.1f} MB" if isinstance(size, int) else "大小未记录"
        lines.append(f"- 观察包：`{bundle or '未记录'}`（{size_txt}，"
                     f"SHA-256 `{export.get('bundle_sha256') or '未记录'}`）")
        lines.append("- 复制到离线 VM，解包后运行 `./run.sh`；"
                     "把生成的 `observation-result-*.tar.gz` 带回主机，执行 "
                     "`fwmap observation attach <输出目录> <结果包>`。")
    elif host_only:
        lines.append("- 可执行 `fwmap observation pack <输出目录>` 导出观察包，"
                     "交给离线 VM 运行。")
    if imported:
        status = str(run.get("observation_status") or "")
        label = {"received": "已接收待发布", "published": "已发布",
                 "publish_failed": "发布失败可重试",
                 "exported": "已导出待回传"}.get(status, "")
        lines.append(f"- 已回传：执行编号 `{imported.get('execution_id') or '未记录'}`"
                     + (f"；状态：{label}" if label else "") + "。")
        lines.append("- 观察结果见上方「系统日志观察」或「静态资源一致性」。")
    elif export:
        lines.append("- 状态：已导出待回传。")
    lines.append("- 离线观察只增加证据，不改变判词，也不增加「已排除」计数。")
    return lines


def _web_lines(web: dict, recorded: bool = False) -> list[str]:
    """网页服务 / 进程存活观测这一段：只讲观察到的事实，不改任何告警结论。"""
    if not web:
        if recorded:
            return ["", "**网页服务**　当时未记录（这次运行早于网页服务检查）。"]
        return []
    outcome = str(web.get("outcome") or "not_run")
    text = web.get("outcome_text") or ""
    diagnostic = bool(web.get("diagnostic")) or outcome in (
        "crash_observed", "no_crash", "process_alive", "process_exit",
        "process_signaled", "process_unknown")
    label = "进程存活观测" if diagnostic else "网页服务"
    if outcome == "not_run":
        why = _clip(web.get("reason") or "未记录原因", 200)
        return ["", f"**{label}**　未检查：{why}"]
    lines = ["", f"**{label}**　{text}"]
    facts = []
    if web.get("status"):
        facts.append(f"HTTP {web['status']}")
    if web.get("bytes"):
        sampled = int(web["bytes"])
        facts.append(f"采样 {sampled} 字节")
    if web.get("elapsed_ms"):
        facts.append(f"{web['elapsed_ms']} 毫秒")
    if facts:
        lines.append("- " + " · ".join(facts))
    checks = web.get("checks") or []
    resource_lines = [_resource_line(c) for c in checks
                      if str(c.get("outcome") or "").startswith("resource_")]
    resource_lines = [line for line in resource_lines if line]
    if resource_lines:
        lines += resource_lines
    if web.get("bytes") and int(web["bytes"]) >= 16384:
        lines.append("- 采样已到 16 KiB 上限：实际页面可能更大，长度不能直接当页面大小")
    if web.get("connected") is False:
        lines.append("- 连接未建立（请求没有发出）")
    elif web.get("sent") is False:
        lines.append("- 连接已建立，但请求没有发出")
    auth = web.get("auth") or {}
    if auth.get("requested"):
        who = f"（账号 `{auth.get('username')}`）" if auth.get("username") else ""
        lines.append(f"- 登录：{'成功' if auth.get('ok') else '失败'}{who}")
    service = web.get("service") or {}
    if service.get("signal"):
        lines.append(f"- 服务进程收到信号 {service['signal']} 后退出")
    elif service.get("alive_after") is True:
        lines.append("- 观察时服务进程仍在运行")
    elif service.get("exit") is not None:
        lines.append(f"- 服务进程已退出（退出码 {service['exit']}）")
    if web.get("build_verified") is False and web.get("build_note"):
        lines.append("- **构建未核实**：" + _clip(web["build_note"], 120))
    before_layout = web.get("layout_before") or {}
    after_layout = web.get("layout_after") or {}
    if before_layout or after_layout:
        lines += ["", "| 关键路径 | 运行前 | 运行后 | 结论 |", "| --- | --- | --- | --- |"]
        for name in ("var", "dev/null", "etc/nvram.default", "var/etc/nvram.conf"):
            if name in before_layout or name in after_layout:
                was = before_layout.get(name, "未记录")
                now = after_layout.get(name, "未记录")
                verdict = "检查过，未改动" if was == now else "本次改动"
                lines.append(f"| `{name}` | {was} | {now} | {verdict} |")
        lines.append("- 「检查过，未改动」只表示看过、无需改，不代表「修复成功」。")
    for item in (web.get("changes") or [])[:6]:
        lines.append(f"- 环境变更 `{item.get('path')}`：{item.get('from')} → {item.get('to')}"
                     f"（{item.get('source')}）")
    if web.get("log_tail"):
        tail = " ".join(str(web["log_tail"]).split())[:160]
        if tail:
            lines.append(f"- 服务端日志：`{tail}`")
    if diagnostic:
        lines.append("- **这是进程存活观测**：只说明请求之后进程处于什么状态，"
                     "不判断能否利用，也不是漏洞验证。")
    elif resource_lines:
        lines.append("- 这条观察说明服务是否按固件内容提供资源，"
                     "不改变任何告警的裁决。")
    else:
        lines.append("- 这条观察只说明服务当时是否响应，不改变任何告警的裁决。")
    return lines


def build(outdir: str, state: dict | None = None) -> str:
    d = collect(outdir, state)
    run = d.get("run") or {}
    unp = d.get("unp") if isinstance(d.get("unp"), dict) else {}
    if d["empty"] and (unp.get("candidates")
                       or unp.get("status") in ("awaiting_selection", "missing_tools",
                                                "no_output", "unsolvable", "move_failed")
                       or unp.get("reason") in ("unpack_failed", "awaiting_selection",
                                                "missing_tools", "no_output", "move_failed")
                       or (not unp and str(run.get("input_kind") or "") == "image"
                           and str(run.get("status") or "") in ("failed", "partial"))):
        from . import recover
        return recover.diagnosis_markdown(outdir, run, unp)
    if run.get("mode") == "vm-only" and run.get("vm"):
        return "\n".join(["# 固件运行检查", "", f"输入　`{_clip(run.get('input'), 240)}`",
                          *_vm_lines(run["vm"]),
                          *_web_lines(run.get("web") or {}, recorded=True),
                          "", "[本次运行记录](run.json)", ""])
    if d["empty"]:
        run = d.get("run") or {}
        if not run:
            return ("# 体检报告\n\n还没跑过分析（缺 report.json）。"
                    "请先运行 `fwmap auto <固件>`。\n")
        vm = run.get("vm") or {}
        web = run.get("web") or {}
        obs_list = list(run.get("observations") or
                        ([run["observation"]] if run.get("observation") else []))
        vm_done = bool(vm.get("ok") or vm.get("layout"))
        web_done = _web_observed(web)
        obs_done = any(bool(o.get("observation_ok")) for o in obs_list)
        has_obs = vm_done or web_done or obs_done
        attempted = bool(vm or web or obs_list or run.get("stages"))
        if (not has_obs and not attempted
                and str(run.get("status") or "") in ("partial", "failed")):
            return ("# 固件体检报告\n\n这次分析没有产出结果（中途失败）。\n\n"
                    "输出目录里保留了已经做出来的部分；换一台装了 7-Zip / binwalk 的机器"
                    "再试，或者把日志发出来。\n")
        if run.get("host_only"):
            heading = "**静态分析没有产出结果；本次仅生成主机报告，未运行动态观察**"
        elif has_obs:
            heading = "**静态分析没有产出结果，但本次运行观察已完成**"
        else:
            heading = "**静态分析没有产出结果，本次运行观察也未完成**"
        lines = ["# 固件体检报告", "", heading, ""]
        lines += _vm_lines(vm)
        if not run.get("host_only"):
            lines += _web_lines(web, recorded=True)
            lines += _observation_lines(
                obs_list, recorded=True,
                attempted=any(str(s.get("name")) == "log_obs"
                              for s in run.get("stages") or []))
        elif obs_list:
            lines += _observation_lines(obs_list, recorded=True)
        lines += _offline_lines(run)
        if run.get("host_only"):
            lines += ["", "静态分析没有生成 `report.json`；主机报告和离线观察包仍可使用，"
                          "但离线结果不会改变静态线索的结论。"]
        elif has_obs:
            lines += ["", "静态分析没有生成 `report.json`；以上已完成的观察仍然成立，"
                          "但不覆盖静态线索，也不代表固件没有问题。"]
        else:
            lines += ["", "静态分析没有生成 `report.json`；以上是已经尝试、但没有完成的记录，"
                          "不能当成「检查过、没问题」。"]
        return "\n".join(lines) + "\n"

    rep, unp, run = d["rep"], d["unp"], d["run"]
    st, bins = d["stats"], d["bins"]
    model, runtime = d["model"], d["runtime"]
    # 技术详情不在时（只拷了首页文件），序号不能装成能点
    has_detail = os.path.isfile(os.path.join(outdir, "report.html"))
    lines = ["# 固件体检报告", ""]
    demo = str(rep.get("demo_notice") or "").strip()
    if demo:
        # 合成样例必须一眼看出来：这不是真实固件的结论
        lines += [f"> **演示数据**：{demo}", ""]

    image = str((unp or {}).get("image") or "").strip()
    if not image and str(run.get("input_kind") or "") == "dir":
        image = str(run.get("input") or "").strip()
    name = os.path.basename(os.path.normpath(image)) if image else "固件"
    if name.lower() in ("7z", "binwalk", "unsquashfs", "rootfs",
                        "squashfs-root", "固件"):
        for obs in (run.get("observations")
                    or ([run["observation"]] if run.get("observation") else [])):
            if obs.get("model"):
                name = str(obs["model"])
                break
        if name.lower() in ("7z", "binwalk", "unsquashfs", "rootfs",
                            "squashfs-root", "固件"):
            export = _load(os.path.join(outdir, "offline", "export.json"))
            model_name = str(
                ((export or {}).get("target") or {}).get("model") or "")
            if model_name:
                name = model_name
    status = str(run.get("status") or "")
    status_txt = {"completed": "已完成", "partial": "部分完成",
                  "failed": "未完成"}.get(status, "")
    lines += [f"**{name} · 本次体检{status_txt or '状态未记录'}**", ""]

    recovered = run.get("recovered") or {}
    if recovered:
        cand = run.get("candidate") or recovered.get("candidate") or {}
        src = recovered.get("source_image") or os.path.basename(
            str(run.get("source_image") or ""))
        rec_sha = str(recovered.get("source_image_sha256") or "")
        parent_run = str(recovered.get("parent_run_id")
                         or run.get("parent_run_id") or "当时未记录")
        ident = recovered.get("candidate_rootfs")
        if ident is None:
            ident = bool(cand.get("rootfs"))
        ident_txt = ("已识别为根文件系统" if ident
                     else "未识别为根文件系统（按用户选择的目录继续）")
        lines += ["## 恢复来源", "",
                  f"- 父归档运行号：`{parent_run}`",
                  f"- 原镜像：`{src or '当时未记录'}`",
                  f"- 原镜像 SHA-256：`{rec_sha or '当时未记录'}`",
                  f"- 使用的候选：**{cand.get('id', '当时未记录')}**"
                  f"（`{cand.get('relpath') or '当时未记录'}`，"
                  f"{cand.get('file_count', '?')} 个文件）",
                  f"- 目录识别：{ident_txt}",
                  "- 本次主机分析基于从候选目录复制出的 `rootfs/`；"
                  "父归档和原镜像未被修改。", ""]

    t = rep.get("time") or time.strftime("%Y-%m-%d %H:%M")
    elapsed = st.get("elapsed")
    timing_view = timing.view(run, rep)
    lines.append(f"- 分析开始：{t}"
                 + (f"；{timing.ANALYSIS_NAME}：{elapsed} 秒" if elapsed else ""))
    if timing_view["host_seconds"] is not None:
        lines.append(f"- {timing.HOST_NAME}：{timing_view['host_display']}"
                     "（同次任务起止时间差，不含事后导入和独立复核）")
    eps = sum(int(b.get("endpoints") or 0) for b in bins)
    scope = f"{len(bins)} 个程序" + (f"、{eps} 个网页入口" if eps else "")
    scope += "；静态分析 + 组件识别"
    sources = runtime.get("sources") or []
    if runtime["kind"] == "observed" and "offline" in sources:
        scope += "，含离线运行观察"
    elif runtime["kind"] == "observed" and "dyn" not in sources:
        scope += "，含运行时观察"
    else:
        scope += {
            "observed": " + 动态检查",
            "not_run": "，未含动态检查",
            "failed": "，动态检查未完成",
            "requested": "，动态检查结果未记录",
        }.get(runtime["kind"], "")
    lines.append(f"- 检查范围：{scope}")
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

    if model.get("degraded"):
        lines += ["", f"> **模型降级**：配置的是 {model.get('configured')}，"
                      f"本次实际加载 {model.get('name')}。"
                      "下面凡是由模型读代码得出的结论（包括「已排除」），"
                      "强度都按实际加载的这个模型看。"]

    # ---- 摘要：先说这台设备有什么问题，再说边界
    if status in ("partial", "failed"):
        lines += ["", _partial_line(run)]
    lines.append("")
    n_kept, n_j, n_un = d["kept_n"], d["judged_n"], d["unreviewed"]
    f = d["findings"]
    if f["groups"]:
        lead = "；".join(f"{g['n']} 条{g['where']}（{g['missing']}）"
                        for g in f["groups"])
        lines.append(f"**结论**　静态分析在 {len(f['fns'])} 个函数里发现 "
                     f"{f['confirmed']} 条外部输入直达危险调用的路径：{lead}。"
                     "这是读代码得出的判断，不是运行结果。")
        lines += ["", "**建议**　先限制管理界面的访问来源（只在内网开放），"
                      "再考虑升级固件。要确认能不能真的被利用，需要动态验证或人工审计。"]
    elif f["unevidenced"]:
        lines.append(f"**结论**　模型给了 {f['unevidenced']} 条判词，但都没有留下依据语句，"
                     "无法复核，报告不据此下结论。")
    elif d["judged_n"]:
        vc = d.get("verdict_counts") or {}
        bits = []
        if vc.get("suspected"):
            bits.append(f"{vc['suspected']} 条疑似")
        if vc.get("refuted"):
            bits.append(f"{vc['refuted']} 条已排除")
        if vc.get("unfinished"):
            bits.append(f"{vc['unfinished']} 条未完成")
        lines.append("**结论**　逐项裁决：" + "、".join(bits or ["没有可下的结论"])
                     + "；没有判出「缺陷成立」。这些结论依赖模型读代码，"
                       "本次没有动态验证。")
    elif model["kind"] == "off":
        lines.append(f"**结论**　本次没有开启模型复核，只做了静态筛查："
                     f"保留 {_phrase(n_kept)}线索，都没有判词，"
                     "报告不给出「有没有问题」的结论。")
    elif n_kept == 0:
        lines.append("**结论**　本次范围内没有检出静态线索；这不等于固件没有问题。")
    else:
        lines.append("**结论**　本次没有拿到可用的模型判词，"
                     f"保留的 {_phrase(n_kept)}线索都只有静态记录，"
                     "报告不给出「有没有问题」的结论。")

    vc = d.get("verdict_counts") or {}
    vn = sum(vc.values()) if vc else 0
    if vn:
        bits = []
        for k, label in (("vulnerable", "成立"), ("suspected", "疑似"),
                         ("refuted", "已排除"), ("unfinished", "未完成")):
            if vc.get(k):
                bits.append(f"{vc[k]} 条{label}")
        counts = (f"本次共 {_num(d['candidates'])}候选、静态保留 {_phrase(n_kept)}；"
                  f"逐项裁决 {vn} 条：" + "、".join(bits))
        if os.path.isfile(os.path.join(outdir, "verdicts.html")):
            counts += "（[明细](verdicts.html)）"
        if n_un:
            counts += f"；其余 {n_un} 条没有判词"
    else:
        counts = (f"本次共 {_num(d['candidates'])}候选、静态保留 {_phrase(n_kept)}；"
                  f"模型复核 {n_j} 条")
        if n_un:
            counts += f"，其余 {n_un} 条本轮没复核"
    lines += ["", counts + "。"]
    if d.get("independent"):
        ic = {}
        for v in d["independent"]:
            ic[v.get("status")] = ic.get(v.get("status"), 0) + 1
        bits = []
        for k, label in (("vulnerable", "成立"), ("suspected", "疑似"),
                         ("refuted", "已排除"), ("unfinished", "未完成")):
            if ic.get(k):
                bits.append(f"{ic[k]} 条{label}")
        lines += ["", f"**独立安全检查**　{len(d['independent'])} 条由规则按登记的要求"
                      f"直接生成（不依赖模型）：" + "、".join(bits)
                      + "。点编号可打开材料。" ]
    p = f["pending"]
    if p["n"]:
        bits = []
        if p["ci"]:
            bits.append(f"{p['ci']} 条命令注入")
        if p["bof"]:
            bits.append(f"{p['bof']} 条缓冲区溢出")
        cfg = (f"；其中 {p['ci_config']} 条来自设备配置 nvram"
               if p["ci_config"] else "")
        lines += ["", f"**还没看的**　其余 {p['n']} 条没复核（{'、'.join(bits)}{cfg}）。"
                      "没看 ≠ 没问题。"]

    lines += ["", f"**本次观察到什么**　{runtime['detail']}"]

    supported = d.get("supported") or []
    total_v = len(d.get("verdicts") or [])
    if supported:
        strong = [v for v in supported if (v.get("support") or {}).get("log")]
        weak = [v for v in supported if not (v.get("support") or {}).get("log")]
        rest = total_v - len(supported)

        def _ids(items):
            names = "、".join(f"{v.get('id')}（{v.get('claim')}）" for v in items[:6])
            return names + (f" 等 {len(items)} 条" if len(items) > 6 else "")

        parts = []
        if strong:
            unverified = not all((v.get("support") or {}).get("verified")
                                 for v in strong)
            parts.append(f"{_ids(strong)} 的结论依据本次运行采集的材料"
                         f"（含同构建的正常操作日志"
                         f"{'；来源未核对' if unverified else ''}）")
        if weak:
            unverified = not all((v.get("support") or {}).get("verified")
                                 for v in weak)
            parts.append(f"{_ids(weak)} 用到了本次运行采集的代码摘录"
                         f"（没有运行日志{'；来源未核对' if unverified else ''}），"
                         "结论仍按缺口写")
        text = "；".join(parts) + "。"
        if rest:
            text += f"其余 {rest} 条没有材料支持。"
        lines += ["", f"**支持的告警**　{text}"]
    elif runtime["kind"] == "observed":
        lines += ["", "**支持的告警**　没有逐项结论用到这次观察：本次没有材料绑定到"
                      "这些请求，观察只说明服务当时的状态，不提升任何告警的结论。"]
    else:
        lines += ["", "**支持的告警**　没有逐项结论用到运行时材料：本次没有取得观察，"
                      "也无从支持。"]

    lines += _vm_lines(d.get("vm_obs") or {})

    run_now = d.get("run") or {}
    if not run_now.get("host_only"):
        lines += _web_lines(d.get("web_obs") or {}, recorded=bool(run_now))
        lines += _observation_lines(
            d.get("observations") or [], recorded=bool(run_now),
            attempted=any(str(s.get("name")) == "log_obs"
                          for s in run_now.get("stages") or []))
    elif d.get("observations"):
        lines += _observation_lines(d.get("observations") or [], recorded=True)
    lines += _offline_lines(run_now)

    lines += ["", "**你可以做什么**　可以保存这份报告，本次体检到这里就完成了。"
                  "需要进一步判断时，把报告和技术详情一起交给设备维护方。"]
    links = []
    if n_j:
        links.append(f"[{n_j} 条带代码依据的线索](#{_slug(_sec_judged(n_j))})")
    if d["pending"]:
        links.append(f"[其余 {len(d['pending'])} 条静态线索](#{_slug(_sec_pending(len(d['pending'])))})")
    if links:
        lines.append("")
        lines.append("想深入时再看：" + " · ".join(links) + "。")

    if d["comps"]:
        comps = d["comps"].get("components") or []
        if comps:
            versions = sum(1 for c in comps if c.get("status") == "confirmed")
            matched = sum(1 for m in (d["comps"].get("advisories") or {}).values()
                          if m.get("status") == "matched")
            if matched:
                txt = (f"识别到 {len(comps)} 个组件，其中 {matched} 个与公告适用条件匹配；"
                       "版本落在公告区间内不等于漏洞可利用。")
            elif versions == 0:
                txt = (f"识别到 {len(comps)} 个组件名称，版本未知；"
                       "现有信息不足以判断相关公告是否适用于这份固件。")
            else:
                txt = (f"识别到 {len(comps)} 个组件，其中 {versions} 个有可靠版本；"
                       "公告是否适用见下文。")
            lines += ["", f"**组件信息**　{txt}"]

    # ---- 一、检查了什么
    lines += ["", "## 一、检查了什么", ""]
    lines.append(_rootfs_line(str(rep.get("rootfs") or ""), outdir))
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

    # ---- 二、带代码依据的线索
    lines += ["", f"## {_sec_judged(d['judged_n'])}", ""]
    if not d["rows"]:
        if model["kind"] == "off":
            lines.append("- 本轮没有开启模型复核，这一节为空（不是「检查过、没问题」）。")
        elif model["kind"] == "no_result":
            lines.append(f"- 本轮开启了复核，但没有拿到判词：{model['detail']}")
        else:
            lines.append("- 本轮没有产生模型判词。")
    else:
        if d["with_ev"] == d["judged_n"]:
            if has_detail:
                lines.append("点序号能跳到技术详情里的同一条记录；"
                             "从「依据语句」往下读，就是复核的起点：")
            else:
                lines.append("从「依据语句」往下读，就是复核的起点：")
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
            num = f"[{rid}](report.html#agent-{rid})" if has_detail else str(rid)
            lines.append(f"| {num} | {fn} | "
                         f"`{kind}` → `{c.get('sink')}` | "
                         f"**{verdict}**：{ev_txt} |")
        lines.append("")
        if not has_detail:
            lines.append("> 这次归档没有保留技术详情文件（`report.html`），"
                         "序号不能跳转；依据语句仍在上表里。")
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

    if d["independent"]:
        lines += _indep_lines(d["independent"])

    # ---- 三、其余静态线索
    lines += ["", f"## {_sec_pending(len(d['pending']))}", ""]
    if not d["pending"]:
        if d["kept_n"] == 0:
            lines.append("- 本次范围内没有检出静态线索（0 条）。")
            lines.append("- 这只说明这套规则在这个范围里没报，不等于固件没有问题。")
        elif d["judged_n"]:
            lines.append("- 保留的线索都有模型判词。")
            if model["kind"] == "off":
                lines.append("- 但本次没有开启模型复核，这一节为空不代表已排除。")
        else:
            lines.append("- 本次没有产生需要列出的静态线索。")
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

    # ---- 五、想进一步调查时（写给要动手的人）
    lines += ["", "## 五、想进一步调查时", ""]
    lines.append("下面这段是给要动手的人看的；只想结束这次体检的话，看到这里就够了。")
    lines.append("")
    steps = []
    if d["judged_n"]:
        steps.append(f"**核对模型指出的 {d['judged_n']} 条**：按「依据语句」在技术详情里"
                     "找到同一条记录，从那一行往下读，确认外部输入真的能到危险调用。")
    if d["pending"]:
        biggest = max(d["by_cat"].items(), key=lambda kv: len(kv[1]))[0] if d["by_cat"] else ""
        steps.append(f"**看没有判词的 {len(d['pending'])} 条**：按类型挑"
                     + (f"，{biggest}这一类最多" if biggest else "")
                     + "；它们只有规则结论，需要自己翻代码。")
    steps.append("**这些判词不是已确认漏洞**：内部值 `CONFIRMED` 只表示"
                 "规则当时放行，仍需人工核对或动态验证。")
    steps.append("**想跑起来验证**：动态验证需要 Linux + qemu，"
                 "在工作目录用 `fwmap triage <rootfs> --dyn` 单独跑；"
                 "报告里会标「未验证」而不是「没有漏洞」。")
    for i, s in enumerate(steps, 1):
        lines.append(f"{i}. {s}")

    # ---- 六、这次没有覆盖的部分
    lines += ["", "## 六、这次没有覆盖的部分", ""]
    lines.append(f"- **运行时检查**：{runtime['short']}（详细说明见开头）。")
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
            m_txt = (f"{matched} 个组件与公告适用条件匹配" if matched
                     else "没有组件与公告适用条件匹配")
            lines.append(f"- **公告**：本地有 {ad['count']} 条结构化公告记录，"
                         f"本轮{m_txt}；匹配只说明版本落在公告区间内，不等于漏洞可利用。")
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
    if has_detail:
        lines.append("- 完整技术报告：[report.html](report.html)")
    else:
        lines.append("- 完整技术报告：本次归档没有保留（`report.html` 缺失）")
    lines.append("- 机器可读结果：[report.json](report.json)")
    if unp:
        lines.append("- 解包过程证据：[unpack.json](unpack.json)")
    lines.append("")
    lines.append("> 一句话：每条判词都能指回一句真实代码；"
                 "「未复核」和「未运行」都是真没做，不是没问题。")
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
            txt = line[3:]
            out.append(f'<h2 id="{_slug(txt)}">{_inline(txt, _html)}</h2>')
        elif line.startswith("### "):
            txt = line[4:]
            out.append(f'<h3 id="{_slug(txt)}">{_inline(txt, _html)}</h3>')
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
