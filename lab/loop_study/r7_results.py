"""Score held cases without giving the model the answer key. Build a portable report."""
import argparse
import collections
import csv
import hashlib
import html
import json
import statistics
from pathlib import Path
from .r7_data import ROOT, SEED, load, save, digest, verify, cases
from .r7_eval import bank, sets_of
from .score import score_run

EVAL = ROOT / "evaluation"
REPORT = ROOT / "report"
COND = ("B", "R7")
SETS = [("new24", "select", "新题选读"), ("old16", "direct", "旧题直给"),
        ("old16", "select", "旧题选读")]
TIME_TYPES = ("same_hour", "cross_hour", "cross_date", "at_start", "at_end")


def require_same_prompt(shas):
    """同题在不同条件下必须使用同一提示摘要；不同则拒绝混用（任务书 7.1）。"""
    if not shas or len(set(shas)) != 1:
        raise ValueError("同题提示摘要不同，拒绝混用：" + repr(shas))
    return shas[0]


def collect(root=ROOT, experiment="R7"):
    if experiment == "R10":
        from . import r10_data
        r10_data.verify()
    elif experiment == "R9":
        from . import r9_data
        r9_data.verify()
    elif experiment == "R8":
        from . import r8_data
        r8_data.verify()
    else:
        verify()
    keys = {**load(root / "keys.json"), **cases.load_offline("old16")["keys"]}
    items = []
    for c, m in bank(root, experiment):
        pair = []
        if experiment == "R10":
            names = ["R9", "R10"]
        elif experiment == "R8" and c["dataset"] == "new24":
            names = ["B", "R8", "R7"]
        else:
            names = ["B", experiment]
        for name in names:
            a = root / "evaluation" / name
            t = load(a / "runs" / f"{c['case_id']}-{m}.json")
            assert (t["condition"], t["case_id"], t["mode"]) == (name, c["case_id"], m)
            assert t["completed"] and t["model"]["adapter_weight_sha256"] == \
                load(a / "manifest.json")["model_sha"]
            assert t["steps"] <= 10 and len(t["reads"]) <= 3
            assert all(e["new_tokens"] <= 160 for e in t["events"])
            assert set(t["visible"]) <= c["records"].keys()
            k = keys[c["case_id"]]
            packet = dict(question=c["question"], records=c["records"],
                          record_order=c["record_order"],
                          visible=sorted(t["visible"]),
                          answer=t["final"], expected=k["expected"],
                          sets=k["sufficient_evidence_sets"])
            aid = hashlib.sha256(json.dumps(packet, ensure_ascii=False,
                                            sort_keys=True).encode()).hexdigest()[:12]
            pair.append(dict(case=c, mode=m, key=k, rec=t, aid=aid, packet=packet))
        assert len({t["rec"]["prompt_sha256"] for t in pair}) == 1
        require_same_prompt([t["rec"]["prompt_sha256"] for t in pair])
        items.append(pair)
    assert len(items) == (80 if experiment == "R10" else 56)
    return items


def blind(items, folder=EVAL):
    packets = {}
    for pair in items:
        for i in pair:
            p = i["packet"]
            if p["answer"].get("reason"):
                assert packets.setdefault(i["aid"], p) == p
    export = items[0][0]["rec"]["experiment"] == "R10"
    if export:
        import random
        names = list(packets)
        random.Random(101226).shuffle(names)
        save(folder / "blind.json", {k: packets[k] for k in names})
    else:
        save(folder / "blind.json", dict(sorted(packets.items())))
    print("Unique anonymous reasons", len(packets))


def grade(items, folder=EVAL, experiment=None):
    ratings = load(folder / "ratings.json")
    if ratings["blind_sha"] != digest(folder / "blind.json"):
        raise ValueError("Changed packet")
    packets = load(folder / "blind.json")
    assert set(ratings["grades"]) == set(packets)
    if experiment is None:
        experiment = items[0][0]["rec"]["experiment"]
    for pair in items:
        for i in pair:
            r = i["rec"]
            reason_grade = None
            if i["packet"]["answer"].get("reason"):
                assert packets[i["aid"]] == i["packet"]
                reason_grade = ratings["grades"][i["aid"]]
                assert reason_grade in (0, 1, 2)
            s = score_run(r, i["case"], i["key"], reason_score=reason_grade,
                          require_strict_json=True)
            s["complete"] = not s["missing_read"]
            s["stage"] = ("格式失败" if not s["strict_json_ok"] else
                          "未读齐" if not s["complete"] else
                          "判断错误" if not s["claim_ok"] else
                          "引用不匹配" if not s["citation_ok"] else
                          "理由不足" if not s["joint_pass_strict"] else "通过")
            s["rating_id"] = i["aid"]
            s["rating_note"] = ratings.get("notes", {}).get(i["aid"], "")
            s["experiment"] = r.get("experiment")
            s["category"] = i["case"]["category"]
            s["prompt_sha256"] = r["prompt_sha256"]
            if experiment == "R10":
                d = decisions(i)
                s.update(d)
                s["cite_all"] = set(s["citations"]) == \
                    set(i["key"]["sufficient_evidence_sets"][0])
                s["explain_all"] = s["reason_score"] == 2
                s["history_ids"] = list(i["key"].get("history_ids") or [])
                s["history_misuse"] = bool(
                    set(s["citations"]) & set(s["history_ids"]))
                s["vram_peak_gib"] = r["vram"]["torch_max_allocated_gb"]
                if i["case"]["category"] == "time":
                    s["time_type"] = i["key"]["time_type"]
                    s["time_start"] = i["key"]["time_start"]
                    s["time_end"] = i["key"]["time_end"]
                    s["time_actual"] = i["key"]["time_actual"]
            elif experiment == "R9" and r.get("dataset") == "new24":
                s.update(decisions(i))
            i["score"] = s


def decisions(item):
    r = item["rec"]
    need = set(item["key"]["sufficient_evidence_sets"][0])
    attempts = [e.get("requested") for e in r["events"]
                if e.get("kind") in ("read", "read_invalid", "read_duplicate",
                                     "read_over_budget")]
    if len(attempts) != r["read_attempts"]:
        raise ValueError("Incomplete read trace " + r["case_id"])
    first = next((j for j in range(1, len(attempts) + 1)
                  if need <= set(attempts[:j])), None)
    return dict(category=item["case"]["category"], attempted_ids=attempts,
                covered_at=first, first_two_complete=first in (1, 2),
                submitted_after_two=first == 2 and len(attempts) == 2
                and r["termination"] == "submitted",
                extra_after_complete=first is not None and len(attempts) > first,
                early_stop=first is None and len(attempts) < 3
                and r["termination"].startswith("submitted"))


def diagnostics(rows):
    current = [r for r in rows if r["category"] == "current"]
    triple = [r for r in rows if r["category"] == "three"]
    two = [r for r in rows if r["first_two_complete"]]
    return dict(current_first_two=sum(r["first_two_complete"] for r in current),
                current_n=len(current), complete_in_two=len(two),
                stop_at_two=sum(r["submitted_after_two"] for r in two),
                triple_complete=sum(r["complete"] for r in triple),
                triple_n=len(triple),
                premature_triple=sum(r["early_stop"] for r in triple),
                extra_citation=sum(bool(r["extra"]) for r in rows),
                continued_after_complete=sum(r["extra_after_complete"] for r in rows))


def metric(rows):
    groups = collections.defaultdict(list)
    for s in rows:
        groups[s["group_id"]].append(bool(s["joint_pass_strict"]))
    assert all(len(xs) == 2 for xs in groups.values())
    counts = {k: sum(bool(r[k]) for r in rows) for k in
              ("complete", "claim_ok", "citation_ok", "strict_structure_pass",
               "structure_pass", "joint_pass_strict", "strict_json_ok")}
    return dict(**counts, n=len(rows),
                groups=sum(all(g) for g in groups.values()),
                zero=sum(r["reason_score"] == 0 for r in rows),
                stages=dict(collections.Counter(s["stage"] for s in rows)),
                median_s=round(statistics.median(s["total_latency_s"] for s in rows), 3))


def r10_categories(items):
    out = {}
    for category in ("three", "time", "current"):
        pairs = [p for p in items if p[0]["case"]["dataset"] == "new48"
                 and p[0]["case"]["category"] == category]
        names = [pairs[0][0]["rec"]["condition"], pairs[0][1]["rec"]["condition"]]
        out[category] = {name: metric([p[j]["score"] for p in pairs])
                         for j, name in enumerate(names)}
    return out


def r10_checks(metrics, categories, gate):
    """预登记门槛：全部满足才进入候选复核（任务书 6）。"""
    new = metrics["new48-select"]
    b, c = new["R9"], new["R10"]

    def delta(cat):
        return categories[cat]["R10"]["joint_pass_strict"] - \
            categories[cat]["R9"]["joint_pass_strict"]

    checks = dict(
        new_pass=c["joint_pass_strict"] - b["joint_pass_strict"] >= gate["new_net"],
        three_pass=delta("three") >= gate["three_net"],
        time_pass=delta("time") >= gate["time_net"],
        current_pass=delta("current") >= gate["current_net"],
        group_pass=c["groups"] - b["groups"] >= gate["groups_net"],
        zero_not_higher=c["zero"] <= b["zero"],
        json_fail_not_higher=(c["n"] - c["strict_json_ok"]) <=
        (b["n"] - b["strict_json_ok"]),
        old_not_lower=all(
            metrics[t]["R10"]["strict_structure_pass"] >=
            metrics[t]["R9"]["strict_structure_pass"]
            for t in ("old16-direct", "old16-select")))
    return checks


def r10_cross(items):
    rows = {(p[0]["case"]["case_id"], p[0]["mode"]): p for p in items
            if p[0]["case"]["dataset"] == "new48"}
    cross = collections.Counter()
    by_id = {}
    for (cid, mode), pair in rows.items():
        assert mode == "select"
        b = bool(pair[0]["score"]["joint_pass_strict"])
        c = bool(pair[1]["score"]["joint_pass_strict"])
        by_id[cid] = (b, c)
        cross["both" if b and c else "only_r9" if b else
              "only_r10" if c else "neither"] += 1
    groups = collections.defaultdict(lambda: [True, True])
    for cid, (b, c) in by_id.items():
        gid = cid.rsplit("-", 1)[0]
        groups[gid][0] &= b
        groups[gid][1] &= c
    return dict(n=len(by_id), both=cross["both"], only_r9=cross["only_r9"],
                only_r10=cross["only_r10"], neither=cross["neither"],
                net=cross["only_r10"] - cross["only_r9"],
                groups_both=sum(1 for g in groups.values() if all(g)),
                groups_only_r9=sum(1 for g in groups.values() if g[0] and not g[1]),
                groups_only_r10=sum(1 for g in groups.values() if g[1] and not g[0]),
                groups_neither=sum(1 for g in groups.values() if not any(g)))


def r10_diagnostics(items):
    rows = [i for p in items for i in p if i["case"]["dataset"] == "new48"]
    names = ["R9", "R10"]
    out = {}
    for name in names:
        rr = [i for i in rows if i["rec"]["condition"] == name]
        three = [i["score"] for i in rr if i["case"]["category"] == "three"]
        time_ = [i["score"] for i in rr if i["case"]["category"] == "time"]
        current = [i["score"] for i in rr if i["case"]["category"] == "current"]
        all_s = [i["score"] for i in rr]
        by_type = {}
        for t in TIME_TYPES:
            tt = [s for s in time_ if s["time_type"] == t]
            by_type[t] = dict(n=len(tt), claim_ok=sum(bool(s["claim_ok"]) for s in tt),
                              joint=sum(bool(s["joint_pass_strict"]) for s in tt))
        misjudged = [dict(case_id=s["case_id"], time_type=s["time_type"],
                          start=s["time_start"], end=s["time_end"],
                          actual=s["time_actual"], claim=s["claim"],
                          expected=s["expected"])
                     for s in time_ if not s["claim_ok"]]
        out[name] = dict(
            three=dict(n=len(three),
                       read_all=sum(bool(s["complete"]) for s in three),
                       cite_all=sum(bool(s["cite_all"]) for s in three),
                       explain_all=sum(bool(s["explain_all"]) for s in three),
                       strict=sum(bool(s["joint_pass_strict"]) for s in three),
                       complete_but_missing_cite=sum(
                           bool(s["complete"]) and not s["cite_all"] for s in three),
                       cited_but_missing_explain=sum(
                           bool(s["cite_all"]) and not s["explain_all"] for s in three)),
            time=dict(n=len(time_),
                      claim_ok=sum(bool(s["claim_ok"]) for s in time_),
                      strict=sum(bool(s["joint_pass_strict"]) for s in time_),
                      by_type=by_type, misjudged=misjudged),
            current=dict(n=len(current),
                         first_two_complete=sum(
                             bool(s["first_two_complete"]) for s in current),
                         submitted_after_two=sum(
                             bool(s["submitted_after_two"]) for s in current),
                         history_misuse=sum(bool(s["history_misuse"])
                                            for s in current),
                         extra_citation=sum(bool(s["extra"]) for s in current)),
            format=dict(strict_json_fail=sum(not s["strict_json_ok"] for s in all_s),
                        unscored=sum(s["reason_score"] is None for s in all_s),
                        zero=sum(s["reason_score"] == 0 for s in all_s),
                        extra_citations=sum(bool(s["extra"]) for s in all_s),
                        median_s=round(statistics.median(
                            s["total_latency_s"] for s in all_s), 3),
                        peak_vram=max(i["rec"]["vram"]["torch_max_allocated_gb"]
                                      for i in rr)))
    return out


def r10_regressions(items):
    rows = {(p[0]["case"]["case_id"], p[0]["mode"]): p for p in items
            if p[0]["case"]["dataset"] == "new48"}
    regress, improve = [], []
    for (cid, mode), pair in sorted(rows.items()):
        b = bool(pair[0]["score"]["joint_pass_strict"])
        c = bool(pair[1]["score"]["joint_pass_strict"])
        if b and not c:
            regress.append(dict(case_id=cid, mode=mode,
                                category=pair[0]["case"]["category"]))
        elif c and not b:
            improve.append(dict(case_id=cid, mode=mode,
                                category=pair[0]["case"]["category"]))
    return dict(regressions=regress, improvements=improve)


def summarize(items, root=ROOT):
    experiment = items[0][0]["rec"]["experiment"]
    candidate = items[0][1]["rec"]["condition"]
    sets = sets_of(experiment)
    metrics = {}
    for dataset, mode, _ in sets:
        pairs = [p for p in items if p[0]["case"]["dataset"] == dataset
                 and p[0]["mode"] == mode]
        metrics[dataset + "-" + mode] = {
            n: metric([p[j]["score"] for p in pairs])
            for j, n in enumerate(row["rec"]["condition"] for row in pairs[0])}
    review = "Single AI rubric review, identical packets share grade."
    try:
        review = load(root / "evaluation" / "ratings.json").get("reviewer", review)
    except (FileNotFoundError, KeyError):
        pass
    result = dict(metrics=metrics, review=review,
                  py_peak_gib={name: max(i["rec"]["vram"]["torch_max_allocated_gb"]
                                         for p in items for i in p
                                         if i["rec"]["condition"] == name)
                               for name in metrics[sets[0][0] + "-" + sets[0][1]]})
    if experiment == "R10":
        categories = r10_categories(items)
        gate = load(root / "freeze.json")["gate"]
        checks = r10_checks(metrics, categories, gate)
        result.update(categories=categories, checks=checks,
                      eligible=all(checks.values()),
                      cross=r10_cross(items),
                      diagnostics=r10_diagnostics(items),
                      **r10_regressions(items))
    else:
        new = metrics["new24-select"]
        b, c = new["B"], new[candidate]
        criteria = load(root / "freeze.json")["gate"]
        checks = dict(
            new_pass=c["joint_pass_strict"] - b["joint_pass_strict"] >= criteria["new_net"],
            group_pass=c["groups"] - b["groups"] >= criteria["groups_net"],
            zero_not_higher=c["zero"] <= b["zero"],
            old_not_lower=all(m[candidate]["structure_pass"] >= m["B"]["structure_pass"]
                              for k, m in metrics.items() if k.startswith("old16")))
        result.update(checks=checks, eligible=all(checks.values()))
        if candidate == "R9":
            result["reading"] = {
                name: diagnostics([i["score"] for pair in items for i in pair
                                   if i["case"]["dataset"] == "new24"
                                   and i["rec"]["condition"] == name])
                for name in new}
    return result


def esc(x):
    return html.escape(str(x))


def ids(xs):
    return "、".join(xs) or "无"


def detail(i):
    r, s = i["rec"], i["score"]
    f = r["final"]
    reasons = []
    for k, label in (("missing_read", "漏读"), ("read_but_uncited", "可见未引"),
                     ("extra", "多引"), ("ungrounded", "引用不可见")):
        if s[k]:
            reasons.append(label + " " + ids(s[k]))
    trace = "".join("<li>" + esc(e["raw"]) + "</li>" for e in r["events"])
    seq = " → ".join(r["reads"]) if r["mode"] == "select" else "直给全部材料"
    cites = "".join(f'<a href="#{esc(r["case_id"])}-{r["mode"]}-{esc(cid)}">{esc(cid)}</a> '
                    for cid in s["citations"])
    return f"""<section><b>{esc(r['condition'])} · {esc(s['stage'])}</b>
    <p>读取顺序　{esc(seq)}</p><p>结论　{esc(f.get('claim','未提交'))}</p>
    <p>引用　{cites or '无'}</p><p>{esc(f.get('reason','无有效理由'))}</p>
    <p class="meta">理由 {s['reason_score'] if s['reason_score'] is not None else '未评'}　·　{r['total_latency_s']:.1f} 秒　·　{esc(r['termination'])}</p>
    <p>{esc(' / '.join(reasons))}</p><p>{esc(s['rating_note'])}</p>
    <details><summary>展开生成记录</summary><ol>{trace}</ol></details></section>"""


def _style(head):
    return head


def page(items, result):
    candidate = items[0][1]["rec"]["condition"]
    title_cn = {"R7": "第七轮", "R8": "第八轮", "R9": "第九轮"}[candidate]
    legend = ("B 是第五轮基线，R8 与 R7 分别从 B 继续微调。采用判定和筛选按钮只比较 B 与 R8，R7 仅在新题提供参考。"
              if candidate == "R8" else
              f"B 使用第五轮适配器，{candidate} 继续训练其中最后八层的 LoRA。")
    decision = "达到实验候选门槛，保留供复核" if result["eligible"] else \
        "未达到实验候选门槛，保留第五轮模型"
    body = []
    for data, mode, title in SETS:
        for name, m in result["metrics"][data + "-" + mode].items():
            cells = [title, name, m["n"], m["complete"], m["claim_ok"],
                     m["citation_ok"], m["joint_pass_strict"], m["groups"],
                     m["zero"], m["n"] - m["strict_json_ok"], m["median_s"]]
            body.append("<tr>" + "".join("<td>" + esc(v) + "</td>" for v in cells) + "</tr>")
    panels = []
    for p in items:
        i = p[0]
        c = i["case"]
        record_rows = []
        for k, v in c["records"].items():
            text = v.get("text") or json.dumps(v, ensure_ascii=False)
            who = "、".join(t["rec"]["condition"] for t in p if k in t["rec"]["visible"])
            record_rows.append(
                f'<li id="{c["case_id"]}-{i["mode"]}-{k}"><b>{k}　{esc(v.get("type", ""))}</b>　'
                f'{esc(text)} <small>可见　{esc(who or "均未读")}</small></li>')
        v = [bool(t["score"]["joint_pass_strict"]) for t in p[:2]]
        cat = ("均通过" if all(v) else f"仅 {candidate} 通过" if v[1] else
               "仅 B 通过" if v[0] else "均未通过")
        label = "选读" if i["mode"] == "select" else "直给"
        allowed = " 或 ".join(map(ids, i["key"]["sufficient_evidence_sets"]))
        panels.append(
            f"""<details class="pair" data-tag="{cat}"><summary><b>{esc(c['case_id'])} · {label}</b>　{cat}　{esc(c['question'])}</summary>
        <p>参考结论　{esc(i['key']['expected'])}　　充分证据　{esc(allowed)}</p>
        <div>{detail(i)}{detail(p[1])}</div>{detail(p[2]) if len(p) > 2 else ""}
        <h3>材料原文</h3><ul>{''.join(record_rows)}</ul></details>""")
    head = """<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>fwmap · """ + title_cn + """归档复核</title>
    <style>body{margin:0 auto;padding:3vw;max-width:1170px;background:#f5f7fa;color:#1d3048;font:16px/1.65 "Microsoft YaHei",sans-serif}
    h1{font-size:clamp(22px,3vw,36px);margin:10px 0}h2{margin:28px 0 10px}b,h3{color:#075e61}
    table{border-collapse:collapse;width:100%;white-space:nowrap;background:white}th{background:#16364f;color:white}th,td{padding:10px;text-align:right}tr:nth-child(even){background:#e6f1ef}article{overflow:auto}
    summary,button{cursor:pointer}button{border:1px solid #aac2c9;background:white;padding:8px 14px;border-radius:8px;margin:3px}button.on{background:#075e61;color:white}
    .pair{padding:15px 20px;margin:12px 0;background:white;border:1px solid #d7e2e9;border-radius:9px}section{padding:18px;background:#f4f7fa;min-width:0;overflow-wrap:anywhere}
    small,.meta{color:#526a80}small{display:block}li{margin:9px 0}li:target{background:#ffebad}a{color:#066e78}div{display:grid;gap:14px;grid-template-columns:1fr 1fr}
    @media(max-width:700px){div{grid-template-columns:1fr}}</style><body>
    <b>FWMAP　 /　 """ + candidate + """　 /　 离线复核实验</b><h1>""" + decision + """</h1>
    <p>""" + legend + """各条件均使用相同的三次读取预算和 160 token 单次生成上限。</p>
    <article><table><thead><tr>""" + "".join(
        "<th>" + x + "</th>" for x in
        ["题集", "条件", "题数", "读齐", "结论对", "引用对", "严格通过", "整组",
         "理由0分", "格式失败", "中位秒"]) + """</tr></thead><tbody>"""
    reading = ""
    if "reading" in result:
        reading = "<h2>新题的选读过程</h2><article><table><thead><tr>" + "".join(
            "<th>" + label + "</th>" for label in
            ("条件", "当前双凭据前两读齐", "两读齐即提交", "三条件读齐",
             "三条件过早提交", "读齐后继续读", "引用额外材料")) + "</tr></thead><tbody>"
        for name, m in result["reading"].items():
            counts = [name, f'{m["current_first_two"]}/{m["current_n"]}',
                      f'{m["stop_at_two"]}/{m["complete_in_two"]}' if m["complete_in_two"] else "无样本",
                      f'{m["triple_complete"]}/{m["triple_n"]}',
                      m["premature_triple"], m["continued_after_complete"],
                      m["extra_citation"]]
            reading += "<tr>" + "".join("<td>" + esc(x) + "</td>" for x in counts) + "</tr>"
        reading += "</tbody></table></article><p>两读齐即提交的分母为前两次已覆盖充分证据的题数。无效和重复读取也消耗机会。</p>"
    return head + "".join(body) + "</tbody></table></article>" + reading + """
    <p class="meta">严格通过要求格式合规、结论正确、引用匹配一套已读充分证据，且理由获 2 分。单名 AI 对匿名文本评分，相同输入与答复合并评分。未提交保留在分母。耗时为并行批次内每题的墙钟时间，不能与第六轮串行时间直接比较。</p>
    <p>新题为 12 组合成材料，场景与措辞留出，判断逻辑与训练共享。旧题为固定回归。分数仅用于离线研究。</p>
    <h2>逐题对照</h2><p>展开问题后，点击引用编号定位材料。每题保留各模型的原始生成记录。</p>
    <nav>""" + "".join('<button>' + x + '</button>' for x in
                       ["全部", f"仅 {candidate} 通过", "仅 B 通过", "均未通过", "均通过"]) + """
    </nav>""" + "".join(panels) + """<script>
    const buttons=document.querySelectorAll('button');buttons[0].className='on';
    for(const b of buttons)b.onclick=()=>{for(const x of buttons)x.className=x===b?'on';
    for(const d of document.querySelectorAll('.pair'))d.hidden=b!==buttons[0]&&d.dataset.tag!==b.textContent;};
    </script></body></html>"""


def page_r10(items, result):
    decision = ("达到实验候选门槛，保留第十轮供复核" if result["eligible"]
                else "未达到实验候选门槛，保留第九轮候选")
    body = []
    for data, mode, title in sets_of("R10"):
        for name, m in result["metrics"][data + "-" + mode].items():
            cells = [title, name, m["n"], m["complete"], m["claim_ok"],
                     m["citation_ok"], m["strict_structure_pass"],
                     m["joint_pass_strict"], m["groups"], m["zero"],
                     m["n"] - m["strict_json_ok"], m["median_s"]]
            body.append("<tr>" + "".join("<td>" + esc(v) + "</td>" for v in cells) + "</tr>")
    cross = result["cross"]
    diag = result["diagnostics"]
    checks = "".join(f"<li>{esc(k)}：{'通过' if v else '未通过'}</li>"
                     for k, v in result["checks"].items())
    three_rows = []
    for name in ("R9", "R10"):
        m = diag[name]["three"]
        three_rows.append("<tr>" + "".join("<td>" + esc(v) + "</td>" for v in
                          [name, m["n"], m["read_all"], m["cite_all"],
                           m["explain_all"], m["strict"],
                           m["complete_but_missing_cite"],
                           m["cited_but_missing_explain"]]) + "</tr>")
    time_rows = []
    for t in TIME_TYPES:
        for name in ("R9", "R10"):
            m = diag[name]["time"]["by_type"][t]
            time_rows.append("<tr>" + "".join("<td>" + esc(v) + "</td>" for v in
                              [t, name, m["n"], m["claim_ok"], m["joint"]]) + "</tr>")
    time_misses = []
    for name in ("R9", "R10"):
        for x in diag[name]["time"]["misjudged"]:
            time_misses.append(
                f"<li>{esc(name)} · {esc(x['case_id'])}（{esc(x['time_type'])}）："
                f"窗口 {esc(x['start'])} 至 {esc(x['end'])}，实际 {esc(x['actual'])}，"
                f"提交“{esc(x['claim'])}”，参考“{esc(x['expected'])}”</li>")
    current_rows = []
    for name in ("R9", "R10"):
        m = diag[name]["current"]
        current_rows.append("<tr>" + "".join("<td>" + esc(v) + "</td>" for v in
                            [name, m["n"], m["first_two_complete"],
                             m["submitted_after_two"], m["history_misuse"],
                             m["extra_citation"]]) + "</tr>")
    format_rows = []
    for name in ("R9", "R10"):
        m = diag[name]["format"]
        format_rows.append("<tr>" + "".join("<td>" + esc(v) + "</td>" for v in
                           [name, m["strict_json_fail"], m["unscored"], m["zero"],
                            m["extra_citations"], m["median_s"], m["peak_vram"]]) + "</tr>")
    regress = "".join(
        f'<li><a href="#{esc(x["case_id"])}-{esc(x["mode"])}">{esc(x["case_id"])}</a>'
        f'（{esc(x["category"])}）</li>' for x in result["regressions"])
    improve = "".join(
        f'<li><a href="#{esc(x["case_id"])}-{esc(x["mode"])}">{esc(x["case_id"])}</a>'
        f'（{esc(x["category"])}）</li>' for x in result["improvements"])
    panels = []
    for p in items:
        i = p[0]
        c = i["case"]
        record_rows = []
        for k, v in c["records"].items():
            text = v.get("text") or json.dumps(v, ensure_ascii=False)
            who = "、".join(t["rec"]["condition"] for t in p if k in t["rec"]["visible"])
            record_rows.append(
                f'<li id="{c["case_id"]}-{i["mode"]}-{k}"><b>{k}　{esc(v.get("type", ""))}</b>　'
                f'{esc(text)} <small>可见　{esc(who or "均未读")}</small></li>')
        b = bool(p[0]["score"]["joint_pass_strict"])
        c2 = bool(p[1]["score"]["joint_pass_strict"])
        cat = ("均通过" if b and c2 else "仅 R10 通过" if c2 else
               "仅 R9 通过" if b else "均未通过")
        label = "选读" if i["mode"] == "select" else "直给"
        allowed = " 或 ".join(map(ids, i["key"]["sufficient_evidence_sets"]))
        panels.append(
            f"""<details class="pair" id="{c['case_id']}-{i['mode']}" data-tag="{cat}"><summary><b>{esc(c['case_id'])} · {label}</b>　{cat}　{esc(c['question'])}</summary>
        <p>参考结论　{esc(i['key']['expected'])}　　充分证据　{esc(allowed)}</p>
        <div>{detail(p[0])}{detail(p[1])}</div>
        <h3>材料原文</h3><ul>{''.join(record_rows)}</ul></details>""")
    head = """<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>fwmap · 第十轮归档核对与逐项说明</title>
    <style>body{margin:0 auto;padding:3vw;max-width:1170px;background:#f5f7fa;color:#1d3048;font:16px/1.65 "Microsoft YaHei",sans-serif}
    h1{font-size:clamp(22px,3vw,36px);margin:10px 0}h2{margin:28px 0 10px}b,h3{color:#075e61}
    table{border-collapse:collapse;width:100%;white-space:nowrap;background:white}th{background:#16364f;color:white}th,td{padding:9px;text-align:right}tr:nth-child(even){background:#e6f1ef}article{overflow:auto}
    summary,button{cursor:pointer}button{border:1px solid #aac2c9;background:white;padding:8px 14px;border-radius:8px;margin:3px}button.on{background:#075e61;color:white}
    .pair{padding:15px 20px;margin:12px 0;background:white;border:1px solid #d7e2e9;border-radius:9px}section{padding:18px;background:#f4f7fa;min-width:0;overflow-wrap:anywhere}
    small,.meta{color:#526a80}small{display:block}li{margin:9px 0}li:target{background:#ffebad}a{color:#066e78}div{display:grid;gap:14px;grid-template-columns:1fr 1fr}
    @media(max-width:700px){div{grid-template-columns:1fr}}</style><body>
    <b>FWMAP　 /　 R10　 /　 离线复核实验</b><h1>""" + decision + """</h1>
    <p>R9 为上一轮候选，R10 从 R9 适配器继续训练最后八层 LoRA。两个条件使用同一冻结清单、同一题序、同一提示与解码参数。产品默认模型不变。</p>
    <h2>预登记门槛</h2><ul>""" + checks + """</ul>
    <h2>同题对照</h2><article><table><thead><tr>""" + "".join(
        "<th>" + x + "</th>" for x in
        ["题集", "条件", "题数", "读齐", "结论对", "引用对", "严格结构",
         "严格联合", "整组", "理由0分", "格式失败", "中位秒"]) + \
        """</tr></thead><tbody>""" + "".join(body) + """</tbody></table></article>
    <h2>新题四格（48 题）</h2><article><table><thead><tr><th>双方通过</th><th>仅 R9</th><th>仅 R10</th><th>均未通过</th><th>净增</th></tr></thead>
    <tbody><tr><td>""" + esc(cross["both"]) + "</td><td>" + esc(cross["only_r9"]) + \
        "</td><td>" + esc(cross["only_r10"]) + "</td><td>" + esc(cross["neither"]) + \
        "</td><td>" + esc(cross["net"]) + """</td></tr></tbody></table></article>
    <h2>三条件（20 题）</h2><article><table><thead><tr><th>条件</th><th>题数</th><th>读齐</th><th>引用齐</th><th>三项解释正确</th><th>严格通过</th><th>读齐漏引</th><th>引齐漏述</th></tr></thead>
    <tbody>""" + "".join(three_rows) + """</tbody></table></article>
    <h2>时间五类（20 题）</h2><article><table><thead><tr><th>类型</th><th>条件</th><th>题数</th><th>结论对</th><th>严格通过</th></tr></thead>
    <tbody>""" + "".join(time_rows) + """</tbody></table></article>
    <h3>时间误判明细</h3><ul>""" + ("".join(time_misses) or "<li>无</li>") + """</ul>
    <h2>当前凭据（8 题）</h2><article><table><thead><tr><th>条件</th><th>题数</th><th>前两读齐</th><th>两读后直接提交</th><th>历史来源误用</th><th>额外引用</th></tr></thead>
    <tbody>""" + "".join(current_rows) + """</tbody></table></article>
    <h2>格式、理由与用时</h2><article><table><thead><tr><th>条件</th><th>严格 JSON 失败</th><th>未评分</th><th>理由 0 分</th><th>额外引用</th><th>中位秒</th><th>峰值显存 GiB</th></tr></thead>
    <tbody>""" + "".join(format_rows) + """</tbody></table></article>
    <p class="meta">耗时为每批 4 题并发时的单题墙钟时间；与串行请求不可直接比较。峰值显存为 PyTorch 分配峰值。严格联合通过要求合法 JSON、结论正确、引用精确匹配一套已读充分证据且理由 2 分；未提交保留在分母。</p>
    <h2>退步题（R10 未过而 R9 过）</h2><ul>""" + (regress or "<li>无</li>") + """</ul>
    <h2>改善题（R10 过而 R9 未过）</h2><ul>""" + (improve or "<li>无</li>") + """</ul>
    <h2>逐题对照</h2><p>展开问题后，点击引用编号定位材料。每题保留两个条件的原始生成记录。</p>
    <nav>""" + "".join('<button>' + x + '</button>' for x in
                       ["全部", "仅 R10 通过", "仅 R9 通过", "均未通过", "均通过"]) + """
    </nav>""" + "".join(panels) + """<script>
    const buttons=document.querySelectorAll('button');buttons[0].className='on';
    for(const b of buttons)b.onclick=()=>{for(const x of buttons)x.className=x===b?'on';
    for(const d of document.querySelectorAll('.pair'))d.hidden=b!==buttons[0]&&d.dataset.tag!==b.textContent;};
    </script></body></html>"""
    return head


def publish(items, root=ROOT):
    experiment = items[0][0]["rec"]["experiment"]
    report = root / "report"
    grade(items, root / "evaluation", experiment)
    result = summarize(items, root)
    rows = [t["score"] for p in items for t in p]
    save(report / "metrics.json", result)
    save(report / "detail.json", rows)
    with (report / "answers.csv").open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["题号", "模式", "模型", "诊断", "读取", "引用", "结论",
                         "理由分", "严格通过", "秒"])
        for s in rows:
            writer.writerow([s["case_id"], s["mode"], s["condition"], s["stage"],
                             ids(s["reads"]), ids(s["citations"]), s["claim"],
                             s["reason_score"], int(bool(s["joint_pass_strict"])),
                             s["total_latency_s"]])
    if experiment == "R10":
        from . import r10_data
        save(report / "config.json", r10_data.sanitized_config())
        (report / "compare.html").write_text(page_r10(items, result), encoding="utf8")
    else:
        (report / "compare.html").write_text(page(items, result), encoding="utf8")
    print(json.dumps(result, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    arg = argparse.ArgumentParser()
    arg.add_argument("operation", choices=["blind", "publish"])
    arg.add_argument("--experiment", choices=["R7", "R8", "R9", "R10"], default="R7")
    opts = arg.parse_args()
    from . import r8_data, r9_data, r10_data
    root = {"R7": ROOT, "R8": r8_data.ROOT, "R9": r9_data.ROOT,
            "R10": r10_data.ROOT}[opts.experiment]
    items = collect(root, opts.experiment)
    if opts.operation == "blind":
        blind(items, root / "evaluation")
    else:
        publish(items, root)
