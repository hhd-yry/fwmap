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
from .r7_eval import bank
from .score import score_run

EVAL=ROOT/"evaluation"
REPORT=ROOT/"report"
COND=("B","R7")
SETS=[("new24","select","新题选读"),("old16","direct","旧题直给"),("old16","select","旧题选读")]


def collect(root=ROOT,experiment="R7"):
    if experiment=="R8":
        from . import r8_data
        r8_data.verify()
    else:
        verify()
    keys={**load(root/"keys.json"),**cases.load_offline("old16")["keys"]}
    items=[]
    for c,m in bank(root,experiment):
        pair=[]
        names=["B",experiment]
        if experiment=="R8" and c["dataset"]=="new24":
            names.append("R7")
        for name in names:
            a=root/"evaluation"/name
            t=load(a/"runs"/f"{c['case_id']}-{m}.json")
            assert (t["condition"],t["case_id"],t["mode"])==(name,c["case_id"],m)
            assert t["completed"] and t["model"]["adapter_weight_sha256"]==load(a/"manifest.json")["model_sha"]
            assert t["steps"]<=10 and len(t["reads"])<=3
            assert all(e["new_tokens"]<=160 for e in t["events"])
            assert set(t["visible"])<=c["records"].keys()
            k=keys[c["case_id"]]
            packet=dict(question=c["question"],records=c["records"],record_order=c["record_order"],
                        visible=sorted(t["visible"]),
                        answer=t["final"],expected=k["expected"],sets=k["sufficient_evidence_sets"])
            aid=hashlib.sha256(json.dumps(packet,ensure_ascii=False,sort_keys=True).encode()).hexdigest()[:12]
            pair.append(dict(case=c,mode=m,key=k,rec=t,aid=aid,packet=packet))
        assert len({t["rec"]["prompt_sha256"] for t in pair})==1
        items.append(pair)
    assert len(items)==56
    return items


def blind(items,folder=EVAL):
    packets={}
    for pair in items:
        for i in pair:
            p=i["packet"]
            if p["answer"].get("reason"):
                assert packets.setdefault(i["aid"],p)==p
    save(folder/"blind.json",dict(sorted(packets.items())))
    print("Unique anonymous reasons",len(packets))


def grade(items,folder=EVAL):
    ratings=load(folder/"ratings.json")
    if ratings["blind_sha"]!=digest(folder/"blind.json"):
        raise ValueError("Changed packet")
    packets=load(folder/"blind.json")
    assert set(ratings["grades"])==set(packets)
    for pair in items:
        for i in pair:
            r=i["rec"]
            grade=None
            if i["packet"]["answer"].get("reason"):
                assert packets[i["aid"]]==i["packet"]
                grade=ratings["grades"][i["aid"]]
                assert grade in (0,1,2)
            s=score_run(r,i["case"],i["key"],reason_score=grade,require_strict_json=True)
            s["complete"]=not s["missing_read"]
            s["stage"]=("格式失败" if not s["strict_json_ok"] else
                        "未读齐" if not s["complete"] else
                        "判断错误" if not s["claim_ok"] else
                        "引用不匹配" if not s["citation_ok"] else
                        "理由不足" if not s["joint_pass_strict"] else "通过")
            s["rating_id"]=i["aid"]
            s["rating_note"]=ratings.get("notes",{}).get(i["aid"],"")
            i["score"]=s


def metric(rows):
    groups=collections.defaultdict(list)
    for s in rows:
        groups[s["group_id"]].append(bool(s["joint_pass_strict"]))
    assert all(len(xs)==2 for xs in groups.values())
    counts={k:sum(bool(r[k]) for r in rows) for k in
            ("complete","claim_ok","citation_ok","strict_structure_pass","structure_pass","joint_pass_strict","strict_json_ok")}
    return dict(**counts,n=len(rows),groups=sum(all(g) for g in groups.values()),
                zero=sum(r["reason_score"]==0 for r in rows),
                stages=dict(collections.Counter(s["stage"] for s in rows)),
                median_s=round(statistics.median(s["total_latency_s"] for s in rows),3))


def summarize(items,root=ROOT):
    candidate=items[0][1]["rec"]["condition"]
    metrics={}
    for dataset,mode,_ in SETS:
        pairs=[p for p in items if p[0]["case"]["dataset"]==dataset and p[0]["mode"]==mode]
        metrics[dataset+"-"+mode]={n:metric([p[j]["score"] for p in pairs]) for j,n in enumerate(row["rec"]["condition"] for row in pairs[0])}
    new=metrics["new24-select"]
    b,c=new["B"],new[candidate]
    criteria=load(root/"freeze.json")["gate"]
    checks=dict(new_pass=c["joint_pass_strict"]-b["joint_pass_strict"]>=criteria["new_net"],
                group_pass=c["groups"]-b["groups"]>=criteria["groups_net"],
                zero_not_higher=c["zero"]<=b["zero"],
                old_not_lower=all(m[candidate]["structure_pass"]>=m["B"]["structure_pass"]
                                  for k,m in metrics.items() if k.startswith("old16")))
    return dict(metrics=metrics,checks=checks,eligible=all(checks.values()),
                review="Single AI rubric review, identical packets share grade, not two independent reviewers.",
                py_peak_gib={name:max(i["rec"]["vram"]["torch_max_allocated_gb"]
                             for p in items for i in p if i["rec"]["condition"]==name) for name in new})


def esc(x):
    return html.escape(str(x))


def ids(xs):
    return "、".join(xs) or "无"


def detail(i):
    r,s=i["rec"],i["score"]
    f=r["final"]
    reasons=[]
    for k,label in (("missing_read","漏读"),("read_but_uncited","可见未引"),("extra","多引"),("ungrounded","引用不可见")):
        if s[k]:
            reasons.append(label+" "+ids(s[k]))
    trace="".join("<li>"+esc(e["raw"])+"</li>" for e in r["events"])
    seq=" → ".join(r["reads"]) if r["mode"]=="select" else "直给全部材料"
    cites="".join(f'<a href="#{esc(r["case_id"])}-{r["mode"]}-{esc(cid)}">{esc(cid)}</a> ' for cid in s["citations"])
    return f"""<section><b>{esc(r['condition'])} · {esc(s['stage'])}</b>
    <p>读取顺序　{esc(seq)}</p><p>结论　{esc(f.get('claim','未提交'))}</p>
    <p>引用　{cites or '无'}</p><p>{esc(f.get('reason','无有效理由'))}</p>
    <p class="meta">理由 {s['reason_score'] if s['reason_score'] is not None else '未评'}　·　{r['total_latency_s']:.1f} 秒　·　{esc(r['termination'])}</p>
    <p>{esc(' / '.join(reasons))}</p><p>{esc(s['rating_note'])}</p>
    <details><summary>展开生成记录</summary><ol>{trace}</ol></details></section>"""


def page(items,result):
    candidate=items[0][1]["rec"]["condition"]
    title_cn="第八轮" if candidate=="R8" else "第七轮"
    legend=("B 是第五轮基线，R8 与 R7 分别从 B 继续微调。采用判定和筛选按钮只比较 B 与 R8，R7 仅在新题提供参考。"
            if candidate=="R8" else "B 使用第五轮适配器，R7 继续训练其中最后八层的 LoRA。")
    decision="达到实验候选门槛，保留供复核" if result["eligible"] else "未达到实验候选门槛，保留第五轮模型"
    body=[]
    for data,mode,title in SETS:
        for name,m in result["metrics"][data+"-"+mode].items():
            cells=[title,name,m["n"],m["complete"],m["claim_ok"],m["citation_ok"],m["joint_pass_strict"],
                   m["groups"],m["zero"],m["n"]-m["strict_json_ok"],m["median_s"]]
            body.append("<tr>"+"".join("<td>"+esc(v)+"</td>" for v in cells)+"</tr>")
    panels=[]
    for p in items:
        i=p[0]
        c=i["case"]
        record_rows=[]
        for k,v in c["records"].items():
            text=v.get("text") or json.dumps(v,ensure_ascii=False)
            who="、".join(t["rec"]["condition"] for t in p if k in t["rec"]["visible"])
            record_rows.append(f'<li id="{c["case_id"]}-{i["mode"]}-{k}"><b>{k}　{esc(v.get("type",""))}</b>　{esc(text)} <small>可见　{esc(who or "均未读")}</small></li>')
        v=[bool(t["score"]["joint_pass_strict"]) for t in p[:2]]
        cat=("均通过" if all(v) else f"仅 {candidate} 通过" if v[1] else "仅 B 通过" if v[0] else "均未通过")
        label="选读" if i["mode"]=="select" else "直给"
        allowed=" 或 ".join(map(ids,i["key"]["sufficient_evidence_sets"]))
        panels.append(f"""<details class="pair" data-tag="{cat}"><summary><b>{esc(c['case_id'])} · {label}</b>　{cat}　{esc(c['question'])}</summary>
        <p>参考结论　{esc(i['key']['expected'])}　　充分证据　{esc(allowed)}</p>
        <div>{detail(i)}{detail(p[1])}</div>{detail(p[2]) if len(p)>2 else ""}<h3>材料原文</h3><ul>{''.join(record_rows)}</ul></details>""")
    head="""<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>fwmap · """+title_cn+"""归档复核</title>
    <style>body{margin:0 auto;padding:3vw;max-width:1170px;background:#f5f7fa;color:#1d3048;font:16px/1.65 "Microsoft YaHei",sans-serif}
    h1{font-size:clamp(22px,3vw,36px);margin:10px 0}h2{margin:28px 0 10px}b,h3{color:#075e61}
    table{border-collapse:collapse;width:100%;white-space:nowrap;background:white}th{background:#16364f;color:white}th,td{padding:10px;text-align:right}tr:nth-child(even){background:#e6f1ef}article{overflow:auto}
    summary,button{cursor:pointer}button{border:1px solid #aac2c9;background:white;padding:8px 14px;border-radius:8px;margin:3px}button.on{background:#075e61;color:white}
    .pair{padding:15px 20px;margin:12px 0;background:white;border:1px solid #d7e2e9;border-radius:9px}section{padding:18px;background:#f4f7fa;min-width:0;overflow-wrap:anywhere}
    small,.meta{color:#526a80}small{display:block}li{margin:9px 0}li:target{background:#ffebad}a{color:#066e78}div{display:grid;gap:14px;grid-template-columns:1fr 1fr}
    @media(max-width:700px){div{grid-template-columns:1fr}}</style><body>
    <b>FWMAP　 /　 """+candidate+"""　 /　 离线复核实验</b><h1>"""+decision+"""</h1>
    <p>"""+legend+"""各条件均使用相同的三次读取预算和 160 token 单次生成上限。</p>
    <article><table><thead><tr>"""+''.join("<th>"+x+"</th>" for x in ["题集","条件","题数","读齐","结论对","引用对","严格通过","整组","理由0分","格式失败","中位秒"])+"""</tr></thead><tbody>"""
    return head+"".join(body)+"""</tbody></table></article>
    <p class="meta">严格通过要求格式合规、结论正确、引用匹配一套已读充分证据，且理由获 2 分。单名 AI 对匿名文本评分，相同输入与答复合并评分。未提交保留在分母。耗时为并行批次内每题的墙钟时间，不能与第六轮串行时间直接比较。</p>
    <p>新题为 12 组合成材料，场景与措辞留出，判断逻辑与训练共享。旧题为固定回归。分数仅用于离线研究。</p>
    <h2>逐题对照</h2><p>展开问题后，点击引用编号定位材料。每题保留各模型的原始生成记录。</p>
    <nav>"""+''.join('<button>'+x+'</button>' for x in ["全部",f"仅 {candidate} 通过","仅 B 通过","均未通过","均通过"])+"""</nav>
    """+"".join(panels)+"""<script>
    const buttons=document.querySelectorAll('button');buttons[0].className='on';
    for(const b of buttons)b.onclick=()=>{for(const x of buttons)x.className=x===b?'on':'';
    for(const d of document.querySelectorAll('.pair'))d.hidden=b!==buttons[0]&&d.dataset.tag!==b.textContent;};
    </script></body></html>"""


def publish(items,root=ROOT):
    report=root/"report"
    grade(items,root/"evaluation")
    result=summarize(items,root)
    rows=[t["score"] for p in items for t in p]
    save(report/"metrics.json",result)
    save(report/"detail.json",rows)
    with (report/"answers.csv").open("w",newline="",encoding="utf-8-sig") as f:
        writer=csv.writer(f)
        writer.writerow(["题号","模式","模型","诊断","读取","引用","结论","理由分","严格通过","秒"])
        for s in rows:
            writer.writerow([s["case_id"],s["mode"],s["condition"],s["stage"],ids(s["reads"]),
                             ids(s["citations"]),s["claim"],s["reason_score"],int(bool(s["joint_pass_strict"])),s["total_latency_s"]])
    (report/"compare.html").write_text(page(items,result),encoding="utf8")
    print(json.dumps(result,ensure_ascii=False,indent=1))


if __name__=="__main__":
    arg=argparse.ArgumentParser()
    arg.add_argument("operation",choices=["blind","publish"])
    arg.add_argument("--experiment",choices=["R7","R8"],default="R7")
    opts=arg.parse_args()
    from . import r8_data
    root=r8_data.ROOT if opts.experiment=="R8" else ROOT
    items=collect(root,opts.experiment)
    if opts.operation=="blind":
        blind(items,root/"evaluation")
    else:
        publish(items,root)
