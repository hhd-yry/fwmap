"""R9 paired examples for offline document review. One changed record per pair."""
from pathlib import Path
import collections
import json
import random
from .r7_data import ADAPTER, R5, SEED, digest, load, prompts, save

ROOT = Path("C:/deepseek/fwmap-qwen-r9")
PLAN = Path(__file__).resolve().parents[2]/"docs/计划-第九轮Qwen归档选读与引用训练-2026-12-12.md"
RUBRIC = """# R9 匿名理由评阅
每题评阅材料只显示题目、材料、可见编号、回答和参考键。相同匿名包沿用原分。单名 AI 评审。
2 分要求必要事实齐全，时间、主体、归属和结论正确。对账需要交代本次两端的编号和数量是否一致，明确等价描述可接受。
时间题需说明区间和实际时刻。三条件题需交代全部三项。旧题需要直接支撑结论的当前记录。
1 分表示方向正确但漏述必要条件，0 分表示无据、矛盾或用错来源。引用精确性另算，空答保留在分母。
"""


def kind_of(n, held):
    if held:
        return ("current" if n < 6 else "time" if n < 9 else "three")
    return "three" if n >= 36 else "time" if n % 3 == 2 else "current"


def content(n, held, positive, rng):
    kind = kind_of(n, held)
    tag = ("HX" if held else "TR") + f"{n+310:03d}"
    x = rng.randint(12, 39)
    history = ("存放目录","仅说明本批材料已建立目录，未记录明细。")
    if kind == "current":
        if held:
            first,second = [("调拨出库","接收清点"),("借展发运","到馆清单"),("退库申请","退库点收")][n%3]
            q = f"{tag} 本批的{first}、{second}能否对上？分别核实标签和件数，均相同才算相符。"
            opts = ["相符","有差异"]
        else:
            first,second = [("寄件单","签收单"),("装车清单","卸车回执"),("本期申请","本期核准"),
                            ("出借存根","归还存根"),("发放凭证","收取凭证")][n%5]
            q = f"核对 {tag} 的本次{first}与{second}。逐项说明标签和件数是否相同，给出综合判断。"
            opts = ["一致","不一致"]
        code = "K"+str(x+60)
        other = code if positive or n%2 else "M"+str(x+60)
        count = x if positive or not n%2 else x+2
        records = [(first+"（本次）",f"{tag} 标签 {code}，{x} 件"),
                   (second+"（本次）",f"{tag} 标签 {other}，{count} 件"),
                   ("前次"+first, f"历史批次 {tag}-旧，标签 Z30，6 件"),
                   (second+"（历史）",f"上期 {tag}-旧，标签 {code}，{x} 件"),history]
        reason = f"本次{first}标签 {code}、{x} 件，{second}标签 {other}、{count} 件"
    elif kind=="time":
        start=x
        end=x+6
        tm = x+3 if positive else x+9 if n%2 else x-2
        if held:
            q = f"校核 {tag} 的交稿回条，实际交稿是否位于当日征集期内？两端均算在内。"
            names = ("当日征集期","本次交稿回条")
            opts = ["期内","期外"]
        else:
            obj = ["签到","报送","入库","登记"][n%4]
            q = f"按起止点都算在内的规则，{tag} 的本次{obj}是否位于本批允许时间段？"
            names = ("本批允许时段","本次"+obj+"时间")
            opts = ["时段内","时段外"]
        records = [(names[0],f"{tag} 09:{start} 到 09:{end}"),
                   (names[1],f"{tag} 实际时间 09:{tm}"),
                   ("上批"+names[1],f"昨日 {tag}-旧 09:{x+1}"),("文件创建时间","创建于 08:00"),history]
        reason = f"{tag} 时段 09:{start} 到 09:{end}，实际为 09:{tm}"
    else:
        fields=(("勘校单","排版单","封面样张") if held else
                [("清单","验收单","签名"),("原稿","译文","审阅表"),("收据","登记表","附件")][n%3])
        q=f"检查 {tag} 本次归档，逐项列出{'、'.join(fields)}状态，全部到齐才算完整。"
        opts=["完整","有缺项"]
        states=["已收" if positive or j!=n%3 else "缺失" for j in range(3)]
        records=[("本次"+key,f"{tag} {key}{status}") for key,status in zip(fields,states)]
        records.extend([("上期"+fields[0],"前次已收"),history])
        reason="，".join(k+state for k,state in zip(fields,states))
    return q,opts,records,reason


def pair(n, held=False):
    seed=SEED+900+n+100*held
    rng=random.Random(seed)
    order=list(range(5))
    rng.shuffle(order)
    indices=[f"e{order.index(j)+1}" for j in range(5)]
    kind=kind_of(n,held)
    needed=indices[:3 if kind=="three" else 2]
    group=("hold9-" if held else "learn9-")+f"{n+1:02d}"
    positive_side=rng.randrange(2)
    for v in range(2):
        positive=v==positive_side
        q,opts,records,reason=content(n,held,positive,random.Random(seed+500))
        answer=opts[0 if positive else 1]
        if n%2:
            opts.reverse()
        item=dict(case_id=group+("-a" if v==0 else "-b"),group_id=group,category=kind,
                  question=q,choices=opts,records={indices[j]:dict(type=records[j][0],text=records[j][1]) for j in order})
        key=dict(expected=answer,acceptable_claims=[answer],sufficient_evidence_sets=[needed])
        if not held:
            recovery=24<=n<36
            reads=needed.copy()
            random.Random(seed+2).shuffle(reads)
            distractors=indices[len(needed):]
            if recovery:
                reads.insert(0,distractors[n%len(distractors)])
            negatives=[i for i in distractors if i not in reads]
            key.update(reads=reads,ignore_first=recovery,
                       rejected=[negatives[(j+n)%len(negatives)] for j in range(len(reads))],
                       reason=reason+"，因此"+answer+"。")
        yield item,key


def build_training(P):
    examples=[]
    for n in range(48):
        for i,k in pair(n):
            citations=k["sufficient_evidence_sets"][0]
            msgs=P.select_messages(i,{e:e for e in i["records"]},k["reads"],k["expected"],citations,k["reason"])
            examples.append(dict(id=i["case_id"],messages=msgs,ignore_first=k["ignore_first"],
                                 rejected=k["rejected"]))
    path=R5/"data/train.jsonl"
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        x=json.loads(line)
        if x["category"] in ("source_attribution","conflict_stop","status","missing"):
            examples.append({"id":x["item_id"],"messages":x["messages"]})
    random.Random(SEED).shuffle(examples)
    return examples


def audit(examples,held,keys):
    counts=collections.Counter()
    assert len(examples)==len({i["id"] for i in examples})==128
    for x in examples:
        msg=x["messages"]
        reads=[json.loads(m["content"])["read"] for m in msg[:-1] if m["role"]=="assistant"]
        cites=json.loads(msg[-1]["content"])["citations"]
        assert len(set(reads))==len(reads)<=3 and set(cites)<=set(reads)
        if "rejected" in x:
            assert not set(x["rejected"]) & set(reads)
            assert len(reads)==len(x["rejected"])
            if x["ignore_first"]:
                assert set(cites)==set(reads[1:])
                counts["recover"]+=1
            else:
                assert set(cites)==set(reads)
                counts["two" if len(cites)==2 else "three"]+=1
        else:
            counts["replay"]+=1
    assert counts==dict(recover=24,two=48,three=24,replay=32)
    assert len(held)==len(keys)==24
    text=json.dumps(examples,ensure_ascii=False)
    for a,b in zip(held[::2],held[1::2]):
        assert a["question"]==b["question"] and a["question"] not in text
        assert list(a["records"])==list(b["records"]) and a["choices"]==b["choices"]
        diff={e for e in a["records"] if a["records"][e]!=b["records"][e]}
        assert len(diff)==1 and keys[a["case_id"]]["expected"]!=keys[b["case_id"]]["expected"]
        for i in (a,b):
            assert diff<=set(keys[i["case_id"]]["sufficient_evidence_sets"][0])
            assert not ({"reads","rejected","expected","sufficient_evidence_sets"} & i.keys())
            assert all(rec["text"] not in text for rec in i["records"].values() if "HX" in rec["text"])
    return counts


def prepare():
    if (ROOT/"freeze.json").exists():
        raise FileExistsError("R9 already frozen")
    protocol=prompts.get_protocol(R5)
    prompts.assert_frozen(protocol)
    examples=build_training(protocol["module"])
    held,keys=[],{}
    for n in range(12):
        for i,k in pair(n,True):
            held.append(i)
            keys[i["case_id"]]=k
    counts=audit(examples,held,keys)
    inputs=[]
    for name,value in (("train",examples),("cases",held),("keys",keys)):
        f=ROOT/(name+".json")
        save(f,value)
        inputs.append(f)
    guide=ROOT/"review-guide.md"
    guide.write_text(RUBRIC,encoding="utf8")
    inputs.extend([guide,PLAN,Path(__file__),Path(__file__).with_name("r9_train.py"),
                   R5/"data/train.jsonl",R5/"scripts/round5_prompts.py",
                   ADAPTER/"adapter_model.safetensors",ADAPTER/"adapter_config.json"])
    save(ROOT/"freeze.json",dict(seed=SEED,hashes={str(p):digest(p) for p in inputs},
         split="48 stop after two, 24 recovery, 24 require three, 32 replay. 12 held pairs.",
         counts=counts,max_reads=3,max_new_tokens=160,steps=32,batch=4,lr=0.00005,train_layers=8,
         checkpointing=True,weights=dict(read=4,citation=3,claim=2),preference=0.15,
         gate=dict(new_net=3,groups_net=1,reason_zero_no_increase=True,old_structure_no_decrease=True),
         planned=["B and R9: new24/select, old16/direct and old16/select"]))
    print("Frozen R9",counts,len(held))


def verify():
    f=load(ROOT/"freeze.json")
    for path,d in f["hashes"].items():
        if digest(Path(path))!=d:
            raise ValueError("Changed R9 input "+path)
    return f


if __name__=="__main__":
    prepare()
