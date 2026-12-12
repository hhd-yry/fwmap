"""Offline R7 archive review. Generate a sealed split before model fitting."""
import hashlib
import json
import random
from pathlib import Path
from . import prompts, cases

ROOT = Path("C:/deepseek/fwmap-qwen-r7")
R5 = Path("C:/deepseek/qwen7b-round5-20261209")
BASE = Path("C:/deepseek/tools/models/Qwen2.5-Coder-7B-Instruct")
ADAPTER = R5 / "training/adapter-r5"
SEED = 71212


def load(p):
    return json.loads(p.read_text(encoding="utf-8-sig"))


def save(p, obj):
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix+".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1), encoding="utf8")
    tmp.replace(p)


def digest(p):
    with p.open("rb") as fp:
        return hashlib.file_digest(fp, "sha256").hexdigest()


def pair(n, held):
    # Same catalog and ordering within a pair. Vary a single decisive observation.
    rng = random.Random(SEED + (5000 if held else 0) + n)
    run = ("V" if held else "T") + str(rng.randrange(1000, 9999))
    g = ("hold-" if held else "fit-") + str(n+1).zfill(2)
    ident = run + "-A"
    stamp = rng.randint(11, 43)
    kind = n % 4
    order = list(range(5))
    rng.shuffle(order)
    names = [f"e{order.index(i)+1}" for i in range(5)]
    flip = rng.randrange(2)
    for side in range(2):
        yes = (side == flip)
        if kind == 0:
            a = "巡检照片" if held else "日报"
            q = f"{run} 的{a}是否在本批接收时段内登记？按含起止点的闭区间判断，时钟相同。"
            opts = ["时段内","时段外"]
            m = stamp + (2 if yes else 8)
            rec = [("本批接收时段", f"{run} 10:{stamp} 至 10:{stamp+5}"),
                   (a+"登记时间",f"{run} 登记于 10:{m}"),
                   ("上一批接收时段","前一批 10:01 至 10:08"),
                   ("副本导出时间",f"11:{stamp}"),("时区","本地时间")]
            needed = [0,1]
            reason = f"{run} 登记时间 10:{m}，本批接收时段为 10:{stamp} 至 10:{stamp+5}"
        elif kind == 1:
            a = "馆藏条码" if held else "归档代号"
            q = f"核对 {run} 的{a}及版本。两项均相同才能认定交接一致。"
            opts = ["交接一致","交接不一致"]
            rev = stamp if yes else stamp+1
            rec = [("发出清单",f"{run} {a} {ident}，版本 {stamp}"),
                   ("本次签收单",f"{run} {a} {ident}，版本 {rev}"),
                   ("旧签收单",f"历史记录，版本 {stamp}"),("传输摘要","已传输"),
                   ("目录属性","目录存在")]
            needed = [0,1]
            reason = f"发出与签收均为 {ident}，版本分别是 {stamp} 和 {rev}"
        elif kind == 2:
            a = "冷链温度" if held else "机房湿度"
            q = f"判定 {run} 的{a}读数能否通过复核。要求仪表校准有效且实测值不高于本批限值。"
            opts = ["通过复核","未通过复核"]
            good = yes or n%8==2
            m = stamp-1 if yes or not good else stamp+1
            status = "有效" if good else "过期"
            rec = [("本批限值",f"{run} 上限 {stamp}"),("本批实测值",f"{run} 读数 {m}"),
                   ("仪表校准",f"{run} 校准{status}"),("上批实测值","上一批为 10"),
                   ("仪表入库记录","已入库")]
            needed = [0,1,2]
            reason = f"校准{status}，读数 {m}，限值 {stamp}"
        else:
            a = "展品" if held else "工单"
            q = f"{run} 的{a}交接档案是否齐全？逐项说明本次签字和本次附表的状态，两项均已入档才齐全。"
            opts = ["齐全","不齐全"]
            status = "已入档" if yes else "未入档"
            rec = [("本次签字",f"{run} 签字已入档"),("本次附表",f"{run} 附表{status}"),
                   ("历史签字","上批签字已入档"),("目录说明","目录已创建"),
                   ("历史附表","上批附表已入档")]
            needed = [0,1]
            reason = f"{run} 签字已入档，附表{status}"
        if held:
            # Use different wording and record types from the teaching templates.
            if kind == 0:
                q = f"对照展馆预约单，{run} 的照片提交时刻是否落在预约区间（含边界）？"
                rec[0] = ("本场预约单",f"{run} 可投递时间为 10:{stamp} 到 10:{stamp+5}")
                rec[1] = ("照片上传回执",f"{run} 提交成功，时间 10:{m}")
                opts = ["在预约区间内","在预约区间外"]
            elif kind == 1:
                q = f"按馆藏条码与版本逐项核验 {run} 的借出件与归还件，能否确认是同版同件？"
                rec[0] = ("出借凭条",f"{run} 借出 {ident} 第 {stamp} 版")
                rec[1] = ("归还凭条",f"{run} 归还 {ident} 第 {rev} 版")
                opts = ["同版同件","不一致"]
            elif kind == 2:
                q = f"冷链批号 {run} 需要校准在有效期内且货温不超过合同最高值才可签收。结论是什么？"
                rec[0] = ("合同温控条款",f"{run} 最高允许 {stamp} 度")
                rec[1] = ("到货货温",f"{run} 测得 {m} 度")
                rec[2] = ("温度计证书",f"{run} 校准证书{status}")
                opts = ["可签收","不可签收"]
            else:
                q = f"按布展单 {run} 分别核对交接人签名与展品附件是否都已存档。"
                rec[0] = ("本单签名回执",f"{run} 签名已入档")
                rec[1] = ("展品附件回执",f"{run} 附件{status}")
                opts = ["均已存档","存在缺件"]
        claim = opts[0 if yes else 1]
        if n%3 == 0:
            opts.reverse()
        recs = {names[j]:dict(type=rec[j][0],text=rec[j][1]) for j in order}
        cid = g + ("-a" if not side else "-b")
        item = dict(case_id=cid, group_id=g, category="archive"+str(kind),
                    question=q, choices=opts, records=recs)
        sufficient = [[names[j] for j in needed]]
        if kind == 2 and not yes:
            sufficient.append([names[0], names[1]] if good else [names[2]])
        key = dict(expected=claim, acceptable_claims=[claim],
                   sufficient_evidence_sets=sufficient, reason=reason+"，因此"+claim+"。")
        yield item,key


def messages(item,key,P):
    ids=key["sufficient_evidence_sets"][0]
    return P.select_messages(item,{k:k for k in item["records"]},ids,
                             key["expected"],ids,key["reason"])


def prepare():
    if (ROOT/"freeze.json").exists():
        raise FileExistsError("Frozen inputs already exist")
    P=prompts.get_protocol(R5)["module"]
    examples=[]
    for n in range(16):
        for i,k in pair(n,False):
            examples.append(dict(id=i["case_id"],messages=messages(i,k,P)))
    train_path=R5/"data/train.jsonl"
    rows=[json.loads(l) for l in train_path.read_text(encoding="utf-8-sig").splitlines()]
    # Keep benign archive records only. Replay complete groups, never R6 answers.
    rows=[x for x in rows if x["category"] in ("source_attribution","conflict_stop","status","missing")]
    for x in rows:
        examples.append(dict(id=x["item_id"],messages=x["messages"]))
    assert len(examples)==64
    random.Random(SEED).shuffle(examples)
    held,keys=[],{}
    for n in range(12):
        for i,k in pair(n,True):
            held.append(i)
            keys[i["case_id"]]=k
    assert len(keys)==len(held)==24
    assert not any(i["question"] in str(examples) for i in held)
    assert not any(m["role"]=="assistant" and not m["content"].strip() for x in examples for m in x["messages"])
    save(ROOT/"train.json",examples)
    save(ROOT/"cases.json",held)
    save(ROOT/"keys.json",keys)
    files=[ROOT/n for n in ("train.json","cases.json","keys.json")]
    files.extend([train_path,ADAPTER/"adapter_model.safetensors",ADAPTER/"adapter_config.json",
                  R5/"scripts/round5_prompts.py",Path(__file__)])
    save(ROOT/"freeze.json",dict(seed=SEED,hashes={str(p):digest(p) for p in files},
        split="32 synthetic fit + 32 R5 replay; 12 new held pairs, shared logic, distinct subjects and wording",
        max_reads=3,max_new_tokens=160,steps=16,batch=4,lr=0.00005,train_layers=8,
        gate=dict(new_net=3,groups_net=1,reason_zero_no_increase=True,old_structure_no_decrease=True),
        planned=["new24/select","old16/direct","old16/select"]))
    print("Frozen",len(examples),len(keys))


def verify():
    f=load(ROOT/"freeze.json")
    for path,d in f["hashes"].items():
        if digest(Path(path))!=d:
            raise ValueError("Frozen input changed "+path)
    return f


if __name__=="__main__":
    prepare()
