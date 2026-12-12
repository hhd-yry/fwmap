"""R8 offline evidence selection. Contrast tests use unseen archive subjects."""
from pathlib import Path
import json
import random
from .r7_data import ADAPTER, R5, SEED, digest, load, prompts, save

ROOT = Path("C:/deepseek/fwmap-qwen-r8")


def pair(n, held):
    rng = random.Random(81020 + n + 1000 * held)
    tag = ("LM" if held else "DK") + str(100 + n)
    group = ("check" if held else "demo") + f"-{n+1:02d}"
    order = list(range(5))
    rng.shuffle(order)
    ids = ["e" + str(order.index(j) + 1) for j in range(5)]
    x = rng.randrange(12, 42)
    swap = rng.randrange(2)
    for variant in (0, 1):
        yes = variant == swap
        kind = n % 4
        if kind == 0:
            subject = "入场券" if held else "借书卡"
            q = f"核对 {tag} 的{subject}核销时刻是否在有效期内，包含两个端点。"
            opts = ["有效期内", "有效期外"]
            tm = x + (2 if yes else 9)
            rows = [("本期有效时段", f"{tag} 从 14:{x} 到 14:{x+5}"),
                    ("核销流水", f"{tag} 于 14:{tm} 核销"),
                    ("副本目录属性", "目录已创建"), ("上期有效时段", "上期为 13:00 至 13:05"),
                    ("本期发放时刻", f"{tag} 于 13:56 发放")]
            reason = f"{tag} 有效时段为 14:{x} 至 14:{x+5}，核销时刻为 14:{tm}"
        elif kind == 1:
            subject = "装订批次" if held else "工单归档"
            q = f"{tag} 的{subject}要求清单、签名、附表均已存档。请分别说明三项情况再判断。"
            opts = ["齐备", "有缺项"]
            change = n // 4 % 3
            state = ["已存档" if yes or i != change else "未存档" for i in range(3)]
            rows = [(k + "回执", f"{tag} {k}{s}") for k,s in zip(["清单","签名","附表"],state)]
            rows += [("历史签名","上次已签名"), ("目录属性","本次目录已建")]
            reason = f"{tag} 清单{state[0]}，签名{state[1]}，附表{state[2]}"
        elif kind == 2:
            subject = "样本柜" if held else "交接箱"
            q = f"核对 {tag} 的{subject}，按本次登记和本次复点的编号、数量逐项说明是否相符。"
            opts = ["相符", "不相符"]
            num = x if yes else x+1
            rows = [("本次登记",f"{tag} 编号 P{x}，数量 {x}"),
                    ("本次复点",f"{tag} 编号 P{x}，数量 {num}"),
                    ("历史签字","上批已签字"),("旧版登记","上批登记 6 件"),("目录属性","目录存在")]
            reason = f"登记和复点编号均为 P{x}，数量分别为 {x} 和 {num}"
        else:
            subject = "打印作业" if held else "磁盘快照"
            q = f"{tag} 的{subject}必须同时满足审批通过、实际用量不超配额。逐项说明审批、配额和用量。"
            opts = ["满足要求", "不满足要求"]
            approved = "未通过" if not yes and n//4 % 2 == 0 else "通过"
            used = x-1 if yes or approved=="未通过" else x+1
            rows = [("本次配额",f"{tag} 限额 {x}"),("本次实际用量",f"{tag} 实际 {used}"),
                    ("本次审批结果",f"{tag} 审批{approved}"),("历史审批","前次通过"),
                    ("旧版配额","先前限额为 80")]
            reason = f"{tag} 审批{approved}，配额为 {x}，实际用量为 {used}"
        # Holdout changes both the record titles and the actual question wording.
        if held:
            names, q = [
                (["当天票面时限","闸机登记时间","存放目录","昨日时限","出票时间"],
                 f"入场券 {tag} 的闸机记录是否落在当天票面起止时间之间？端点也有效。"),
                (["文件索引","校对人签字","增补页","往期索引","目录时间"],
                 f"检查装订批次 {tag} 的文件索引、校对人签字与增补页，逐项报告存放状态，三项存齐才算齐备。"),
                (["领用凭据","归还凭据","历史签字","前次领用","目录信息"],
                 f"本次样本柜 {tag} 的领用和归还是否相符？请分别说明柜号和件数。"),
                (["纸张额度","实际页数","主管授权","上次授权","旧额度"],
                 f"打印任务 {tag} 的主管授权是否通过，所用页数是否超额？列出授权状态、额度和实际页数，两项都合规才满足要求。")
            ][kind]
            rows = [(names[j],s.replace("清单","文件索引").replace("签名","校对人签字")
                     .replace("附表","增补页").replace("审批","授权").replace("核销","入场"))
                    for j,(_,s) in enumerate(rows)]
            if kind==1:
                rows[3:]=[(names[3],"上批文件索引已存档"),(names[4],"目录建立于昨日")]
            if kind==3:
                rows[3]=(names[3],"上次授权通过")
        claim = opts[0 if yes else 1]
        if n%3 == 0:
            opts.reverse()
        need = ids[:2 + kind%2]
        # Contrast reading a plausible but irrelevant observation with reading
        # a mandatory third record. Distractors are never injected at runtime.
        reads = need.copy()
        if kind%2 == 0:
            reads.insert(n//2 % 3, ids[2 if n%8 < 4 else 4])
        item = dict(case_id=group+("-a" if variant==0 else "-b"),group_id=group,
                    category="archive"+str(kind),question=q,choices=opts,
                    records={ids[j]:dict(type=rows[j][0],text=rows[j][1]) for j in order})
        key = dict(expected=claim,acceptable_claims=[claim],sufficient_evidence_sets=[need])
        if not held:
            key.update(reads=reads, reason=reason+"，因此"+claim+"。")
        yield item, key


def prepare():
    if (ROOT/"freeze.json").exists():
        raise FileExistsError("R8 already frozen")
    P=prompts.get_protocol(R5)["module"]
    train=[]
    for n in range(16):
        for i,k in pair(n,False):
            msgs=P.select_messages(i,{e:e for e in i["records"]},k["reads"],k["expected"],
                                   k["sufficient_evidence_sets"][0],k["reason"])
            train.append({"id":i["case_id"],"messages":msgs})
    path=R5/"data/train.jsonl"
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        x=json.loads(line)
        if x["category"] in ("source_attribution","conflict_stop","status","missing"):
            train.append({"id":x["item_id"],"messages":x["messages"]})
    random.Random(SEED).shuffle(train)
    held, keys=[],{}
    for n in range(12):
        for i,k in pair(n,True):
            held.append(i)
            keys[i["case_id"]]=k
    assert len(train)==64 and len(keys)==24
    for row in train:
        msg=row["messages"]
        reads=[json.loads(m["content"])["read"] for m in msg[:-1] if m["role"]=="assistant"]
        assert len(set(reads))==len(reads)<=3
        assert set(json.loads(msg[-1]["content"])["citations"])<=set(reads)
    assert all(i["question"] not in str(train) for i in held)
    files=[]
    for name,value in (("train",train),("cases",held),("keys",keys)):
        files.append(ROOT/(name+".json"))
        save(files[-1],value)
    files.extend([path,ADAPTER/"adapter_model.safetensors",ADAPTER/"adapter_config.json",
                  R5/"scripts/round5_prompts.py",Path(__file__),Path(__file__).with_name("r7_train.py")])
    save(ROOT/"freeze.json",dict(seed=SEED,hashes={str(p):digest(p) for p in files},
         split="16 ignore-one, 16 require-three, 32 R5 replay; 12 new pairs with held-out wording, same logic",
         max_reads=3,max_new_tokens=160,steps=16,batch=4,lr=0.00005,train_layers=8,
         checkpointing=True,gate=dict(new_net=3,groups_net=1,reason_zero_no_increase=True,
                                      old_structure_no_decrease=True),
         planned=["B and R8: new24/select + old16/direct + old16/select",
                  "R7: new24/select only, descriptive comparison"]))
    print("Frozen R8",len(train),len(held))


def verify():
    f=load(ROOT/"freeze.json")
    for path,d in f["hashes"].items():
        if digest(Path(path))!=d:
            raise ValueError("R8 input changed: "+path)
    return f


if __name__=="__main__":
    prepare()
