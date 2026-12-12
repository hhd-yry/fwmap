"""R9: weighted assistant supervision plus matched competing record-ID logits."""
from pathlib import Path
import os
os.environ.setdefault("HF_HUB_OFFLINE","1")
import re
import time
import json
import math
import torch
import torch.nn.functional as F
from .r7_data import BASE, ADAPTER, SEED, digest, save, load
from .r7_train import encode
from .r9_data import ROOT, verify
from .backends.qwen import QwenBackend


def annotate(tok,row,config):
    ids,targets=encode(tok,row)
    weights=[1.0]*len(targets)
    pairs=[]
    if "rejected" not in row:
        return ids,targets,weights,pairs
    replies=[m["content"] for m in row["messages"] if m["role"]=="assistant"]
    base=0
    for turn,raw in enumerate(replies):
        parsed=json.loads(raw)
        segments=tok(raw,add_special_tokens=False,return_offsets_mapping=True)
        offsets=segments["offset_mapping"]
        assert segments["input_ids"]==[ids[t] for t in targets[base:base+len(offsets)]]
        assert ids[targets[base+len(offsets)]]==tok.convert_tokens_to_ids("<|im_end|>")
        if turn==0 and row["ignore_first"]:
            for k in range(base,base+len(offsets)+1):
                weights[k]=0.0
        elif "read" in parsed:
            correct=parsed["read"]
            wrong=row["rejected"][turn]
            assert re.fullmatch("e[1-5]",correct) and re.fullmatch("e[1-5]",wrong)
            # Check by retokenizing the full alternative so an ambiguous split
            # can never silently put preference on punctuation or a later turn.
            alt=tok(raw.replace('"'+correct+'"','"'+wrong+'"'),add_special_tokens=False)["input_ids"]
            assert len(alt)==len(offsets)
            diff=[i for i,(a,b) in enumerate(zip(segments["input_ids"],alt)) if a!=b]
            assert len(diff)==1
            j=diff[0]
            assert tok.decode([alt[j]])==wrong[-1] and tok.decode([segments["input_ids"][j]])==correct[-1]
            weights[base+j]=config["weights"]["read"]
            pairs.append((base+j,alt[j]))
        else:
            claim=parsed["claim"]
            start=raw.index(claim,raw.index(":"))
            end=start+len(claim)
            lo,hi=raw.index("["),raw.index("]")
            citations=0
            for j,(a,b) in enumerate(offsets):
                if a<end and b>start:
                    weights[base+j]=config["weights"]["claim"]
                elif lo<a<hi and raw[a:b].isdigit():
                    weights[base+j]=config["weights"]["citation"]
                    citations+=1
            assert citations==len(parsed["citations"])
        base+=len(offsets)+1
    assert base==len(targets)
    assert len(pairs)==len(replies)-1-int(row["ignore_first"])
    return ids,targets,weights,pairs


def objective(logits,gold,weights,pairs,coefficient):
    loss=F.cross_entropy(logits,gold,reduction="none")
    ce=(loss*weights).sum()/weights.sum()
    if not pairs:
        return ce,ce.new_zeros(())
    index,negative=torch.tensor(pairs,device=logits.device).unbind(1)
    penalty=F.softplus(logits[index,negative]-logits[index,gold[index]]).mean()
    return ce+coefficient*penalty,penalty


def train():
    start=time.time()
    cfg=verify()
    freeze=digest(ROOT/"freeze.json")
    dest=ROOT/"candidate"
    if (ROOT/"train-result.json").exists():
        raise FileExistsError("Preserve completed candidate")
    torch.manual_seed(SEED)
    meta=load(ROOT.parent/"fwmap-qwen-r7/base-sha.json")
    backend=QwenBackend(dict(name="R5",kind="qwen",base=str(BASE),adapter=str(ADAPTER)),
                        {"models":{"qwen":{"weights_sha256":meta}}})
    backend.load()
    model,tok=backend.model,backend.tok
    data=[annotate(tok,r,cfg) for r in load(ROOT/"train.json")]
    counts={str(w):sum(a.count(w) for _,_,a,_ in data) for w in (0,1,2,3,4)}
    npairs=sum(len(p) for _,_,_,p in data)
    assert npairs==216 and counts["4"]==216 and counts["3"]==216
    print("target token counts",counts,"preference pairs",npairs,flush=True)
    model.requires_grad_(False)
    layers=model.config.num_hidden_layers
    params={}
    for k,p in model.named_parameters():
        m=re.search(r"\.layers\.(\d+)\.",k)
        if m and int(m[1])>=layers-cfg["train_layers"] and ".lora_" in k:
            p.data=p.data.float()
            p.requires_grad_(True)
            params[k]=p
    assert len(params)==112 and sum(p.numel() for p in params.values())==5767168
    initial=next(iter(params.values())).detach().clone()
    model.train()
    model.config.use_cache=False
    model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant":False})
    opt=torch.optim.AdamW(params.values(),lr=cfg["lr"],weight_decay=0,foreach=False)
    state=ROOT/"last.pt"
    steps=[]
    if state.exists():
        ck=torch.load(state,map_location="cpu",weights_only=True)
        assert ck["freeze"]==freeze
        with torch.no_grad():
            for k,p in params.items():
                p.copy_(ck["adapter"][k])
        opt.load_state_dict(ck["optimizer"])
        steps=ck["steps"]
        torch.set_rng_state(ck["cpu"])
        torch.cuda.set_rng_state(ck["cuda"])
        del ck

    def forward(example,probe=False):
        ids,targets,w,pairs=example
        x=torch.tensor([ids],device="cuda")
        positions=torch.tensor(targets,device="cuda")
        logits=model(input_ids=x,use_cache=False,logits_to_keep=positions-1).logits[0].float()
        gold=x[0,positions]
        if probe:
            return F.cross_entropy(logits,gold).item()
        return objective(logits,gold,torch.tensor(w,device="cuda"),pairs,cfg["preference"])

    batch=cfg["batch"]
    assert len(data)==batch*cfg["steps"]
    for n in range(len(steps),cfg["steps"]):
        now=time.time()
        opt.zero_grad(set_to_none=True)
        total=penalty=0.0
        for example in data[n*batch:(n+1)*batch]:
            loss,pref=forward(example)
            (loss/batch).backward()
            total+=loss.item()/batch
            penalty+=pref.item()/batch
            del loss,pref
        norm=float(torch.nn.utils.clip_grad_norm_(params.values(),1.0,error_if_nonfinite=True))
        if not math.isfinite(total) or norm<=0:
            raise ArithmeticError("invalid training step")
        opt.step()
        torch.cuda.synchronize()
        steps.append(dict(step=n+1,loss=round(total,6),ranking=round(penalty,6),norm=round(norm,5),
                          seconds=round(time.time()-now,3),peak_gib=round(torch.cuda.max_memory_allocated()/2**30,3)))
        tmp=ROOT/"writing.pt"
        torch.save(dict(adapter={k:p.detach().cpu() for k,p in params.items()},freeze=freeze,
                        optimizer=opt.state_dict(),steps=steps,cpu=torch.get_rng_state(),
                        cuda=torch.cuda.get_rng_state()),tmp)
        tmp.replace(state)
        save(ROOT/"progress.json",steps)
        print(steps[-1],flush=True)
        if (ROOT/"STOP").exists():
            return
    model.eval()
    model.gradient_checkpointing_disable()
    model.config.use_cache=True
    delta=float((next(iter(params.values())).detach()-initial).abs().max())
    assert delta>0 and any(s["ranking"]>0 for s in steps)
    with torch.inference_mode():
        probe=forward(data[0],True)
    model.save_pretrained(dest,safe_serialization=True)
    save(ROOT/"train-result.json",dict(source=digest(ADAPTER/"adapter_model.safetensors"),
        candidate=digest(dest/"adapter_model.safetensors"),freeze=freeze,
        steps=steps,trainable=sum(p.numel() for p in params.values()),layers=layers,
        max_change=delta,probe_loss=probe,weights=counts,preference_pairs=npairs,
        supervised_tokens=sum(counts.values())-counts["0"],max_length=max(len(x[0]) for x in data),
        seconds_this_process=time.time()-start,source_code=digest(Path(__file__))))
    print("Saved",dest,flush=True)


if __name__=="__main__":
    train()
