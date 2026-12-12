"""Continue R5 QLoRA on archive review, frozen lower layers, supervised positions only."""
import os
os.environ.setdefault("HF_HUB_OFFLINE","1")
import time
import re
import math
import torch
from .r7_data import ROOT, BASE, ADAPTER, SEED, load, save, verify, digest
from .backends.qwen import QwenBackend

def encode(tok, row):
    text = tok.apply_chat_template(row["messages"],tokenize=False,add_generation_prompt=False)
    ids = tok(text,add_special_tokens=False)["input_ids"]
    prefix=tok("<|im_start|>assistant\n",add_special_tokens=False)["input_ids"]
    stop=tok.convert_tokens_to_ids("<|im_end|>")
    supervision=[]
    replies=[m["content"] for m in row["messages"] if m["role"]=="assistant"]
    parts=[]
    for j in range(len(ids)):
        if ids[j:j+len(prefix)]!=prefix:
            continue
        start=j+len(prefix)
        end=ids.index(stop,start)
        parts.append(tok.decode(ids[start:end]))
        supervision.extend(range(start,end+1))
    if parts!=replies or not supervision or len(ids)>1200:
        raise ValueError((row["id"],len(ids),parts))
    return ids,supervision


def train(root=ROOT, check=verify):
    started=time.time()
    cfg=check()
    ROOT=root
    dest=ROOT/"candidate"
    if (ROOT/"train-result.json").exists():
        raise FileExistsError("Training completed. Preserve candidate.")
    torch.manual_seed(SEED)
    backend=QwenBackend(dict(name="R5",kind="qwen",base=str(BASE),adapter=str(ADAPTER)),{})
    backend.load()
    model,tok=backend.model,backend.tok
    cfg_sha=digest(ROOT/"freeze.json")
    rows=load(ROOT/"train.json")
    data=[encode(tok,row) for row in rows]
    print("data",len(data),"max tokens",max(len(x) for x,y in data),flush=True)
    model.requires_grad_(False)
    n_layers=model.config.num_hidden_layers
    trainable={}
    for k,p in model.named_parameters():
        m=re.search(r"\.layers\.(\d+)\.",k)
        if m and int(m[1])>=n_layers-cfg["train_layers"] and ".lora_" in k:
            p.data=p.data.float()
            p.requires_grad_(True)
            trainable[k]=p
    assert len(trainable)==14*cfg["train_layers"]
    assert all(p.requires_grad==(".lora_" in k and k in trainable) for k,p in model.named_parameters())
    model.train()
    model.config.use_cache=False
    if cfg.get("checkpointing"):
        model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant":False})
    params=list(trainable.values())
    initial=params[0].detach().clone()
    opt=torch.optim.AdamW(params,lr=cfg["lr"],weight_decay=0.0,foreach=False)
    state=ROOT/"last.pt"
    steps=[]
    def write_state():
        tmp=ROOT/"writing.pt"
        torch.save(dict(adapter={k:p.detach().cpu() for k,p in trainable.items()},
                        freeze=cfg_sha,optimizer=opt.state_dict(),steps=steps,
                        cpu=torch.get_rng_state(),cuda=torch.cuda.get_rng_state()),tmp)
        tmp.replace(state)
    if state.exists():
        ck=torch.load(state,map_location="cpu",weights_only=True)
        assert ck["freeze"]==cfg_sha
        with torch.no_grad():
            for k,p in trainable.items():
                p.copy_(ck["adapter"][k])
        opt.load_state_dict(ck["optimizer"])
        steps=ck["steps"]
        torch.set_rng_state(ck["cpu"])
        torch.cuda.set_rng_state(ck["cuda"])
        del ck
    print("training",len(params),sum(p.numel() for p in params),"resumed",len(steps),flush=True)
    def loss_of(ids,targets):
        # A causal model predicts token i at position i-1. Avoid the full
        # sequence x vocabulary logits tensor on the 8 GiB device.
        tokens=torch.tensor([ids],dtype=torch.long,device="cuda")
        pos=torch.tensor(targets,dtype=torch.long,device="cuda")
        logits=model(input_ids=tokens,use_cache=False,logits_to_keep=pos-1).logits
        return torch.nn.functional.cross_entropy(logits[0].float(),tokens[0,pos])
    size=cfg["batch"]
    assert len(data)==cfg["steps"]*size
    for i in range(len(steps),cfg["steps"]):
        now=time.time()
        opt.zero_grad(set_to_none=True)
        total=0.0
        for x,y in data[i*size:(i+1)*size]:
            loss=loss_of(x,y)
            (loss/size).backward()
            total+=loss.item()/size
            del loss
        norm=float(torch.nn.utils.clip_grad_norm_(params,1.0,error_if_nonfinite=True))
        if not math.isfinite(total) or norm<=0:
            raise ValueError("Invalid update")
        opt.step()
        torch.cuda.synchronize()
        steps.append(dict(step=i+1,loss=round(total,6),norm=round(norm,5),
                          seconds=round(time.time()-now,3),peak_gib=round(torch.cuda.max_memory_allocated()/2**30,3)))
        write_state()
        save(ROOT/"progress.json",steps)
        print(steps[-1],flush=True)
        if (ROOT/"STOP").exists():
            print("Stopped at a checkpoint",flush=True)
            return
    model.eval()
    if cfg.get("checkpointing"):
        model.gradient_checkpointing_disable()
    model.config.use_cache=True
    change=float((params[0].detach()-initial).abs().max())
    assert change>0
    model.save_pretrained(dest,safe_serialization=True)
    with torch.inference_mode():
        probe=loss_of(*data[0]).item()
    save(ROOT/"train-result.json",dict(source=digest(ADAPTER/"adapter_model.safetensors"),
         candidate=digest(dest/"adapter_model.safetensors"),freeze=cfg_sha,
         steps=steps,trainable=sum(p.numel() for p in params),layers=n_layers,
         probe_tensor=next(iter(trainable)),max_change=change,probe_loss=probe,
         supervised_tokens=sum(len(y) for x,y in data),max_length=max(len(x) for x,y in data),
         seconds_this_process=time.time()-started,source_code=digest(__import__("pathlib").Path(__file__))))
    print("saved",dest,flush=True)

if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument("--r8",action="store_true")
    if parser.parse_args().r8:
        from . import r8_data
        train(r8_data.ROOT,r8_data.verify)
    else:
        train()
