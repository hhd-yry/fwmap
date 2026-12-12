"""Run the offline archive comparison in batches without sharing chat state."""
from concurrent.futures import ThreadPoolExecutor, Future
from queue import Queue
from pathlib import Path
import argparse
import time
from .r7_data import ROOT, BASE, ADAPTER, SEED, load, save, digest, verify, cases, prompts
from .backends.qwen import QwenBackend
from .run import run_session


def bank(root=ROOT, template="R7"):
    old=cases.load_offline("old16")
    new=[cases._make_case(dataset="new24", template=template,mode_policy=["select"],**item)
         for item in load(root/"cases.json")]
    return ([(c,"select") for c in new] +
            [(c,m) for m in ("direct","select") for c in old["cases"]])


def generate_batch(b, requests):
    torch=b._torch
    tok=b.tok
    tok.padding_side="left"
    rendered=[tok.apply_chat_template(msg, tokenize=False, add_generation_prompt=True)
              for msg,future in requests]
    inp=tok(rendered,return_tensors="pt",padding=True).to("cuda")
    lengths=inp["attention_mask"].sum(dim=1).tolist()
    with torch.inference_mode():
        out=b.model.generate(**inp,max_new_tokens=160,do_sample=False,
                             pad_token_id=tok.eos_token_id, use_cache=True)
    answers=out[:,inp["input_ids"].shape[1]:].tolist()
    results=[]
    for seq,n in zip(answers,lengths):
        if tok.eos_token_id in seq:
            seq=seq[:seq.index(tok.eos_token_id)+1]
        results.append(dict(raw=tok.decode(seq,skip_special_tokens=True),
                            prompt_tokens=n,new_tokens=len(seq)))
    return results


class Stream:
    kind="qwen"

    def __init__(self,q,b):
        self.q=q
        self.b=b
        self.n=0

    def generate(self,messages,phase="answer"):
        self.n+=1
        future=Future()
        self.q.put((messages,future))
        return future.result()

    def reset_between_cases(self):
        assert not self.n

    def identity(self):
        return dict(self.b.identity(),cache_reset_verified=True,
                    cache_stats=dict(generates=self.n,input_ids_rebuilt=self.n,
                                     past_key_values_passed=0,kv_cache_reused_across_turns=0),
                    note="R7 离线批量对照。每回合按各题历史重新构造输入，左侧填充，不跨轮保留缓存。")

    def vram_peak(self):
        return self.b.vram_peak()


def run_group(b,jobs,protocol,condition,manifest):
    # One host session per sample, one GPU owner. Wait for every live host
    # to either finish or request its next generation. No partial history reuse.
    q=Queue()
    def session(case,mode):
        try:
            return run_session(Stream(q,b),case,mode,protocol,condition=condition,
                               manifest=manifest,seed=SEED,deadline=time.time()+1200)
        finally:
            q.put(None)
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        handles=[pool.submit(session,*job) for job in jobs]
        active=len(jobs)
        while active:
            items=[q.get() for _ in range(active)]
            pending=[i for i in items if i is not None]
            active=len(pending)
            if not active:
                break
            started=time.time()
            try:
                values=generate_batch(b,pending)
                latency=round(time.time()-started,4)
                for (_,future),value in zip(pending,values):
                    future.set_result(dict(value,latency_s=latency))
            except BaseException as exc:
                for _,future in pending:
                    if not future.done():
                        future.set_exception(exc)
                raise
        return [h.result() for h in handles]


def evaluate(name,width,experiment="R7"):
    if experiment=="R9":
        from . import r9_data
        r9_data.verify()
        root=r9_data.ROOT
    elif experiment=="R8":
        from . import r8_data
        r8_data.verify()
        root=r8_data.ROOT
    else:
        verify()
        root=ROOT
    protocol=prompts.get_protocol()
    prompts.assert_frozen(protocol)
    assert protocol["read_budget"]==3 and protocol["max_new_tokens"]==160
    previous=experiment=="R8" and name=="R7"
    a=ADAPTER if name=="B" else (ROOT if previous else root)/"candidate"
    train=load(root/"train-result.json")
    assert train["freeze"]==digest(root/"freeze.json")
    expected=load(ROOT/"train-result.json")["candidate"] if previous else train["source" if name=="B" else "candidate"]
    assert digest(a/"adapter_model.safetensors")==expected
    jobs=bank(root,experiment)
    assert len(jobs)==56
    if previous:
        jobs=[job for job in jobs if job[0]["dataset"]=="new24"]
        assert len(jobs)==24
    condition=dict(name=name,kind="qwen",base=str(BASE),adapter=str(a),use_adapter=True)
    folder=root/"evaluation"/name
    meta=folder/"manifest.json"
    weights=root/"base-sha.json"
    if not weights.exists():
        baseline=ROOT/"base-sha.json"
        save(weights,load(baseline) if baseline.exists() else
             {p.name:digest(p) for p in sorted(BASE.glob("*.safetensors"))})
    manifest=dict(experiment=experiment,condition=condition,protocol=prompts.protocol_summary(protocol),
                  decoding=dict(max_new_tokens=160,do_sample=False),batch_size=width,
                  models={"qwen":{"weights_sha256":load(weights)}},
                  model_sha=digest(a/"adapter_model.safetensors"),freeze=train["freeze"],
                  script=digest(Path(__file__)),old_sha=digest(Path(cases.load_offline("old16")["inputs"][0]["path"])))
    if meta.exists():
        if load(meta)!=manifest:
            raise ValueError("Manifest drift")
    else:
        save(meta,manifest)
    b=QwenBackend(condition,manifest,seed=SEED)
    identity=b.load()
    print(name,identity["adapter_weight_sha256"],flush=True)
    assert identity["adapter_weight_sha256"]==manifest["model_sha"]
    if name==experiment:
        from .r7_train import encode
        import torch
        ids,positions=encode(b.tok,load(root/"train.json")[0])
        x=torch.tensor([ids],device="cuda")
        idx=torch.tensor(positions,device="cuda")
        with torch.inference_mode():
            logits=b.model(x,use_cache=False,logits_to_keep=idx-1).logits
            loss=torch.nn.functional.cross_entropy(logits[0].float(),x[0,idx]).item()
        del logits
        save(folder/"reload.json",dict(probe_before=train["probe_loss"],probe_after=loss,
                                      absolute_difference=abs(loss-train["probe_loss"])))
        assert abs(loss-train["probe_loss"])<0.002
    for j in range(0,len(jobs),width):
        if (root/"STOP").exists():
            return
        group=jobs[j:j+width]
        paths=[folder/"runs"/f"{case['case_id']}-{m}.json" for case,m in group]
        if all(p.exists() for p in paths):
            continue
        if any(p.exists() for p in paths):
            raise RuntimeError("Partial group on disk; preserve original evidence")
        rows=run_group(b,group,protocol,condition,manifest)
        for p,row in zip(paths,rows):
            save(p,row)
        print(name,j+len(rows),[i["termination"] for i in rows],rows[0]["vram"],flush=True)
        if any(x["termination"] in ("host_error","backend_error") for x in rows):
            raise RuntimeError("Host or backend failed; diagnostic saved")


if __name__=="__main__":
    arg=argparse.ArgumentParser()
    arg.add_argument("condition",choices=["B","R7","R8","R9"])
    arg.add_argument("--experiment",choices=["R7","R8","R9"],default="R7")
    arg.add_argument("--width",type=int,choices=[1,2,4],default=4)
    opts=arg.parse_args()
    if opts.condition not in ("B",opts.experiment) and (opts.experiment,opts.condition)!=("R8","R7"):
        arg.error("condition is not in the frozen plan")
    evaluate(opts.condition,opts.width,opts.experiment)
