"""Check the R8 deliverable against the recorded actions, including report links."""
import hashlib
import json
from collections import Counter
from html.parser import HTMLParser
from .r7_data import ADAPTER, digest, load, save
from .r7_results import collect, grade, summarize
from .r8_data import ROOT, verify


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids=[]
        self.links=[]
        self.pairs=0

    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if "id" in a:
            self.ids.append(a["id"])
        if tag=="a":
            self.links.append(a["href"])
        if a.get("class")=="pair":
            self.pairs+=1


def tensors(path):
    with path.open("rb") as f:
        header=json.loads(f.read(int.from_bytes(f.read(8),"little")))
        content=f.read()
    return {k:hashlib.sha256(content[slice(*v["data_offsets"])]).hexdigest()
            for k,v in header.items() if k!="__metadata__"}


def tensor_audit():
    before=ADAPTER/"adapter_model.safetensors"
    after=ROOT/"candidate/adapter_model.safetensors"
    t=load(ROOT/"train-result.json")
    assert t["candidate"]==digest(after) and t["source"]==digest(before)
    x,y=tensors(before),tensors(after)
    assert x.keys()==y.keys()
    changed={k for k in x if x[k]!=y[k]}
    assert len(changed)==112 and len(x)==392
    assert changed=={k for k in x if int(k.split(".layers.")[1].split(".")[0])>=20}
    return {"changed":len(changed),"unchanged":len(x)-len(changed)}


def audit():
    verify()
    folder=ROOT/"report"
    pairs=collect(ROOT,"R8")
    grade(pairs,ROOT/"evaluation")
    scores=load(folder/"detail.json")
    assert [i["score"] for pair in pairs for i in pair]==scores
    assert len({i["resume_key"] for i in scores})==len(scores)==136
    assert summarize(pairs,ROOT)==load(folder/"metrics.json")
    counts=Counter()
    for pair in pairs:
        for i in pair:
            r,s,k=i["rec"],i["score"],i["key"]
            assert r["experiment"]=="R8" and r["condition"] in ("B","R7","R8")
            assert r["cache_reset_verified"]
            assert not r["backend_error_stage"]
            if r["mode"]=="select":
                assert set(r["visible"])==set(r["reads"])
            a=r["final"]
            exact=any(sorted(a.get("citations",[]))==sorted(alt)
                      and set(alt)<=set(r["visible"]) for alt in k["sufficient_evidence_sets"])
            valid=bool(r["strict_json_ok"] and a.get("claim")==k["expected"] and exact
                       and s["reason_score"]==2 and a.get("reason","").strip())
            assert valid==bool(s["joint_pass_strict"])
            counts[r["condition"]]+=1
    assert counts=={"B":56,"R8":56,"R7":24}
    parser=Links()
    parser.feed((folder/"compare.html").read_text(encoding="utf8"))
    parser.close()
    assert parser.pairs==56 and len(set(parser.ids))==len(parser.ids)
    assert all(href.startswith("#") and href[1:] in parser.ids for href in parser.links)
    report=dict(tensors=tensor_audit(),rows=counts,strict_checks=len(scores),pairs=parser.pairs,
                citation_links=len(parser.links),links_resolved=True,
                ratings=len(load(ROOT/"evaluation/ratings.json")["grades"]),
                review_sha256=digest(ROOT/"review-guide.md"),
                comparison_sha256=digest(folder/"compare.html"),scores_sha256=digest(folder/"detail.json"))
    save(folder/"audit.json",report)
    print(report)


if __name__=="__main__":
    audit()
