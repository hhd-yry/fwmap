"""Non-destructive diagnostic check. Refuse changes in previously published scores."""
from collections import Counter
from pathlib import Path
from .score import score_run
from .r7_data import ROOT, save, load, digest

def replay(source):
    summary={}
    changed=[]
    for batch in ("dev","fixed","accept"):
        folder=source/batch
        archived=load(folder/"score-detail.json")
        before={x["resume_key"]:x for x in archived["per_run"]}
        records=[]
        for p in sorted((folder/"runs").glob("*.json")):
            t=load(p)
            x=before[t["resume_key"]]
            key={k:x[k] for k in ("acceptable_claims","expected","sufficient_evidence_sets")}
            case=dict(dataset=t["dataset"],case_id=t["case_id"],
                      records=dict.fromkeys(t["visible"]),choices=x["acceptable_claims"])
            y=score_run(t,case,key,reason_score=x["reason_score"],require_strict_json=True)
            # The frozen delivery stores only accepted claims, not all original options.
            # Keep the originally computed first-submission flag in this diagnostic copy.
            fields=("claim_ok","citation_ok","structure_pass","strict_structure_pass",
                    "joint_pass_strict","reason_score","strict_json_ok")
            for k in fields:
                if y[k]!=x[k]:
                    raise ValueError((p,k,x[k],y[k]))
            diff={k:[x[k],y[k]] for k in ("missing_read","read_but_uncited","extra") if x[k]!=y[k]}
            if diff:
                changed.append(dict(batch=batch,condition=x["condition"],case_id=x["case_id"],
                                    mode=t["mode"],change=diff))
            records.append({**x,**{k:y[k] for k in ("diagnostic_evidence_set","missing_read","read_but_uncited","extra")}})
        if len(before)!=len(records) or {i["resume_key"] for i in records}!=set(before):
            raise ValueError("incomplete "+batch)
        summary[batch]=dict(count=len(records),sha256=digest(folder/"score-detail.json"))
        save(ROOT/"diagnostic"/(batch+".json"),records)
    result=dict(batches=summary,changed=changed,score_changes=0)
    save(ROOT/"diagnostic"/"summary.json",result)
    print(summary,len(changed),"diagnoses changed, 0 score changes")

if __name__=="__main__":
    replay(Path(__file__).resolve().parents[2]/"out/loop-study")
