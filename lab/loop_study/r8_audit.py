"""Check the R8/R9/R10 deliverable against the recorded actions, including report links."""
import hashlib
import json
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from .r7_data import ADAPTER, digest, load, save
from .r7_results import collect, grade, summarize


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.links = []
        self.pairs = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.append(a["id"])
        if tag == "a":
            self.links.append(a["href"])
        if a.get("class") == "pair":
            self.pairs += 1


def tensors(path):
    with path.open("rb") as f:
        header = json.loads(f.read(int.from_bytes(f.read(8), "little")))
        content = f.read()
    return {k: hashlib.sha256(content[slice(*v["data_offsets"])]).hexdigest()
            for k, v in header.items() if k != "__metadata__"}


def tensor_audit(root, before=None):
    before = Path(before) if before else ADAPTER / "adapter_model.safetensors"
    after = root / "candidate/adapter_model.safetensors"
    t = load(root / "train-result.json")
    assert t["candidate"] == digest(after)
    if before.is_file():
        assert t["source"] == digest(before)
        x, y = tensors(before), tensors(after)
        assert x.keys() == y.keys()
        changed = {k for k in x if x[k] != y[k]}
        assert len(changed) == 112 and len(x) == 392
        assert changed == {k for k in x
                           if int(k.split(".layers.")[1].split(".")[0]) >= 20}
        return {"changed": len(changed), "unchanged": len(x) - len(changed)}
    return dict(t.get("tensor_audit") or {})


def audit(r9=False, r10=False):
    from . import r9_data, r10_data
    if r10:
        root, experiment = r10_data.ROOT, "R10"
        target = {"R9": 80, "R10": 80}
        before = Path("C:/deepseek/fwmap-qwen-r9/candidate/adapter_model.safetensors")
        pairs_expected = 80
    elif r9:
        root, experiment = r9_data.ROOT, "R9"
        target = {"B": 56, "R9": 56}
        before = None
        pairs_expected = 56
    else:
        from . import r8_data
        root, experiment = r8_data.ROOT, "R8"
        target = {"B": 56, "R8": 56, "R7": 24}
        before = None
        pairs_expected = 56
    folder = root / "report"
    pairs = collect(root, experiment)
    grade(pairs, root / "evaluation", experiment)
    scores = load(folder / "detail.json")
    assert [i["score"] for pair in pairs for i in pair] == scores
    assert len({i["resume_key"] for i in scores}) == len(scores) == sum(target.values())
    assert summarize(pairs, root) == load(folder / "metrics.json")
    counts = Counter()
    for pair in pairs:
        for i in pair:
            r, s, k = i["rec"], i["score"], i["key"]
            assert r["experiment"] == experiment and r["condition"] in target
            assert r["cache_reset_verified"]
            assert not r["backend_error_stage"]
            if r["mode"] == "select":
                assert set(r["visible"]) == set(r["reads"])
            a = r["final"]
            exact = any(sorted(a.get("citations", [])) == sorted(alt)
                        and set(alt) <= set(r["visible"])
                        for alt in k["sufficient_evidence_sets"])
            valid = bool(r["strict_json_ok"] and a.get("claim") == k["expected"] and exact
                         and s["reason_score"] == 2 and a.get("reason", "").strip())
            assert valid == bool(s["joint_pass_strict"])
            counts[r["condition"]] += 1
    assert dict(counts) == target
    parser = Links()
    parser.feed((folder / "compare.html").read_text(encoding="utf8"))
    parser.close()
    assert parser.pairs == pairs_expected
    assert len(set(parser.ids)) == len(parser.ids)
    assert all(href.startswith("#") and href[1:] in parser.ids
               for href in parser.links)
    ratings = load(root / "evaluation/ratings.json")
    report = dict(tensors=tensor_audit(root, before), rows=dict(counts),
                  strict_checks=len(scores), pairs=parser.pairs,
                  citation_links=len(parser.links), links_resolved=True,
                  ratings=len(ratings["grades"]),
                  review_sha256=digest(root / "review-guide.md"),
                  comparison_sha256=digest(folder / "compare.html"),
                  scores_sha256=digest(folder / "detail.json"))
    save(folder / "audit.json", report)
    print(report)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--r9", action="store_true")
    parser.add_argument("--r10", action="store_true")
    opts = parser.parse_args()
    audit(opts.r9, opts.r10)
