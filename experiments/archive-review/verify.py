"""Recompute counts and adoption gates from the public records, using only Python."""
from collections import Counter, defaultdict
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path
from statistics import median
import sys


def require(ok, where):
    if not ok:
        raise ValueError("Inconsistent evidence at " + str(where))


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def verify_reading(scores, published):
    for name in ("B", "R9"):
        rows = [r for r in scores if r["condition"] == name and r["dataset"] == "new24"]
        m = Counter()
        for r in rows:
            need = set(r["sufficient_evidence_sets"][0])
            seq = r["attempted_ids"]
            got = need <= set(seq[:2])
            done = need <= set(r["visible"])
            require(done == r["complete"] and got == r["first_two_complete"], r["case_id"])
            if r["category"] == "current":
                m["current_n"] += 1
                m["current_first_two"] += got
            if r["category"] == "three":
                m["triple_n"] += 1
                m["triple_complete"] += done
                m["premature_triple"] += not done and len(seq)<3 and r["termination"].startswith("submitted")
            m["complete_in_two"] += got
            m["stop_at_two"] += got and len(seq)==2 and r["termination"]=="submitted"
            m["continued_after_complete"] += done and need <= set(seq[:-1])
            m["extra_citation"] += bool(set(r["citations"]) - need)
        require(m["current_n"] == 12 and m["triple_n"] == 6, "case mix")
        require(dict(m) == published["reading"][name], "read diagnostics " + name)


def windows_digest(path):
    # The original reports were audited on Windows before Git EOL conversion.
    data = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    return sha256(data).hexdigest()


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.ids = set()

    def handle_starttag(self, name, attrs):
        a = dict(attrs)
        if name == "a":
            self.links.append(a["href"])
        if "id" in a:
            require(a["id"] not in self.ids, a["id"])
            self.ids.add(a["id"])


def recount(folder):
    candidate = folder.name.upper()
    expected = {"new24-select": ["B", candidate], "old16-direct": ["B", candidate],
                "old16-select": ["B", candidate]}
    if candidate == "R8":
        expected["new24-select"].append("R7")
    audit = read(folder / "audit.json")
    scores = read(folder / "detail.json")
    published = read(folder / "metrics.json")
    gate = read(folder / "training.json")["plan"]["gate"]
    for f, field in [("compare.html", "comparison_sha256"), ("detail.json", "scores_sha256")]:
        require(windows_digest(folder / f) == audit[field], f)
    links = Links()
    links.feed((folder / "compare.html").read_text(encoding="utf8"))
    links.close()
    require(len(links.links) == audit["citation_links"], "link count")
    require(all(x.startswith("#") and x[1:] in links.ids for x in links.links), "link target")
    results = defaultdict(Counter)
    groups = defaultdict(lambda: defaultdict(list))
    latencies = defaultdict(list)
    covered = defaultdict(set)
    answers = {}
    for row in scores:
        test = row["dataset"] + "-" + row["mode"]
        cond, cid = row["condition"], row["case_id"]
        key = (test, cond)
        require(cond in expected[test] and cid not in covered[key], (*key, cid))
        covered[key].add(cid)
        reference = (row["group_id"], row["expected"], row["sufficient_evidence_sets"])
        require(answers.setdefault((test, cid), reference) == reference, cid)
        alternatives = [set(x) for x in row["sufficient_evidence_sets"]]
        visible = set(row["visible"])
        cited = set(row["citations"])
        if row["mode"] == "select":
            require(set(row["reads"]) == visible and len(row["reads"]) <= 3, cid)
        complete = any(option <= visible for option in alternatives)
        correct = row["claim"] in (row["acceptable_claims"] or [row["expected"]])
        exact = cited in alternatives and cited <= visible
        structure = correct and exact and row["reason_nonempty"] and not row["forced_fail"]
        strict = structure and row["strict_json_ok"]
        joint = strict and row["reason_score"] == 2
        fields = dict(complete=complete, claim_ok=correct, citation_ok=exact,
                      structure_pass=structure, strict_structure_pass=strict,
                      joint_pass_strict=joint, strict_json_ok=row["strict_json_ok"])
        require(all(bool(row[k]) == v for k, v in fields.items()), (key, cid, "grading"))
        results[key].update(fields)
        results[key].update(n=1, zero=int(row["reason_score"] == 0))
        groups[key][row["group_id"]].append(joint)
        latencies[key].append(row["total_latency_s"])
    require(set(expected) == set(published["metrics"]), "test list")
    for test, names in expected.items():
        require(set(names) == set(published["metrics"][test]), test)
        for cond in names:
            key = (test, cond)
            m = results[key]
            require(m["n"] == (24 if test == "new24-select" else 16), key)
            require(covered[key] == covered[test, "B"], key)
            require(all(len(g) == 2 for g in groups[key].values()), key)
            m["groups"] = sum(all(g) for g in groups[key].values())
            m["median_s"] = round(median(latencies[key]), 3)
            require(all(published["metrics"][test][cond][k] == v for k, v in m.items()), key)
            print(f'{candidate} {test:13} {cond:2} strict {m["joint_pass_strict"]:2}/{m["n"]} groups {m["groups"]}')
    a = results["new24-select", "B"]
    b = results["new24-select", candidate]
    checks = dict(new_pass=b["joint_pass_strict"]-a["joint_pass_strict"] >= gate["new_net"],
                  group_pass=b["groups"]-a["groups"] >= gate["groups_net"],
                  zero_not_higher=b["zero"] <= a["zero"],
                  old_not_lower=all(results[t, candidate]["structure_pass"] >= results[t, "B"]["structure_pass"]
                                    for t in expected if t.startswith("old16")))
    require(checks == published["checks"] and all(checks.values()) == published["eligible"], "gate")
    if candidate == "R9":
        verify_reading(scores, published)
    print(f'{candidate} verified {len(scores)} records and {len(links.links)} links, eligible={all(checks.values())}')


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    for name in sys.argv[1:] or ["r7", "r8", "r9"]:
        require(name in ("r7", "r8", "r9"), name)
        recount(root / name)
