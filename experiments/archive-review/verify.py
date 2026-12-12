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
                m["premature_triple"] += not done and len(seq) < 3 and r["termination"].startswith("submitted")
            m["complete_in_two"] += got
            m["stop_at_two"] += got and len(seq) == 2 and r["termination"] == "submitted"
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


def _metric_from_rows(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row["group_id"]].append(bool(row["joint_pass_strict"]))
    return dict(n=len(rows),
                complete=sum(bool(r["complete"]) for r in rows),
                claim_ok=sum(bool(r["claim_ok"]) for r in rows),
                citation_ok=sum(bool(r["citation_ok"]) for r in rows),
                strict_structure_pass=sum(bool(r["strict_structure_pass"]) for r in rows),
                structure_pass=sum(bool(r["structure_pass"]) for r in rows),
                joint_pass_strict=sum(bool(r["joint_pass_strict"]) for r in rows),
                strict_json_ok=sum(bool(r["strict_json_ok"]) for r in rows),
                groups=sum(all(g) for g in groups.values()),
                zero=sum(r["reason_score"] == 0 for r in rows),
                stages=dict(Counter(r["stage"] for r in rows)),
                median_s=round(median(r["total_latency_s"] for r in rows), 3))


def _diag_from_rows(rows):
    out = {}
    for name in ("R9", "R10"):
        rr = [r for r in rows if r["condition"] == name]
        three = [r for r in rr if r["category"] == "three"]
        time_ = [r for r in rr if r["category"] == "time"]
        current = [r for r in rr if r["category"] == "current"]
        by_type = {}
        for t in ("same_hour", "cross_hour", "cross_date", "at_start", "at_end"):
            tt = [r for r in time_ if r["time_type"] == t]
            by_type[t] = dict(n=len(tt),
                              claim_ok=sum(bool(r["claim_ok"]) for r in tt),
                              joint=sum(bool(r["joint_pass_strict"]) for r in tt))
        misjudged = [dict(case_id=r["case_id"], time_type=r["time_type"],
                          start=r["time_start"], end=r["time_end"],
                          actual=r["time_actual"], claim=r["claim"],
                          expected=r["expected"])
                     for r in time_ if not r["claim_ok"]]
        out[name] = dict(
            three=dict(n=len(three),
                       read_all=sum(bool(r["complete"]) for r in three),
                       cite_all=sum(bool(r["cite_all"]) for r in three),
                       explain_all=sum(bool(r["explain_all"]) for r in three),
                       strict=sum(bool(r["joint_pass_strict"]) for r in three),
                       complete_but_missing_cite=sum(
                           bool(r["complete"]) and not r["cite_all"] for r in three),
                       cited_but_missing_explain=sum(
                           bool(r["cite_all"]) and not r["explain_all"] for r in three)),
            time=dict(n=len(time_),
                      claim_ok=sum(bool(r["claim_ok"]) for r in time_),
                      strict=sum(bool(r["joint_pass_strict"]) for r in time_),
                      by_type=by_type, misjudged=misjudged),
            current=dict(n=len(current),
                         first_two_complete=sum(
                             bool(r["first_two_complete"]) for r in current),
                         submitted_after_two=sum(
                             bool(r["submitted_after_two"]) for r in current),
                         history_misuse=sum(bool(r["history_misuse"])
                                            for r in current),
                         extra_citation=sum(bool(r["extra"]) for r in current)),
            format=dict(strict_json_fail=sum(not r["strict_json_ok"] for r in rr),
                        unscored=sum(r["reason_score"] is None for r in rr),
                        zero=sum(r["reason_score"] == 0 for r in rr),
                        extra_citations=sum(bool(r["extra"]) for r in rr),
                        median_s=round(median(r["total_latency_s"] for r in rr), 3),
                        peak_vram=max(r["vram_peak_gib"] for r in rr)))
    return out


def _cross_from_rows(rows):
    new = [r for r in rows if r["dataset"] == "new48"]
    by_case = defaultdict(dict)
    for r in new:
        by_case[r["case_id"]][r["condition"]] = bool(r["joint_pass_strict"])
    counter = Counter()
    groups = defaultdict(lambda: {"R9": True, "R10": True})
    for cid, v in by_case.items():
        require(set(v) == {"R9", "R10"}, cid)
        b, c = v["R9"], v["R10"]
        counter["both" if b and c else "only_r9" if b else
                "only_r10" if c else "neither"] += 1
        gid = cid.rsplit("-", 1)[0]
        groups[gid]["R9"] &= b
        groups[gid]["R10"] &= c
    return dict(n=len(by_case), both=counter["both"], only_r9=counter["only_r9"],
                only_r10=counter["only_r10"], neither=counter["neither"],
                net=counter["only_r10"] - counter["only_r9"],
                groups_both=sum(1 for g in groups.values()
                                if g["R9"] and g["R10"]),
                groups_only_r9=sum(1 for g in groups.values()
                                   if g["R9"] and not g["R10"]),
                groups_only_r10=sum(1 for g in groups.values()
                                    if g["R10"] and not g["R9"]),
                groups_neither=sum(1 for g in groups.values()
                                   if not g["R9"] and not g["R10"]))


def recount_r10(folder):
    expected = {"new48-select": ["R9", "R10"],
                "old16-direct": ["R9", "R10"],
                "old16-select": ["R9", "R10"]}
    sizes = {"new48-select": 48, "old16-direct": 16, "old16-select": 16}
    audit = read(folder / "audit.json")
    scores = read(folder / "detail.json")
    published = read(folder / "metrics.json")
    training = read(folder / "training.json")
    gate = training["plan"]["gate"]
    for f, field in [("compare.html", "comparison_sha256"),
                     ("detail.json", "scores_sha256")]:
        require(windows_digest(folder / f) == audit[field], f)
    links = Links()
    links.feed((folder / "compare.html").read_text(encoding="utf8"))
    links.close()
    require(len(links.links) == audit["citation_links"], "link count")
    require(all(x.startswith("#") and x[1:] in links.ids for x in links.links),
            "link target")
    require(audit["pairs"] == 80 and audit["strict_checks"] == 160, "pair count")
    require(audit["rows"] == {"R9": 80, "R10": 80}, "row count")
    require(audit["tensors"]["changed"] == 112 and
            audit["tensors"]["unchanged"] == 280, "tensor count")
    results = defaultdict(Counter)
    groups = defaultdict(lambda: defaultdict(list))
    latencies = defaultdict(list)
    covered = defaultdict(set)
    references = {}
    prompts = {}
    seen = set()
    for row in scores:
        test = row["dataset"] + "-" + row["mode"]
        cond, cid = row["condition"], row["case_id"]
        require(test in expected and cond in expected[test], (test, cond))
        key = (test, cid)
        require((test, cond, cid) not in seen, (*key, "duplicate"))
        seen.add((test, cond, cid))
        reference = (row["group_id"], row["expected"],
                     json.dumps(row["sufficient_evidence_sets"], sort_keys=True))
        require(references.setdefault(key, reference) == reference, cid)
        require(row.get("prompt_sha256"), "prompt sha missing " + cid)
        require(prompts.setdefault(key, row["prompt_sha256"]) == row["prompt_sha256"],
                "prompt drift " + cid)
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
        require(all(bool(row[k]) == v for k, v in fields.items()),
                (key, cid, "grading"))
        results[(test, cond)].update(fields)
        results[(test, cond)].update(n=1, zero=int(row["reason_score"] == 0))
        groups[(test, cond)][row["group_id"]].append(joint)
        latencies[(test, cond)].append(row["total_latency_s"])
        covered[(test, cond)].add(cid)
        require(row["reason_nonempty"] == (row["reason_score"] is not None),
                ("reason score presence", cid))
        if row["reason_nonempty"]:
            require(row["reason_score"] in (0, 1, 2), ("reason score", cid))
        require(bool(row["cite_all"]) == (cited == alternatives[0]), cid)
        require(bool(row["explain_all"]) == (row["reason_score"] == 2), cid)
        require(bool(row["history_misuse"]) ==
                bool(cited & set(row["history_ids"])), cid)
        require(bool(row["first_two_complete"]) ==
                (set(row["sufficient_evidence_sets"][0]) <=
                 set(row["attempted_ids"][:2])), cid)
    require(len(scores) == 160 and len(seen) == 160, "record count")
    require(set(expected) == set(published["metrics"]), "test list")
    for test, names in expected.items():
        require(set(names) == set(published["metrics"][test]), test)
        for cond in names:
            key = (test, cond)
            m = results[key]
            require(m["n"] == sizes[test], key)
            require(covered[key] == covered[(test, "R9")], key)
            require(all(len(g) == 2 for g in groups[key].values()), key)
            m["groups"] = sum(all(g) for g in groups[key].values())
            m["median_s"] = round(median(latencies[key]), 3)
            require(all(published["metrics"][test][cond][k] == v
                        for k, v in m.items()
                        if k in published["metrics"][test][cond]), (key, "metric"))
            print(f'R10 {test:13} {cond:3} strict {m["joint_pass_strict"]:2}/'
                  f'{m["n"]} groups {m["groups"]}')
    rows = [r for r in scores if r["dataset"] == "new48"]
    for cat in ("three", "time", "current"):
        for cond in ("R9", "R10"):
            got = _metric_from_rows([r for r in rows if r["category"] == cat
                                     and r["condition"] == cond])
            pub = published["categories"][cat][cond]
            require(got == pub, ("category", cat, cond))
    cross = _cross_from_rows(rows)
    require(cross == published["cross"], "cross tab")
    new = published["metrics"]["new48-select"]
    b, c = new["R9"], new["R10"]
    categories = published["categories"]
    d = lambda cat: categories[cat]["R10"]["joint_pass_strict"] - \
        categories[cat]["R9"]["joint_pass_strict"]
    checks = dict(
        new_pass=c["joint_pass_strict"] - b["joint_pass_strict"] >= gate["new_net"],
        three_pass=d("three") >= gate["three_net"],
        time_pass=d("time") >= gate["time_net"],
        current_pass=d("current") >= gate["current_net"],
        group_pass=c["groups"] - b["groups"] >= gate["groups_net"],
        zero_not_higher=c["zero"] <= b["zero"],
        json_fail_not_higher=(c["n"] - c["strict_json_ok"]) <=
        (b["n"] - b["strict_json_ok"]),
        old_not_lower=all(
            published["metrics"][t]["R10"]["strict_structure_pass"] >=
            published["metrics"][t]["R9"]["strict_structure_pass"]
            for t in ("old16-direct", "old16-select")))
    require(checks == published["checks"], "gate checks")
    require(published["eligible"] == all(checks.values()), "eligible")
    diag = _diag_from_rows(rows)
    require(diag == published["diagnostics"], "diagnostics")
    lookup = {(r["dataset"], r["case_id"], r["mode"], r["condition"]):
              bool(r["joint_pass_strict"]) for r in rows}
    regress = sorted(
        [dict(case_id=r["case_id"], mode=r["mode"], category=r["category"])
         for r in rows
         if r["condition"] == "R9" and
         lookup[(r["dataset"], r["case_id"], r["mode"], "R9")] and
         not lookup[(r["dataset"], r["case_id"], r["mode"], "R10")]],
        key=lambda x: (x["case_id"], x["mode"]))
    published_regress = sorted(published["regressions"],
                               key=lambda x: (x["case_id"], x["mode"]))
    require(regress == published_regress, "regressions")
    require(audit["ratings"] > 0, "ratings")
    print("R10 reason scores and reason text are AI-anonymous-review fields; "
          "strict_json_ok/termination/visible/reads/citations are run-record fields; "
          "expected/sufficient sets come from the frozen answer keys; structure, "
          "joint, group and gate values are recomputed here.")
    print(f"R10 verified {len(scores)} records and {len(links.links)} links, "
          f"eligible={all(checks.values())}")


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    for name in sys.argv[1:] or ["r7", "r8", "r9"]:
        require(name in ("r7", "r8", "r9", "r10"), name)
        if name == "r10":
            recount_r10(root / name)
        else:
            recount(root / name)
