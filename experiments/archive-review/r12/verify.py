"""R12 独立复算：只依赖标准库，从逐题记录、参考键与已登记理由分重算。

不导入 lab.loop_study 的生产评分函数，也不直接采用汇总值作为复算值。
"""
from collections import Counter, defaultdict
from hashlib import sha256
from html.parser import HTMLParser
import csv
import json
from pathlib import Path
import sys


def require(ok, where):
    if not ok:
        raise ValueError("Inconsistent evidence at " + str(where))


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.ids = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a":
            self.links.append(a.get("href"))
        if "id" in a:
            self.ids.append(a["id"])


def strict(row, ref):
    if not row.get("auto") or not row.get("strict"):
        return False
    answer = row.get("answer")
    if not isinstance(answer, dict):
        return False
    claim = answer.get("claim")
    cites = answer.get("citations")
    if not isinstance(cites, list) or len(cites) != len(set(cites)):
        return False
    alternatives = [set(x) for x in ref["sufficient_sets"]]
    claim_ok = claim in (ref.get("acceptable_claims") or [ref["expected_claim"]])
    cite_ok = set(cites) in alternatives and set(cites) <= set(row.get("visible") or [])
    return bool(claim_ok and cite_ok and row.get("reason_score") == 2)


def recompute(rows, refs, thresholds):
    by_case = defaultdict(dict)
    for row in rows:
        by_case[row["case_id"]][row["condition"]] = row
    answerable = [cid for cid in by_case
                  if refs[cid]["answerability"] == "answerable"]
    insufficient = [cid for cid in by_case
                    if refs[cid]["answerability"] != "answerable"]
    groups = defaultdict(list)
    for cid in by_case:
        groups[by_case[cid]["A"]["group_id"]].append(cid)
    success = {(cid, cond): strict(by_case[cid][cond], refs[cid])
               for cid in by_case for cond in ("A", "B", "C")}
    out = {}
    for cond in ("A", "B", "C"):
        out[cond] = dict(
            sessions=len(by_case),
            coverage=sum(any(set(x) <= set(by_case[cid][cond].get("visible") or [])
                             for x in refs[cid]["sufficient_sets"])
                         for cid in answerable),
            strict=sum(success[(cid, cond)] for cid in answerable),
            insufficient_supported=sum(success[(cid, cond)] for cid in insufficient),
            wrong_confirmation=sum(
                bool(by_case[cid][cond].get("answer")
                     and by_case[cid][cond]["answer"].get("claim") != "证据不足"
                     and by_case[cid][cond].get("auto")) for cid in insufficient),
            deferred=sum((not by_case[cid][cond].get("auto")) or
                         by_case[cid][cond].get("state") in
                         ("blocked", "rejected", "manual") for cid in answerable),
            groups=sum(1 for g in groups.values()
                       if all(success[(cid, cond)] for cid in g)),
            both48=sum(success[(cid, cond)] for cid in by_case),
            claim_citation=sum(bool(by_case[cid][cond].get("claim_ok") and
                                    by_case[cid][cond].get("citation_ok"))
                               for cid in by_case),
            reads=round(sum(len(by_case[cid][cond].get("visible") or [])
                            for cid in by_case) / len(by_case), 2),
            tokens=sum(int(by_case[cid][cond].get("total_new_tokens") or 0)
                        for cid in by_case),
            latency=round(sum(float(by_case[cid][cond].get("total_latency_s") or 0)
                              for cid in by_case) / len(by_case), 3))
    cross = {}
    for left, right in (("A", "B"), ("B", "C"), ("A", "C")):
        table = Counter()
        for cid in by_case:
            a = success[(cid, left)]
            b = success[(cid, right)]
            table["both" if a and b else "only_left" if a else
                  "only_right" if b else "neither"] += 1
        cross[f"{left}-{right}"] = dict(table, net=table["only_right"] - table["only_left"])
    harmful = [cid for cid in by_case
               if success[(cid, "B")] and by_case[cid]["C"].get("state") == "accepted"
               and not success[(cid, "C")]]
    gate = dict(
        coverage_B_minus_A=out["B"]["coverage"] - out["A"]["coverage"],
        strict_C_minus_A=out["C"]["strict"] - out["A"]["strict"],
        strict_C_minus_B=out["C"]["strict"] - out["B"]["strict"],
        insufficient_supported_C=out["C"]["insufficient_supported"],
        wrong_confirmation_C=out["C"]["wrong_confirmation"],
        deferred_C=out["C"]["deferred"],
        groups_C_minus_A=out["C"]["groups"] - out["A"]["groups"],
        harmful=len(harmful))
    checks = dict(
        coverage=gate["coverage_B_minus_A"] >= thresholds["coverage_B_minus_A_min"],
        strict_C_A=gate["strict_C_minus_A"] >= thresholds["answerable_strict_C_minus_A_min"],
        strict_C_B=gate["strict_C_minus_B"] >= thresholds["answerable_strict_C_minus_B_min"],
        insufficient=gate["insufficient_supported_C"] >= thresholds["insufficient_supported_C_min"],
        no_wrong_confirmation=gate["wrong_confirmation_C"] <= thresholds["insufficient_definitive_C_max"],
        deferred=gate["deferred_C"] <= thresholds["answerable_deferred_C_max"],
        groups=gate["groups_C_minus_A"] >= thresholds["paired_pass_C_minus_A_min"],
        no_harmful=gate["harmful"] <= thresholds["harmful_replacements_C_max"])
    return out, cross, gate, checks, harmful


def verify(folder):
    rows = read(folder / "rows.json")
    metrics = read(folder / "metrics.json")
    refs = read(folder / "references.json")
    ratings = read(folder / "ratings.json")
    audit = read(folder / "audit.json")
    config = read(folder / "config.json")
    for name, want in audit["files"].items():
        require(sha256((folder / name).read_bytes()).hexdigest() == want,
                "digest " + name)
    parser = Links()
    parser.feed((folder / "compare.html").read_text(encoding="utf8"))
    parser.close()
    require(len(parser.ids) == len(set(parser.ids)), "duplicate anchor")
    require(all(x and x.startswith("#") and x[1:] in set(parser.ids)
                for x in parser.links), "broken link")
    require(len(parser.links) == audit["links"], "link count")
    require(len(parser.ids) == audit["anchors"], "anchor count")
    require(len(rows) == 144 and len({(r["case_id"], r["condition"]) for r in rows}) == 144,
            "row count")
    require(len({r["case_id"] for r in rows}) == 48, "case count")
    require(len(refs) == 48, "reference count")
    by_case = defaultdict(dict)
    for row in rows:
        require(row["condition"] in ("A", "B", "C"), row["case_id"])
        by_case[row["case_id"]][row["condition"]] = row
    require(len(by_case) == 48 and all(len(v) == 3 for v in by_case.values()),
            "condition rows")
    groups = defaultdict(list)
    for cid, conds in by_case.items():
        groups[conds["A"]["group_id"]].append(cid)
    require(len(groups) == 24 and all(len(g) == 2 for g in groups.values()),
            "pair count")
    require(Counter(r["category"] for r in rows if r["condition"] == "A") ==
            dict(three=16, time=16, current=16), "category mix")
    require(Counter(refs[r["case_id"]]["answerability"]
                    for r in rows if r["condition"] == "A") ==
            dict(answerable=36, missing=6, conflict=6), "answerability mix")
    for cid, conds in by_case.items():
        ref = refs[cid]
        require(ref["answerability"] in ("answerable", "missing", "conflict"), cid)
        for cond in ("A", "B", "C"):
            require(conds[cond].get("termination") is not None, (cid, cond, "session"))
        require(conds["C"]["state"] in ("clear", "accepted", "insufficient_supported",
                                        "blocked", "rejected", "manual"),
                cid + " C state")
        require(conds["C"].get("source") == "B", cid + " C source")
        require(conds["C"].get("visible") == conds["B"].get("visible"),
                cid + " C visibility")
        require(conds["C"].get("reads") == conds["B"].get("reads"), cid + " C reads")
        require(conds["C"].get("prompt_sha256") == conds["B"].get("prompt_sha256"),
                cid + " C prompt")
        require(bool(conds["A"].get("prompt_sha256")) and
                bool(conds["B"].get("prompt_sha256")), cid + " prompt hash")
        for cond in ("A", "B", "C"):
            rid = conds[cond].get("rating_id")
            require(rid in ratings["grades"] or rid is None, (cid, cond, "rating"))
            if rid is not None:
                require(ratings["grades"][rid] == conds[cond].get("reason_score"),
                        (cid, cond, "reason score"))
            elif conds[cond].get("answer"):
                require(not conds[cond]["answer"].get("reason"),
                        (cid, cond, "unscored reason"))
    require(audit["blind_sha"] == ratings["blind_sha"], "blind digest")
    require(audit["ratings"] == len(ratings["grades"]), "rating count")
    require(audit["initial_sessions"] == 96 and audit["revisions"] ==
            sum(1 for r in rows if r["condition"] == "C" and r.get("revision")),
            "revision count")
    require(sum(1 for r in rows if r["condition"] in ("A", "B") and
                r.get("termination")) == 96, "initial sessions")
    got, cross, gate, checks, harmful = recompute(rows, refs, config["decision"])
    require(got == metrics["conditions"], "condition metrics")
    require(cross == metrics["cross"], "cross table")
    require(gate == metrics["gate"], "gate numbers")
    require(checks == metrics["checks"], "gate checks")
    require(all(checks.values()) == metrics["eligible"], "eligible")
    require(harmful == metrics["harmful"], "harmful replacements")
    with (folder / "answers.csv").open(encoding="utf-8-sig", newline="") as f:
        table = list(csv.DictReader(f))
    require(len(table) == 144, "answers.csv rows")
    indexed = {(r["case_id"], r["condition"]): r for r in rows}
    for row in table:
        item = indexed[(row["题号"], row["条件"])]
        answer = item.get("answer") or {}
        require((row["结论"] or None) == answer.get("claim"), "csv claim")
        require((row["引用"] or "").split() == list(answer.get("citations") or []),
                "csv citations")
        require(int(row["严格通过"]) == int(bool(item.get("success"))), "csv success")
    print("R12 verified", len(rows), "rows / 96 initial sessions /",
          len(parser.links), "links / eligible =", all(checks.values()))
    print("reason scores are AI-anonymous-review fields; claim/citations/visible/"
          "state are run records; structure, joint, group and gate values are "
          "recomputed here.")


if __name__ == "__main__":
    folder = Path(__file__).resolve().parent
    if len(sys.argv) > 1:
        folder = Path(sys.argv[1])
    verify(folder)
