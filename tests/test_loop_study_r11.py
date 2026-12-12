"""CPU only. All material is synthetic, with no model or archived runs required."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.loop_study import r11, r11_inputs as inputs, r11_review as review
from lab.loop_study.r11_finalize import finalize, recheck


def sample(idx):
    case = list(inputs.fresh())[idx]
    keep = [e for e, r in case["records"].items() if r["text"].startswith(f"PR{510+idx//2} ")]
    run = dict(dataset=case["dataset"], case_id=case["case_id"], group_id=case["group_id"],
               mode="select", completed=True, events=[dict(kind="read", requested=k) for k in keep],
               reads=keep, visible=keep, read_attempts=len(keep))
    return case, run


def valid(p):
    calc = review.extract(p)
    return dict(claim=calc["claim"], citations=list(calc["facts"]),
                reason="；".join(calc["facts"].values())+"，因此"+calc["claim"]+"。")


class R11Tests(unittest.TestCase):
    def test_pair_contract(self):
        cases = list(inputs.fresh())
        self.assertEqual(len({c["case_id"] for c in cases}), 24)
        for i in range(0, 24, 2):
            a, b = cases[i:i+2]
            for k in ("question", "choices", "group_id"):
                self.assertEqual(a[k], b[k])
            self.assertEqual(sum(v != b["records"][k] for k, v in a["records"].items()), 1)
            self.assertNotEqual(*(review.extract(review.packet(*sample(j)))["claim"] for j in (i, i+1)))

    def test_visible_only(self):
        case, run = sample(18)
        p = review.packet(case, run)
        for k, record in case["records"].items():
            if k not in run["visible"]:
                record["text"] = "NEVER_SHOW"
        case["expected"] = case["answer"] = "NEVER_SHOW"
        self.assertEqual(p, review.packet(case, run))
        feedback = review.feedback(p, {}, review.inspect(p, {}))
        self.assertNotIn("NEVER_SHOW", str(feedback))
        self.assertNotIn("expected", str(feedback))

    def test_invalid_trace(self):
        case, run = sample(0)
        for override in (dict(visible=[]), dict(read_attempts=4), dict(completed=False), dict(case_id="other")):
            with self.assertRaises(ValueError):
                review.packet(case, {**run, **override})

    def test_canonical_and_guard(self):
        for i in range(24):
            p = review.packet(*sample(i))
            answer = valid(p)
            self.assertEqual(review.decide(p, answer)["state"], "clear")
            with self.assertRaises(ValueError):
                review.decide(p, answer, "{}")
            first = dict(answer, citations=answer["citations"][:-1])
            self.assertEqual(review.decide(p, first, json.dumps(answer))["state"], "accepted")
            self.assertEqual(review.decide(p, first, "{}")["final"], first)

    def test_revision_fails_closed(self):
        p = review.packet(*sample(2))
        answer = valid(p)
        for value in ["not json", "[]", '{"claim":"x","claim":"y"}',
                      json.dumps(dict(answer, reason=answer["reason"]+"另有无关说法")),
                      json.dumps(dict(answer, citations=answer["citations"]+["e8"])),
                      json.dumps(dict(answer, citations=answer["citations"]*2))]:
            result = review.decide(p, {}, value)
            self.assertEqual(result["state"], "rejected")
            self.assertEqual(result["final"], {})

    def test_incomplete_duplicate_conflict(self):
        p = review.packet(*sample(0))
        x = next(iter(p["records"]))
        one = p["records"].pop(x)
        self.assertEqual(review.decide(p, {})["state"], "blocked")
        with self.assertRaises(ValueError):
            review.decide(p, {}, "{}")
        y = next(iter(p["records"]))
        p["records"][x] = {**p["records"][y], "text": p["records"][y]["text"].replace("已归档", "未归档")}
        self.assertNotEqual(p["records"][x], one)
        self.assertEqual(review.inspect(p, {})["status"], "blocked")

    def test_history_cannot_fill_slot(self):
        case, run = sample(16)
        old = next(k for k, rec in case["records"].items() if rec["type"] == "到货凭证" and k not in run["reads"])
        new = next(k for k in run["reads"] if case["records"][k]["type"] == "到货凭证")
        p = review.packet(case, run)
        del p["records"][new]
        p["records"][old] = case["records"][old]
        self.assertEqual(review.decide(p, {})["state"], "blocked")
        p["records"][old]["text"] = p["records"][old]["text"].replace("PR618", "PR518")
        self.assertIn("批次", review.inspect(p, {})["issues"][0])

    def test_boundary_and_wrong_date(self):
        for i in range(8, 16):
            p = review.packet(*sample(i))
            a = valid(p)
            if "恰在" in review.extract(p)["comparison"]:
                self.assertEqual(a["claim"], "在时段内")
            else:
                self.assertEqual(a["claim"], "在时段外")
            a["reason"] = a["reason"].replace("2026-", "2025-", 1)
            self.assertEqual(review.inspect(p, a)["status"], "flagged")
        for r in p["records"].values():
            r["text"] = r["text"].replace("2026-10-23", "2026-02-30")
        self.assertEqual(review.inspect(p, {})["status"], "blocked")

    def test_missing_count_or_wrong_box(self):
        for i in range(16, 24):
            p = review.packet(*sample(i))
            a = valid(p)
            for reason in ("箱号不同", a["reason"].replace("U", "N"), a["reason"].replace("件", "")):
                self.assertEqual(review.inspect(p, dict(a, reason=reason))["status"], "flagged")

    def test_postcheck_recognizes_receipt_first_and_cross_year(self):
        p = review.packet(*sample(9))
        a = valid(p)
        self.assertEqual(a["claim"], "在时段外")
        window, actual = review.extract(p)["facts"].values()
        reason = f"{actual}；{window}，因此在时段外。"
        ok = dict(a, reason=reason)
        row = dict(first=ok, packet=p, before=review.inspect(p, ok),
                   proposed={}, revision={}, state="rejected")
        self.assertEqual(finalize(row)["state"], "kept")
        for wrong in (reason.replace("2027-", "2026-"), reason + "批准了",
                      reason.replace("在时段外", "在时段内"), reason.replace("23:48", "23:49")):
            self.assertEqual(recheck(p, dict(a, reason=wrong))["status"], "flagged")
        row["first"] = dict(ok, claim="在时段内")
        row["proposed"] = ok
        self.assertEqual(finalize(row)["state"], "accepted")
        row["proposed"] = dict(ok, citations=["e9"])
        self.assertEqual(finalize(row)["state"], "rejected")

    def test_postcheck_ignores_only_provenance_phrases(self):
        p = review.packet(*sample(0))
        a = valid(p)
        row = dict(first={}, packet=p, before=review.inspect(p, {}),
                   revision={}, state="rejected")
        for prefix, state in [("根据材料，", "accepted"), ("根据记录，", "accepted"),
                              ("另有结论，", "rejected"), ("PR999 的", "rejected")]:
            r = finalize(dict(row, proposed=dict(a, reason=prefix+a["reason"])))
            self.assertEqual(r["state"], state)
            self.assertEqual(r["initial_decision"], "rejected")
        row["proposed"] = dict(a, reason=a["reason"].replace("已归档", "未归档"))
        self.assertEqual(finalize(row)["state"], "rejected")

    def test_cache_is_immutable(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(r11, "ROOT", Path("unused")):
            path = Path(tmp) / "batch.json"
            r11._batch(path, "v1", ["a"], lambda: [1])
            self.assertEqual(r11._batch(path, "v1", ["a"], None), [1])
            with self.assertRaises(ValueError):
                r11._batch(path, "v2", ["a"], None)
            with self.assertRaises(ValueError):
                r11._batch(path, "v1", ["b"], None)
            obj = json.loads(path.read_text(encoding="utf8"))
            obj["values"] = [2]
            path.write_text(json.dumps(obj), encoding="utf8")
            with self.assertRaises(ValueError):
                r11._batch(path, "v1", ["a"], None)


if __name__ == "__main__":
    unittest.main()
