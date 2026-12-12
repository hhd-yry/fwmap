"""Local CPU checks on synthetic R8 data and outcome accounting."""
from collections import Counter
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.loop_study import r8_data, r7_results


class ArchiveTests(unittest.TestCase):
    def test_balanced_lessons(self):
        counts = Counter()
        for group in range(16):
            for case, key in r8_data.pair(group, False):
                citations = key["sufficient_evidence_sets"][0]
                reads = key["reads"]
                self.assertEqual(len(set(reads)), 3)
                self.assertLessEqual(set(citations), set(reads))
                self.assertLessEqual(set(reads), set(case["records"]))
                counts[len(citations)] += 1
        self.assertEqual(counts, {2: 16, 3: 16})

    def test_no_training_targets_in_questions(self):
        topics = {i["question"] for n in range(16) for i,_ in r8_data.pair(n, False)}
        for group in range(12):
            (a,ka),(b,kb) = r8_data.pair(group, True)
            self.assertNotIn(a["question"], topics)
            self.assertEqual(a["question"], b["question"])
            self.assertEqual(a["choices"], b["choices"])
            self.assertNotEqual(ka["expected"], kb["expected"])
            self.assertEqual(list(a["records"]), list(b["records"]))
            changed = {i for i in a["records"] if a["records"][i] != b["records"][i]}
            self.assertEqual(len(changed), 1)
            for k in (ka,kb):
                self.assertLessEqual(changed, set(k["sufficient_evidence_sets"][0]))
            for question in (a,b):
                self.assertFalse(set(question) & {"expected","sufficient_evidence_sets","reason","reads"})

    def test_missing_answer_stays_in_denominator(self):
        row = dict(group_id="x", total_latency_s=2, complete=True, claim_ok=True,
                   citation_ok=True, strict_structure_pass=True, structure_pass=True,
                   joint_pass_strict=True, strict_json_ok=True, reason_score=2, stage="通过")
        failed = dict(row, joint_pass_strict=None, reason_score=None, strict_json_ok=False,
                      structure_pass=False, strict_structure_pass=False, stage="格式失败")
        result = r7_results.metric([row,failed])
        self.assertEqual((result["n"], result["groups"], result["zero"], result["joint_pass_strict"]),
                         (2, 0, 0, 1))


if __name__=="__main__":
    unittest.main()
