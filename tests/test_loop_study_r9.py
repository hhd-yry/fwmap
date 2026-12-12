"""Tests require no inference. The objective checks use CPU tensors."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.loop_study import r9_data, r7_results


class Curriculum(unittest.TestCase):
    def test_recovery_and_contrasts(self):
        for n in range(48):
            for case, k in r9_data.pair(n):
                visible = set(k["reads"])
                need = set(k["sufficient_evidence_sets"][0])
                self.assertFalse(visible.intersection(k["rejected"]))
                self.assertTrue(set(k["rejected"]) <= case["records"].keys())
                if k["ignore_first"]:
                    self.assertEqual(set(k["reads"][1:]), need)
                    self.assertNotIn(k["reads"][0], need)
                else:
                    self.assertEqual(visible, need)
                self.assertEqual(len(k["reads"]), 2 if n < 24 else 3)

    def test_matching_pair(self):
        for n in range(12):
            (a,ka),(b,kb) = r9_data.pair(n,True)
            self.assertEqual(a["question"], b["question"])
            self.assertEqual(list(a["records"]), list(b["records"]))
            self.assertNotEqual(ka["expected"],kb["expected"])
            diff={k for k,v in a["records"].items() if b["records"][k]!=v}
            self.assertEqual(len(diff),1)
            self.assertTrue(diff <= set(ka["sufficient_evidence_sets"][0]))
            self.assertFalse(any(field in a for field in ("expected","reads","rejected")))

    def test_invalid_read_still_costs_one(self):
        events=[dict(kind="read_invalid",requested="x"),
                dict(kind="read",requested="e3"),dict(kind="read",requested="e2")]
        result=r7_results.decisions(dict(
            rec=dict(events=events,read_attempts=3,termination="submitted"),
            case=dict(category="current"),key=dict(sufficient_evidence_sets=[["e2","e3"]])))
        self.assertFalse(result["first_two_complete"])
        self.assertEqual(result["covered_at"],3)
        self.assertFalse(result["extra_after_complete"])

    def test_weight_mask_and_pair_gradient(self):
        try:
            import torch
            from lab.loop_study.r9_train import objective
        except ModuleNotFoundError as exc:
            if exc.name=="torch":
                self.skipTest("CPU tensors require torch")
            raise
        logits=torch.zeros((3,4),requires_grad=True)
        gold=torch.tensor([0,1,1])
        weights=torch.tensor([0.,4.,1.])
        loss,rank=objective(logits,gold,weights,[(1,2)],0.15)
        loss.backward()
        self.assertGreater(rank.item(),0)
        self.assertEqual(logits.grad[0].abs().max().item(),0)
        self.assertLess(logits.grad[1,1].item(),logits.grad[2,1].item())
        self.assertGreater(logits.grad[1,2].item(),logits.grad[1,3].item())


if __name__=="__main__":
    unittest.main()
