"""CPU-only coverage for R7 diagnostic and isolated batch host."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from lab.loop_study import score, r7_eval, r7_data


class Diagnostics(unittest.TestCase):
    def check_case(self,sets,visible,cited,direct=False):
        rec=dict(mode="direct" if direct else "select",visible=[] if direct else visible,
                 reads=[] if direct else visible,strict_json_ok=True,
                 final=dict(claim="ok",citations=cited,reason="依据当前记录"))
        case=dict(case_id="a",dataset="new24",records=dict.fromkeys(visible))
        key=dict(sufficient_evidence_sets=sets,expected="ok")
        return score.score_run(rec,case,key,reason_score=2,require_strict_json=True)

    def test_second_alternative(self):
        for direct in [True,False]:
            row=self.check_case([["a","b","c"],["b","c"]],["b","c"],["c","b"],direct)
            self.assertTrue(row["joint_pass_strict"])
            self.assertEqual(row["diagnostic_evidence_set"],["b","c"])
            self.assertFalse(row["missing_read"] or row["read_but_uncited"] or row["extra"])

    def test_different_complete_sets(self):
        row=self.check_case([["a","c"],["b"]],["a","b","c"],["b"],True)
        self.assertEqual(row["diagnostic_evidence_set"],["b"])
        self.assertTrue(row["joint_pass_strict"])

    def test_partial_and_extra(self):
        row=self.check_case([["a","b"],["b","c"]],["c","x"],["x"])
        self.assertEqual(row["missing_read"],["b"])
        self.assertEqual(row["read_but_uncited"],["c"])
        self.assertEqual(row["extra"],["x"])
        self.assertFalse(row["joint_pass_strict"])

    def test_direct_visibility(self):
        row=self.check_case([["a","b"]],["a","b"],["a"],True)
        self.assertEqual(row["read_but_uncited"],["b"])
        self.assertFalse(row["missing_read"])

    def test_unseen_is_not_pass(self):
        row=self.check_case([["a"],["b"]],["b"],["a"])
        self.assertFalse(row["joint_pass_strict"])
        self.assertEqual(row["ungrounded"],["a"])

    def test_paired_split(self):
        fit=[x for n in range(16) for x in r7_data.pair(n,False)]
        held=[x for n in range(12) for x in r7_data.pair(n,True)]
        self.assertTrue(set(i["question"] for i,k in fit).isdisjoint(i["question"] for i,k in held))
        for (i,k),(j,h) in zip(held[::2],held[1::2]):
            self.assertEqual(i["question"],j["question"])
            self.assertNotEqual(k["expected"],h["expected"])
            self.assertEqual(sum(v!=j["records"][p] for p,v in i["records"].items()),1)
            self.assertTrue(all(set(s)<=i["records"].keys() and 1<=len(s)<=3 for s in k["sufficient_evidence_sets"]))

    @unittest.skipUnless((r7_data.R5/"scripts/round5_prompts.py").is_file(),"requires offline R5 protocol")
    def test_host_sessions(self):
        from lab.loop_study import prompts, cases
        jobs=[(cases._make_case(dataset="new24",template="test",**i),"select")
              for i,k in r7_data.pair(0,True)]
        jobs[1]=(jobs[1][0],"direct")
        dummy=unittest.mock.Mock()
        dummy.identity.return_value={}
        def answer(b,reqs):
            results=[]
            for messages,future in reqs:
                reply={"read":"e1"} if len(messages)==2 and "本次可读记录目录" in messages[1]["content"] else dict(
                    claim=jobs[0][0]["choices"][0],citations=["e1"],reason="当前记录")
                results.append(dict(raw=json.dumps(reply,ensure_ascii=False),prompt_tokens=9,new_tokens=5))
            return results
        with patch.object(r7_eval,"generate_batch",answer):
            rows=r7_eval.run_group(dummy,jobs,prompts.get_protocol(),dict(name="test"),{})
        self.assertEqual([r["reads"] for r in rows],[["e1"],[]])
        self.assertEqual([r["termination"] for r in rows],["submitted","submitted"])


if __name__=="__main__":
    unittest.main()
