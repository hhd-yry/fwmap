"""R12 CPU 检查：数据、读取器、检查器、评分门槛、恢复与展示。不加载模型。"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments/archive-review/r12"))
from lab.loop_study import r12_data, r12_reader, r12_review, r12_score
from lab.loop_study import r12 as runner
from lab.loop_study.r7_data import save
import verify as independent


class DataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.public, cls.bodies, cls.keys, cls.meta, cls.pairs = r12_data.build()
        cls.cases = {c["case_id"]: c for c in cls.public}
        cls.counts = r12_data.audit(cls.public, cls.bodies, cls.keys, cls.meta, cls.pairs)

    def test_counts_and_pairs(self):
        self.assertEqual(self.counts["cases"], 48)
        self.assertEqual(self.counts["answerable"], 36)
        self.assertEqual(self.counts["missing"], 6)
        self.assertEqual(self.counts["conflict"], 6)
        self.assertGreaterEqual(self.counts["homonymous_pairs"], 8)
        self.assertTrue(all(v >= 4 for v in self.counts["templates"].values()))
        for (a, ba, ka), (b, bb, kb) in self.pairs:
            self.assertEqual(a["question"], b["question"])
            self.assertEqual(a["choices"], b["choices"])
            diff = {eid for eid in ba if ba[eid] != bb[eid]}
            self.assertEqual(len(diff), 1)
            self.assertNotEqual(ka["expected_claim"], kb["expected_claim"])
            self.assertLessEqual(len(ka["sufficient_sets"][0]), 3)

    def test_reference_answers_pass(self):
        for cid, case in self.cases.items():
            key = self.keys[cid]
            if key["answerability"] == "answerable":
                answer = dict(claim=key["expected_claim"],
                              citations=key["sufficient_sets"][0],
                              reason=key.get("reference_reason") or
                              "，".join(key["required_facts"]) + "，因此" +
                              key["expected_claim"] + "。")
                want = "clear"
            else:
                answer = dict(claim="证据不足", citations=key["sufficient_sets"][0],
                              reason=key.get("reference_reason") or
                              "，".join(key["required_facts"]) + "，无法唯一判断，因此证据不足。")
                want = "insufficient_supported"
            packet = r12_review.packet(
                case, dict(completed=True, case_id=cid,
                           visible=key["sufficient_sets"][0],
                           reads=key["sufficient_sets"][0],
                           group_id=case["group_id"]), self.bodies[cid])
            self.assertEqual(r12_review.inspect(packet, answer)["status"], want, cid)

    def test_unread_isolation(self):
        protocol = r12_reader.protocol_module.get_protocol()
        case = self.cases["three-01-a"]
        key = self.keys[case["case_id"]]
        unread = [eid for eid in self.bodies[case["case_id"]]
                  if eid not in key["sufficient_sets"][0]][0]
        before = {v: r12_reader.initial_messages(case, v, protocol)[0] for v in "AB"}
        saved = self.bodies[case["case_id"]][unread]
        self.bodies[case["case_id"]][unread] = dict(saved, text="SENTINEL-未读正文")
        try:
            after = {v: r12_reader.initial_messages(case, v, protocol)[0] for v in "AB"}
        finally:
            self.bodies[case["case_id"]][unread] = saved
        self.assertEqual(before, after)
        text = json.dumps(before, ensure_ascii=False)
        self.assertNotIn("SENTINEL", text)
        self.assertNotIn(saved["text"], text)

    def test_time_and_count_rules(self):
        # 跨年、跨月、端点、早晚一分钟由数据审计覆盖；这里检查检查器的独立计算。
        for cid in ("time-01-a", "time-02-a", "time-03-a", "time-04-a",
                    "current-01-a", "current-02-a", "current-03-a", "current-04-a"):
            case, key = self.cases[cid], self.keys[cid]
            packet = r12_review.packet(
                case, dict(completed=True, case_id=cid,
                           visible=key["sufficient_sets"][0],
                           reads=key["sufficient_sets"][0],
                           group_id=case["group_id"]), self.bodies[cid])
            answer = dict(claim=key["expected_claim"],
                          citations=key["sufficient_sets"][0],
                          reason=key.get("reference_reason") or
                          "，".join(key["required_facts"]) + "，因此" +
                          key["expected_claim"] + "。")
            self.assertEqual(r12_review.inspect(packet, answer)["status"], "clear", cid)


class ReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.public, cls.bodies, cls.keys, cls.meta, cls.pairs = r12_data.build()
        cls.cases = {c["case_id"]: c for c in cls.public}
        cls.protocol = r12_reader.protocol_module.get_protocol()

    def test_prompts_hide_bodies_and_share_public_fields(self):
        case = self.cases["three-01-a"]
        a, plan_a = r12_reader.initial_messages(case, "A", self.protocol)
        b, plan_b = r12_reader.initial_messages(case, "B", self.protocol)
        self.assertNotIn("核对清单", a[1]["content"])
        self.assertIn("核对清单", b[1]["content"])
        for msg in a + b:
            self.assertNotIn("归档状态栏未填写", msg["content"])
        self.assertEqual(plan_a["subject"], plan_b["subject"])
        self.assertEqual(plan_a["batch"], plan_b["batch"])
        self.assertIn(plan_a["subject"], a[1]["content"])

    def _fake(self, outputs):
        class B:
            def identity(self):
                return {"kind": "qwen", "adapter_weight_sha256": "x" * 64}

            def reset_between_cases(self):
                return {}

            def vram_peak(self):
                return {"torch_max_allocated_gb": 1.0}

        class S:
            def __init__(self):
                self.b = B()
                self.out = list(outputs)
                self.sent = []

            def generate(self, messages, phase="answer"):
                self.sent.append([dict(m) for m in messages])
                return dict(raw=self.out.pop(0), new_tokens=5, latency_s=0.1)

        return S()

    def test_budget_duplicate_invalid_and_gap_hint(self):
        cid = "current-01-a"
        case, key = self.cases[cid], self.keys[cid]
        needed = key["sufficient_sets"][0]
        distract = [eid for eid in self.bodies[cid] if eid not in needed]
        script = [json.dumps({"read": distract[0]}),
                  json.dumps({"read": distract[0]}),
                  json.dumps({"read": "e99"}),
                  json.dumps({"read": needed[0]}),
                  json.dumps(dict(claim=case["choices"][0],
                                  citations=[distract[0]],
                                  reason="已读记录不足以完成核对。"))]
        stream = self._fake(script)
        import time
        rec = r12_reader.run_one(stream, case, self.bodies[cid], "B",
                                 self.protocol, {}, {}, 71212, time.time() + 100)
        self.assertEqual(rec["termination"], "submitted")
        self.assertEqual(rec["read_attempts"], 4)
        kinds = [e["kind"] for e in rec["events"]]
        self.assertIn("read", kinds)
        self.assertIn("read_duplicate", kinds)
        self.assertIn("read_invalid", kinds)
        self.assertIn("read_over_budget", kinds)
        self.assertLessEqual(len(rec["reads"]), 3)
        tool_messages = [m["content"] for m in stream.sent[-1]
                         if m["role"] == "user"]
        self.assertTrue(any("已排除" in x or "仍缺" in x for x in tool_messages))

    def test_time_order_does_not_trigger_revision(self):
        cid = "time-01-a"
        case, key = self.cases[cid], self.keys[cid]
        packet = r12_review.packet(
            case, dict(completed=True, case_id=cid, visible=key["sufficient_sets"][0],
                       reads=key["sufficient_sets"][0], group_id=case["group_id"]),
            self.bodies[cid])
        answer = dict(claim=key["expected_claim"], citations=key["sufficient_sets"][0],
                      reason=key["reference_reason"].replace(
                          "窗口为", "实际收件为 " + key["time_actual"] + "；窗口为", 1))
        # 简化：把实际时刻写在最前，仍然覆盖三个时刻与关系。
        start, end, actual = key["time_start"], key["time_end"], key["time_actual"]
        answer["reason"] = (f"实际收件 {actual}；窗口 {start} 至 {end}，恰在起点，"
                            f"因此{key['expected_claim']}。")
        self.assertEqual(r12_review.inspect(packet, answer)["status"], "clear")


class ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.public, cls.bodies, cls.keys, cls.meta, cls.pairs = r12_data.build()
        cls.cases = {c["case_id"]: c for c in cls.public}

    def packet(self, cid):
        case, key = self.cases[cid], self.keys[cid]
        return r12_review.packet(
            case, dict(completed=True, case_id=cid, visible=key["sufficient_sets"][0],
                       reads=key["sufficient_sets"][0], group_id=case["group_id"]),
            self.bodies[cid])

    def answer(self, cid):
        key = self.keys[cid]
        if key["answerability"] == "answerable":
            return dict(claim=key["expected_claim"],
                        citations=key["sufficient_sets"][0],
                        reason=key.get("reference_reason") or
                        "，".join(key["required_facts"]) + "，因此" +
                        key["expected_claim"] + "。")
        return dict(claim="证据不足", citations=key["sufficient_sets"][0],
                    reason=key.get("reference_reason") or
                    "，".join(key["required_facts"]) + "，无法唯一判断，因此证据不足。")

    def test_missing_conflict_unread_distinct(self):
        missing = "three-05-b" if self.keys["three-05-b"]["answerability"] == "missing" \
            else "three-06-b"
        conflict = "three-07-b" if self.keys["three-07-b"]["answerability"] == "conflict" \
            else "three-08-b"
        self.assertIn(self.keys[missing]["answerability"], ("missing", "conflict"))
        self.assertEqual(r12_review.inspect(self.packet(missing), self.answer(missing))["status"],
                         "insufficient_supported")
        self.assertEqual(r12_review.inspect(self.packet(conflict), self.answer(conflict))["status"],
                         "insufficient_supported")
        # 未读且无证明：不能当作证据不足自动得分。
        cid = "three-01-a"
        case, key = self.cases[cid], self.keys[cid]
        packet = r12_review.packet(
            case, dict(completed=True, case_id=cid, visible=[key["sufficient_sets"][0][0]],
                       reads=[key["sufficient_sets"][0][0]], group_id=case["group_id"]),
            self.bodies[cid])
        bad = dict(claim="证据不足", citations=[key["sufficient_sets"][0][0]],
                   reason="未读齐，因此证据不足。")
        self.assertEqual(r12_review.inspect(packet, bad)["status"], "blocked")
        # 对不足题给确定结论：被拦截，不进入修订。
        p = self.packet(missing)
        wrong = dict(self.answer(missing))
        wrong["claim"] = "三项齐全"
        self.assertEqual(r12_review.inspect(p, wrong)["status"], "flagged")
        self.assertTrue(r12_review.inspect(p, wrong)["repairable"])

    def test_revision_protection(self):
        cid = "three-01-a"
        p = self.packet(cid)
        first = dict(self.answer(cid), claim="存在缺项",
                     reason="三项均已归档，因此存在缺项。")
        before = r12_review.inspect(p, first)
        self.assertTrue(before["repairable"])
        good = self.answer(cid)
        self.assertEqual(r12_review.decide(p, first, json.dumps(good, ensure_ascii=False))["state"],
                         "accepted")
        # 额外主体断言、未读引用、重复 JSON 键、空答均不能覆盖原答。
        extra = dict(good, reason=good["reason"] + " 另见 ZZ999。")
        self.assertEqual(r12_review.decide(p, first, json.dumps(extra, ensure_ascii=False))["state"],
                         "rejected")
        unread = dict(good, citations=["e99"])
        self.assertEqual(r12_review.decide(p, first, json.dumps(unread, ensure_ascii=False))["state"],
                         "rejected")
        self.assertEqual(r12_review.decide(
            p, first, '{"claim":"三项齐全","claim":"存在缺项","citations":[],"reason":"x"}')["state"],
            "rejected")
        self.assertEqual(r12_review.decide(p, first, "")["state"], "rejected")
        # 只允许一次修订：已 clear 的首答不再进入修订。
        self.assertEqual(r12_review.decide(p, good, json.dumps(good, ensure_ascii=False))["state"],
                         "blocked")


class GateTests(unittest.TestCase):
    def base(self):
        return {"A": dict(coverage=10, strict=5, insufficient_supported=2,
                          wrong_confirmation=1, deferred=8, groups=2),
                "B": dict(coverage=12, strict=6, insufficient_supported=3,
                          wrong_confirmation=1, deferred=7, groups=3),
                "C": dict(coverage=12, strict=7, insufficient_supported=10,
                          wrong_confirmation=0, deferred=4, groups=4)}
    def test_exact_pass_and_one_short(self):
        decision = r12_data.load_config()["decision"]
        gate, checks = r12_score.gate_from(self.base(), [], decision)
        self.assertTrue(all(checks.values()), checks)
        cond = self.base()
        cond["B"]["coverage"] = 11  # 净增 1，差一题
        _, checks = r12_score.gate_from(cond, [], decision)
        self.assertFalse(checks["coverage"])

    def test_all_manual_and_harmful_fail(self):
        decision = r12_data.load_config()["decision"]
        cond = self.base()
        cond["C"].update(strict=0, insufficient_supported=0, deferred=36,
                         wrong_confirmation=0)
        _, checks = r12_score.gate_from(cond, [], decision)
        self.assertFalse(all(checks.values()))
        cond = self.base()
        _, checks = r12_score.gate_from(cond, ["x"], decision)
        self.assertFalse(checks["no_harmful"])
        cond = self.base()
        cond["C"]["wrong_confirmation"] = 1
        _, checks = r12_score.gate_from(cond, [], decision)
        self.assertFalse(checks["no_wrong_confirmation"])

    def test_independent_recompute(self):
        refs = {}
        rows = []
        for i in range(24):
            group = f"g{i:02d}"
            for side in "ab":
                cid = f"{group}-{side}"
                refs[cid] = dict(answerability="answerable", expected_claim="A",
                                 acceptable_claims=["A"], sufficient_sets=[["e1"]])
                for cond in ("A", "B", "C"):
                    rows.append(dict(
                        case_id=cid, group_id=group, condition=cond,
                        category="three", answerability="answerable",
                        pair_kind="answerable", auto=True, strict=True,
                        state=("clear" if cond == "C" else "submitted"),
                        answer=dict(claim="A", citations=["e1"], reason="x"),
                        reason_score=2, visible=["e1"], reads=["e1"],
                        prompt_sha256="b" if cond == "C" else cond.lower(),
                        termination="submitted", claim_ok=True, citation_ok=True))
        thresholds = r12_data.load_config()["decision"]
        conditions, cross, gate, checks, harmful = independent.recompute(rows, refs, thresholds)
        self.assertEqual(conditions["A"]["strict"], 48)
        self.assertEqual(conditions["C"]["strict"], 48)
        self.assertTrue(checks["strict_C_B"] and checks["groups"])
        self.assertFalse(checks["insufficient"])  # 夹具没有不足题，该项应保持不通过


class RecoveryTests(unittest.TestCase):
    def test_partial_batch_and_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old = runner.ROOT
            runner.ROOT = root
            try:
                save(root / "initial/A/00.json",
                     dict(snapshot="t", keys=["a", "b"], sha256="bad",
                          values={"a": 1}))
                with self.assertRaises(ValueError):
                    runner._cached(root / "initial/A/00.json", "t", ["a", "b"])
                (root / "STOP").write_text("x")
                with self.assertRaises(SystemExit):
                    runner._batch(root / "initial/A/01.json", "t", ["a", "b"],
                                  lambda: {"a": 1, "b": 2})
            finally:
                runner.ROOT = old

    def test_sanitized_config_and_html_escape(self):
        from lab.loop_study import r12_report
        text = json.dumps(r12_report.sanitized_config(), ensure_ascii=False)
        self.assertNotIn("C:/", text)
        page = r12_report._page(dict(x="<script>alert(1)</script>"))
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("\\u003c", page)


if __name__ == "__main__":
    unittest.main()

