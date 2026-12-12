"""R12 CPU 检查：数据、读取器、检查器、评分门槛、恢复与展示。不加载模型。"""
import hashlib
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


class TruthAndIsolationTests(unittest.TestCase):
    """2026-12-12 独立验收后的回归：真值、模板隔离、选项顺序、结构化标记。"""

    @classmethod
    def setUpClass(cls):
        cls.public, cls.bodies, cls.keys, cls.meta, cls.pairs = r12_data.build()
        cls.cases = {c["case_id"]: c for c in cls.public}

    def test_time_conclusions_three_way(self):
        # 两值都在内、都在外、一内一外：只有结论不唯一才允许“证据不足”。
        self.assertEqual(r12_data.time_conclusions(
            "2026-01-01 10:00", "2026-01-01 10:30", ["2026-01-01 10:10",
                                                      "2026-01-01 10:20"]),
            {"在时段内"})
        self.assertEqual(r12_data.time_conclusions(
            "2026-01-01 10:00", "2026-01-01 10:30", ["2026-01-01 09:00",
                                                      "2026-01-01 11:00"]),
            {"在时段外"})
        self.assertEqual(r12_data.time_conclusions(
            "2026-01-01 10:00", "2026-01-01 10:30", ["2026-01-01 10:10",
                                                      "2026-01-01 11:00"]),
            {"在时段内", "在时段外"})

    def test_built_time_conflicts_have_two_conclusions(self):
        for case in self.public:
            if case["category"] != "time":
                continue
            key = self.keys[case["case_id"]]
            if key["answerability"] != "conflict":
                continue
            mc = key["missing_or_conflict"]
            proof = next(self.bodies[case["case_id"]][eid]
                         for eid in key["sufficient_sets"][0]
                         if self.bodies[case["case_id"]][eid].get("role")
                         == mc["record_role"])
            if mc["field"] == "actual":
                got = r12_data.time_conclusions(
                    key["time_start"], key["time_end"],
                    [e["actual"] for e in proof["entries"]])
            else:
                got = set()
                for entry in proof["entries"]:
                    got |= r12_data.time_conclusions(
                        entry["start"], entry["end"], [key["time_actual"]])
            self.assertGreaterEqual(len(got), 2, case["case_id"])

    def test_dev_template_isolation(self):
        dev = r12_data.dev_questions()
        self.assertEqual(len(dev), 3)
        dev_norm = {r12_data._normalize_question(q) for q in dev}
        for case in self.public:
            self.assertNotIn(r12_data._normalize_question(case["question"]),
                             dev_norm, case["case_id"])
        report = r12_data.collision_report(self.public)
        self.assertEqual(report["errors"], [])
        self.assertTrue(all(w["disposition"] for w in report["warnings"]))

    def test_option_order_and_side_orientation(self):
        # a 不再恒为正向：可判定对的正向答案按对交替落在 a/b。
        sides = []
        positions = set()
        for (a, _, ka), (b, _, kb) in self.pairs:
            self.assertEqual(a["choices"], b["choices"])
            if ka["pair_kind"] != "answerable":
                continue
            sides.append(a["case_id"][-1] if ka["expected_claim"] in
                         ("三项齐全", "在时段内", "相符") else b["case_id"][-1])
            positions.add(a["choices"].index(ka["expected_claim"]))
        self.assertGreaterEqual(len(set(sides)), 2)
        self.assertGreaterEqual(len(positions), 2)

    def test_structured_flags_are_separate(self):
        flagged = [cid for cid, key in self.keys.items()
                   if key.get("structured_flag")]
        self.assertEqual(len(flagged), 12)
        self.assertEqual(sum(1 for cid in flagged
                             if self.cases[cid]["category"] == "time"), 4)


class ArchivedFixTests(unittest.TestCase):
    """用归档模型输出回归检查器修复；不调用模型、不改归档。"""

    ARCHIVE = Path("C:/deepseek/fwmap-qwen-r12")

    @classmethod
    def setUpClass(cls):
        if not (cls.ARCHIVE / "results.json").is_file():
            raise unittest.SkipTest("R12 归档不存在")
        cls.frozen = r12_data.load_frozen(cls.ARCHIVE)
        cls.cases = cls.frozen["cases"]
        cls.bodies = cls.frozen["bodies"]
        cls.order = cls.frozen["order"]
        cls.replay = json.loads((cls.ARCHIVE / "results.json")
                                .read_text(encoding="utf-8-sig"))

    def _b_run(self, cid):
        path = self.ARCHIVE / "initial/B" / f"{self.order.index(cid) // 4:02d}.json"
        return json.loads(path.read_text(encoding="utf-8-sig"))["values"][cid]

    def _packet(self, cid):
        return r12_review.packet(self.cases[cid], self._b_run(cid),
                                 self.bodies[cid])

    def _row(self, cid):
        return next(r for r in self.replay["rows"] if r["case_id"] == cid)

    def test_evidence_set_excludes_other_subject(self):
        # current-06-a：e1 属 JK714，正确修订只引 e2/e4，修复后应被采纳。
        packet = self._packet("current-06-a")
        self.assertIn("e1", packet["excluded_ids"])
        first = self._b_run("current-06-a").get("final")
        before = r12_review.inspect(packet, first)
        self.assertNotIn("e1", before["sufficient"])
        decision = r12_review.decide(packet, first,
                                     self._row("current-06-a")["C"]["revision"]["raw"])
        self.assertEqual(decision["state"], "accepted", decision["after"]["issues"])

    def test_time_answerable_false_reject_fixed(self):
        # time-03-a 的 B 首答写“实际 11:00 在窗口 10:40 至 11:20 内”，应直接通过。
        cid = "time-03-a"
        status = r12_review.inspect(self._packet(cid),
                                    self._b_run(cid).get("final"))["status"]
        self.assertEqual(status, "clear")
        # time-03-b 的修订写“10:30 在窗口 10:40 至 11:20 外”，应被采纳。
        cid = "time-03-b"
        decision = r12_review.decide(
            self._packet(cid), self._b_run(cid).get("final"),
            self._row(cid)["C"]["revision"]["raw"])
        self.assertEqual(decision["state"], "accepted", decision["after"]["issues"])

    def test_self_contradictory_insufficient_rejected(self):
        # time-08-a 修订同时说“时段内”和“证据不足”，不得自动采用。
        cid = "time-08-a"
        decision = r12_review.decide(
            self._packet(cid), self._b_run(cid).get("final"),
            self._row(cid)["C"]["revision"]["raw"])
        self.assertEqual(decision["state"], "rejected")
        self.assertIn("未说明具体缺失/冲突及影响", decision["after"]["issues"])

    def test_field_name_mapping(self):
        for cid in ("three-05-b", "current-05-b"):
            decision = r12_review.decide(
                self._packet(cid), self._b_run(cid).get("final"),
                self._row(cid)["C"]["revision"]["raw"])
            self.assertEqual(decision["state"], "accepted", (cid,
                                                             decision["after"]))

    def test_generic_conflict_reason_not_auto_accepted(self):
        # 只说“有两条同等记录”而不给双方具体值的修订，保留待复核。
        cid = "current-07-b"
        decision = r12_review.decide(
            self._packet(cid), self._b_run(cid).get("final"),
            self._row(cid)["C"]["revision"]["raw"])
        self.assertEqual(decision["state"], "rejected")
        self.assertEqual(decision["after"]["status"], "flagged")


class ProtectionTests(unittest.TestCase):
    """原件只读、回放目录隔离、批次耗时按批次只计一次。"""

    def test_main_result_is_write_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            save(root / "results.json", {"rows": []})
            old = runner.ROOT
            runner.ROOT = root
            try:
                with self.assertRaises(FileExistsError):
                    runner.run()
            finally:
                runner.ROOT = old

    def test_replay_refuses_main_directory(self):
        with self.assertRaises(ValueError):
            runner.replay(runner.ROOT)

    def test_batch_timing_counts_each_batch_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            save(root / "revisions/00.json",
                 dict(snapshot="t", keys=["a/1", "b/2"], sha256="x",
                      values={"a/1": dict(batch_s=10.0),
                              "b/2": dict(batch_s=10.0)}))
            save(root / "revisions/01.json",
                 dict(snapshot="t", keys=["c/3"], sha256="y",
                      values={"c/3": dict(batch_s=5.0)}))
            rows = [dict(case_id="a", C=dict(revision=dict(
                prompt_sha256="1", batch_s=10.0))),
                dict(case_id="b", C=dict(revision=dict(
                    prompt_sha256="2", batch_s=10.0))),
                dict(case_id="c", C=dict(revision=dict(
                    prompt_sha256="3", batch_s=5.0))),
                dict(case_id="d", C=dict(revision=dict(
                    prompt_sha256="4", batch_s=3.0)))]
            timing = r12_score.revision_timing(
                root, dict(rows=rows), parent=None)
            self.assertEqual(timing["total"], 18.0)
            self.assertEqual(len(timing["batches"]), 3)

    def test_read_events_follow_returned_records(self):
        public, bodies, keys, meta, pairs = r12_data.build()
        cases = {c["case_id"]: c for c in public}
        protocol = r12_reader.protocol_module.get_protocol()
        cid = "current-01-a"
        case, key = cases[cid], keys[cid]
        needed = key["sufficient_sets"][0]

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
                self.out = [json.dumps({"read": needed[0]}),
                            json.dumps({"read": needed[1]}),
                            json.dumps(dict(claim=key["expected_claim"],
                                            citations=sorted(needed),
                                            reason=key["reference_reason"]))]

            def generate(self, messages, phase="answer"):
                return dict(raw=self.out.pop(0), new_tokens=5, latency_s=0.1)

        import time
        rec = r12_reader.run_one(S(), case, bodies[cid], "B", protocol, {},
                                 {}, 71212, time.time() + 100)
        self.assertEqual(rec["termination"], "submitted")
        reads = []
        for event in rec["events"]:
            if event["kind"] == "read":
                reads.append(event["requested"])
            self.assertEqual(event["visible_ids"], list(dict.fromkeys(reads)))
            self.assertEqual(event["remaining"],
                             max(0, 3 - (event.get("read_attempts") or 0)))
        self.assertEqual(rec["events"][-1]["remaining"], 1)


class ReplayMechanicsTests(unittest.TestCase):
    """双次回放、半批中断恢复、复用批次不重复生成（注入 generator，不加载模型）。"""

    ARCHIVE = Path("C:/deepseek/fwmap-qwen-r12")

    @classmethod
    def setUpClass(cls):
        if not (cls.ARCHIVE / "results.json").is_file():
            raise unittest.SkipTest("R12 归档不存在")
        cls.frozen = r12_data.load_frozen(cls.ARCHIVE)

    def _outputs(self, chunk):
        keys = self.frozen["keys"]
        out = []
        for item in chunk:
            key = keys[item["cid"]]
            claim = key["expected_claim"]
            reason = key.get("reference_reason")
            if not reason:
                reason = "，".join(key.get("required_facts") or []) + "，因此" + claim + "。"
            answer = dict(claim=claim,
                          citations=key["sufficient_sets"][0],
                          reason=reason)
            out.append(dict(raw=json.dumps(answer, ensure_ascii=False),
                            new_tokens=10))
        return out

    def _generator(self, calls):
        def gen(chunk):
            calls.append([item["cid"] for item in chunk])
            return self._outputs(chunk)

        return gen

    def _digests(self, out):
        return {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in sorted((out / "revisions").glob("*.json"))}

    def test_double_replay_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "replay-a"
            calls = []
            first = runner.replay(out, generator=self._generator(calls))
            self.assertTrue(calls)
            digests = self._digests(out)
            self.assertEqual(first["counts"]["rows"], 48)
            second = runner.replay(
                out, resume=True,
                generator=lambda chunk: (_ for _ in ()).throw(
                    AssertionError("重复回放不得再次调用模型")))
            self.assertEqual(second, first)
            self.assertEqual(self._digests(out), digests)

    def test_half_batch_resume_only_fills_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "replay-b"
            seen = []

            def interrupted(chunk):
                if seen:
                    raise RuntimeError("模拟半批中断")
                seen.append([item["cid"] for item in chunk])
                return self._outputs(chunk)

            with self.assertRaises(RuntimeError):
                runner.replay(out, generator=interrupted)
            existing = self._digests(out)
            self.assertEqual(len(existing), 1)
            self.assertFalse((out / "results.json").exists())
            calls = []
            result = runner.replay(out, resume=True,
                                   generator=self._generator(calls))
            self.assertEqual(result["counts"]["rows"], 48)
            # 第一批复用，只生成其余缺失批次
            self.assertGreaterEqual(len(calls), 1)
            self.assertEqual(self._digests(out)[next(iter(existing))],
                             existing[next(iter(existing))])
            meta = json.loads((out / "replay.json").read_text(encoding="utf-8"))
            self.assertGreater(meta["generated"], 0)
            self.assertGreater(meta["reused"], 0)


class RebuildAndVerifyTests(unittest.TestCase):
    """只读历史重建与双版本独立复算包。"""

    REPO = Path(__file__).resolve().parents[1]

    def test_rebuild_and_dual_package_verify(self):
        import os
        import subprocess
        env = dict(os.environ, PYTHONUTF8="1", PYTHONPATH=str(self.REPO))
        for args in (["experiments/archive-review/r12/rebuild.py"],
                     ["experiments/archive-review/r12/verify.py"]):
            result = subprocess.run([sys.executable] + args, cwd=self.REPO,
                                    capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0,
                             args[0] + "\n" + result.stdout + result.stderr)
            self.assertIn("R12", result.stdout)


if __name__ == "__main__":
    unittest.main()



