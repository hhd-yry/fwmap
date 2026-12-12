"""R10 CPU 检查：不加载模型、不跑推理；分词检查只读本地分词器。

覆盖任务书 7.1：数据审计（128/24 组/单记录翻转/三项状态/时间两端与跨日）、
分词（272 偏好对、272 加权引用、8 个屏蔽动作、含日期理由）、伪造成绩表边界、
断点识别、提示摘要混用拒绝、重复题号与错误分母拒绝。
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.loop_study import r10_data, r7_eval, r7_results, prompts


class DataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = r10_data.load_config()
        cls.P = prompts.get_protocol(r10_data.R5)["module"]
        cls.examples, cls.replay = r10_data.build_training(cls.P, cls.cfg)
        cls.held, cls.keys = r10_data.build_holdout(cls.cfg)

    def test_counts_and_pairs(self):
        counts = r10_data.audit(self.examples, self.held, self.keys, self.cfg)
        self.assertEqual(counts["three"], 48)
        self.assertEqual(counts["time"], 40)
        self.assertEqual(counts["current"], 24)
        self.assertEqual(counts["replay"], 16)
        self.assertEqual(counts["recover"], 8)
        self.assertEqual(len(self.held), 48)
        self.assertEqual(len(self.keys), 48)

    def test_single_record_flip_and_hidden_fields(self):
        for held in (False, True):
            pairs = ([r10_data.pair(c, i, True) for c in ("three", "time", "current")
                      for i in range(self.cfg["data"]["holdout_pairs"][c])]
                     if held else
                     [r10_data.pair(c, i, False) for c in ("three", "time", "current")
                      for i in range(self.cfg["data"]["train_pairs"][c])])
            for rows in pairs:
                (a, ka), (b, kb) = rows
                self.assertEqual(a["question"], b["question"])
                self.assertEqual(a["choices"], b["choices"])
                self.assertEqual(list(a["records"]), list(b["records"]))
                diff = {k for k in a["records"]
                        if a["records"][k] != b["records"][k]}
                self.assertEqual(len(diff), 1)
                self.assertNotEqual(ka["expected"], kb["expected"])
                self.assertTrue(diff <= set(ka["sufficient_evidence_sets"][0]))
                if held:
                    self.assertEqual(set(a), {"case_id", "group_id", "category",
                                              "question", "choices", "records"})
                else:
                    self.assertEqual(ka["reads"], kb["reads"])
                    self.assertEqual(ka["ignore_first"], kb["ignore_first"])
        for c in self.held:
            self.assertEqual(set(c), {"case_id", "group_id", "category",
                                      "question", "choices", "records"})

    def test_three_statuses_and_time_rules(self):
        miss = {}
        types = {}
        time_rows = 0
        for c in self.held:
            k = self.keys[c["case_id"]]
            if c["category"] == "three":
                need = k["sufficient_evidence_sets"][0]
                self.assertEqual(len(need), 3)
                if k["missing_position"] is not None:
                    miss[k["missing_position"]] = miss.get(k["missing_position"], 0) + 1
                    missing_text = c["records"][need[k["missing_position"]]]["text"]
                    self.assertIn("未归档", missing_text)
            elif c["category"] == "time":
                time_rows += 1
                types[k["time_type"]] = types.get(k["time_type"], 0) + 1
            else:
                self.assertEqual(len(k["sufficient_evidence_sets"][0]), 2)
        self.assertEqual(miss, {0: 4, 1: 3, 2: 3})
        self.assertEqual(types, {"same_hour": 4, "cross_hour": 4,
                                 "cross_date": 4, "at_start": 4, "at_end": 4})
        self.assertEqual(time_rows, 20)
        r10_data.audit_time_truth(self.held, self.keys)
        same = [self.keys[c["case_id"]]["history_same_code"] for c in self.held
                if c["category"] == "current"]
        self.assertGreaterEqual(sum(bool(x) for x in same), 2)

    def test_audit_rejects_bad_inputs(self):
        # 引用未读。
        bad = json.loads(json.dumps(self.examples))
        target = next(x for x in bad if "rejected" in x)
        reads = r10_data._messages_reads(target)
        candidates = [f"e{i}" for i in range(1, 6)]
        unread = next(e for e in candidates if e not in reads)
        final = json.loads(target["messages"][-1]["content"])
        final["citations"] = list(final["citations"]) + [unread]
        target["messages"][-1]["content"] = json.dumps(final, ensure_ascii=False)
        with self.assertRaises(r10_data.R10Error):
            r10_data.audit(bad, self.held, self.keys, self.cfg)
        # 读取超限：在最终提交前插入第 4 条读取与工具返回。
        bad = json.loads(json.dumps(self.examples))
        target = next(x for x in bad if "rejected" in x and not x["ignore_first"])
        reads = r10_data._messages_reads(target)
        extra = next(e for e in (f"e{i}" for i in range(1, 6)) if e not in reads)
        insert = target["messages"][-2:-1]
        target["messages"][-2:-1] = [
            dict(role="assistant", content=json.dumps({"read": extra})),
            dict(role="user", content="工具返回：{}")] + insert
        with self.assertRaises(r10_data.R10Error):
            r10_data.audit(bad, self.held, self.keys, self.cfg)
        # 排序负例碰到正确材料。
        bad = json.loads(json.dumps(self.examples))
        target = next(x for x in bad if "rejected" in x)
        target["rejected"][0] = r10_data._messages_reads(target)[0]
        with self.assertRaises(r10_data.R10Error):
            r10_data.audit(bad, self.held, self.keys, self.cfg)
        # 训练与留出重合。
        bad = json.loads(json.dumps(self.examples))
        target = next(x for x in bad if "rejected" in x)
        target["messages"][1]["content"] += self.held[0]["question"]
        with self.assertRaises(r10_data.R10Error):
            r10_data.audit(bad, self.held, self.keys, self.cfg)
        # 时间真值被篡改时独立复算必须报错。
        keys = json.loads(json.dumps(self.keys))
        row = next(k for k in keys.values() if k["category"] == "time")
        row["expected"] = "错误结论"
        with self.assertRaises(r10_data.R10Error):
            r10_data.audit_time_truth(self.held, keys)

    def test_near_duplicate_record(self):
        record = r10_data.near_duplicates(self.cfg, self.examples, self.held,
                                          self.keys)
        self.assertEqual(record["collisions"], [])
        self.assertEqual(len(record["r10_templates"]), 6)


class AnnotationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = r10_data.load_config()
        try:
            from transformers import AutoTokenizer
            cls.tok = AutoTokenizer.from_pretrained(str(r10_data.BASE),
                                                    use_fast=True)
        except Exception:                                     # noqa: BLE001
            cls.tok = None

    def test_token_weights(self):
        if self.tok is None:
            self.skipTest("本机无离线分词器")
        from lab.loop_study import r10_train
        P = prompts.get_protocol(r10_data.R5)["module"]
        examples, _ = r10_data.build_training(P, self.cfg)
        stats = r10_train.annotation_stats(self.tok, examples, self.cfg)
        self.assertEqual(stats["preference_pairs"], 272)
        self.assertEqual(stats["field_tokens"]["read"], 272)
        self.assertEqual(stats["field_tokens"]["citation"], 272)
        self.assertEqual(stats["masked_actions"], 8)
        self.assertGreater(stats["field_tokens"]["reason"], 0)
        self.assertEqual(stats["over_budget"], [])
        self.assertLessEqual(stats["max_length"], 1200)
        self.assertLessEqual(stats["max_submission_tokens"], 160)
        # 时间题理由中的日期数字必须记作理由权重 2，不能混成引用编号。
        row = next(x for x in examples if x.get("category") == "time")
        ids, targets, weights, pairs, fields = r10_train._analyse(
            self.tok, row, self.cfg)
        reason_weight = {w for w, f in zip(weights, fields) if f == "reason"}
        self.assertIn(2.0, reason_weight)
        reason_text = json.loads(row["messages"][-1]["content"])["reason"]
        self.assertRegex(reason_text, r"\d{4}-\d{2}-\d{2}")


def fake_metrics(new_b=13, new_c=17, three_b=3, three_c=6, time_b=4, time_c=4,
                 current_b=2, current_c=2, group_b=3, group_c=5,
                 zero_b=8, zero_c=8, jsonfail_b=0, jsonfail_c=0,
                 old_b=16, old_c=16):
    def m(joint, groups, zero, n, json_ok, strict_structure):
        return dict(joint_pass_strict=joint, groups=groups, zero=zero, n=n,
                    strict_json_ok=json_ok, strict_structure_pass=strict_structure)
    metrics = {
        "new48-select": {
            "R9": m(new_b, group_b, zero_b, 48, 48 - jsonfail_b, old_b),
            "R10": m(new_c, group_c, zero_c, 48, 48 - jsonfail_c, old_c)},
        "old16-direct": {"R9": m(0, 0, 0, 16, 16, old_b),
                         "R10": m(0, 0, 0, 16, 16, old_c)},
        "old16-select": {"R9": m(0, 0, 0, 16, 16, old_b),
                         "R10": m(0, 0, 0, 16, 16, old_c)},
    }
    categories = {}
    for cat, b, c in (("three", three_b, three_c), ("time", time_b, time_c),
                      ("current", current_b, current_c)):
        categories[cat] = {"R9": dict(joint_pass_strict=b),
                           "R10": dict(joint_pass_strict=c)}
    gate = dict(new_net=4, three_net=2, time_net=0, current_net=0, groups_net=1)
    return metrics, categories, gate


class GateTests(unittest.TestCase):
    def test_net_boundary(self):
        metrics, categories, gate = fake_metrics(new_b=13, new_c=17)
        self.assertTrue(all(r7_results.r10_checks(metrics, categories, gate).values()))
        metrics, categories, gate = fake_metrics(new_b=13, new_c=16)
        checks = r7_results.r10_checks(metrics, categories, gate)
        self.assertFalse(checks["new_pass"])
        self.assertFalse(all(checks.values()))

    def test_time_or_old_decrease_fails(self):
        metrics, categories, gate = fake_metrics(time_b=4, time_c=3)
        checks = r7_results.r10_checks(metrics, categories, gate)
        self.assertTrue(checks["new_pass"])
        self.assertFalse(checks["time_pass"])
        metrics, categories, gate = fake_metrics(old_b=16, old_c=15)
        checks = r7_results.r10_checks(metrics, categories, gate)
        self.assertFalse(checks["old_not_lower"])

    def test_duplicate_and_denominator(self):
        rows = [dict(dataset="new48", mode="select", condition=cond,
                     case_id=cid)
                for cond in ("R9", "R10")
                for cid in [f"hold10-{i:02d}-a" for i in range(1, 25)] +
                [f"hold10-{i:02d}-b" for i in range(1, 25)]]
        r10_data.validate_result_rows(rows, {"new48-select": 48})
        with self.assertRaises(r10_data.R10Error):
            r10_data.validate_result_rows(rows + [rows[0]], {"new48-select": 48})
        with self.assertRaises(r10_data.R10Error):
            r10_data.validate_result_rows(rows[:-1], {"new48-select": 48})

    def test_same_weights_and_prompt(self):
        with self.assertRaises(ValueError):
            r7_eval.check_distinct_weights({"R9": "a", "R10": "a"})
        self.assertTrue(r7_eval.check_distinct_weights({"R9": "a", "R10": "b"}))
        with self.assertRaises(ValueError):
            r7_results.require_same_prompt(["a", "b"])
        self.assertEqual(r7_results.require_same_prompt(["a", "a"]), "a")

    def test_rating_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "blind.json").write_text(json.dumps({}), encoding="utf8")
            (folder / "ratings.json").write_text(
                json.dumps({"blind_sha": "wrong", "grades": {}}), encoding="utf8")
            with self.assertRaises(ValueError):
                r7_results.grade([], folder, "R10")


class CheckpointTests(unittest.TestCase):
    def test_resume_detects_completed_steps(self):
        try:
            import torch
        except ModuleNotFoundError:
            self.skipTest("torch 不在本机")
        from lab.loop_study import r10_train
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "last.pt"
            torch.save(dict(freeze="f1",
                            steps=[dict(step=i + 1) for i in range(3)],
                            adapter={}, optimizer={}, cpu=torch.get_rng_state(),
                            cuda=torch.get_rng_state()), path)
            ck = r10_train.load_resume_state(path, "f1")
            self.assertEqual(len(ck["steps"]), 3)
            with self.assertRaises(ValueError):
                r10_train.load_resume_state(path, "f2")
            torch.save(dict(freeze="f1", steps=[dict(step=1), dict(step=3)]),
                       path)
            with self.assertRaises(ValueError):
                r10_train.load_resume_state(path, "f1")

    def test_sanitized_config_has_no_paths(self):
        text = json.dumps(r10_data.sanitized_config(r10_data.load_config()),
                          ensure_ascii=False)
        self.assertNotIn("C:/", text)
        self.assertNotIn("C:\\", text)
        self.assertIn("min_delta_joint", text)


if __name__ == "__main__":
    unittest.main()
