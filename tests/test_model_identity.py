#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""R14-M1 只读模型身份：10 组显示样例、专项复核与台账边界，不打开窗口。"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fwmap import modelidentity as MI  # noqa: E402
from desk.workspace_ui import _model_text  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "r14_model_display.json"
LABELS = ("任务：普通复核", "配置基座：", "实际基座：", "配置适配器：",
          "实际适配器：", "请求加载：", "加载结果：", "差异原因：",
          "版本来源：", "权重核对：", "台账核对：")


def cases():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


class NormalIdentityTests(unittest.TestCase):
    def make_archive(self, llm):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder = Path(tmp.name) / "archive"
        folder.mkdir()
        (folder / "run.json").write_text(json.dumps({
            "input": "synthetic.bin", "mode": "auto", "status": "completed",
            "run_id": "r14-sample", "started_at": "2026-12-14 10:00:00",
            "llm": llm}, ensure_ascii=False), encoding="utf-8")
        return folder

    def test_summary_rules_still_match_ten_baseline_cases(self):
        for case in cases():
            with self.subTest(case=case["id"]):
                self.assertEqual(_model_text(case["synthetic_llm"]),
                                 case["r13_expected_summary"])

    def test_ten_details_are_explicit_and_read_only(self):
        for case in cases():
            with self.subTest(case=case["id"]):
                folder = self.make_archive(case["synthetic_llm"])
                before = (folder / "run.json").read_bytes()
                detail = MI.record_model_detail(folder)
                text = MI.detail_text(detail)
                self.assertEqual(before, (folder / "run.json").read_bytes())
                for label in LABELS:
                    self.assertIn(label, text)
                self.assertIn("数据来源：历史记录", text)
                self.assertIn("不读取当前设置，不加载模型，不改写归档", text)
                normal = detail["normal"]
                cid = case["id"]

                if cid == "M1-01":
                    self.assertEqual(normal["configured"]["display"], "Demo-7B")
                    self.assertEqual(normal["loaded"]["display"], "Demo-7B")
                    self.assertIn("路径相同", normal["result"]["display"])
                    self.assertIn("名称一致不等于权重已核验",
                                  normal["difference"]["display"])
                    self.assertIn("未核实", normal["weights"])
                elif cid == "M1-02":
                    self.assertIn("Demo-7B", text)
                    self.assertIn("Demo-1.5B", text)
                    self.assertIn("配置与实际不同", normal["result"]["display"])
                    self.assertIn("未记录", normal["difference"]["display"])
                    self.assertNotIn("内存不足", text)
                    self.assertNotIn("显存", text)
                elif cid == "M1-03":
                    self.assertEqual(normal["loaded"]["state"], "missing")
                    self.assertIn("未记录", normal["loaded"]["display"])
                    self.assertIn("加载未记录", normal["result"]["display"])
                    self.assertNotIn("实际加载已记录", text)
                elif cid == "M1-04":
                    self.assertEqual(normal["configured"]["state"], "missing")
                    self.assertEqual(normal["loaded"]["state"], "missing")
                    self.assertIn("配置基座：未记录", text)
                    self.assertIn("实际基座：未记录", text)
                    self.assertNotIn("Demo-", text)
                elif cid == "M1-05":
                    self.assertEqual(normal["configured"]["state"], "missing")
                    self.assertIn("Demo-1.5B", normal["loaded"]["display"])
                    self.assertIn("配置未记录", normal["result"]["display"])
                elif cid == "M1-06":
                    self.assertEqual(normal["loaded"]["state"], "blank")
                    self.assertIn("空白", normal["loaded"]["display"])
                    self.assertIn("空白", normal["result"]["display"])
                    self.assertIn("Demo-7B", normal["configured"]["display"])
                elif cid == "M1-07":
                    self.assertEqual(normal["llm_state"], "invalid")
                    self.assertIn("无法核对", normal["configured"]["display"])
                    self.assertIn("无法核对", normal["loaded"]["display"])
                    self.assertIn("无法核对", normal["result"]["display"])
                    self.assertIn("其他可读信息仍可查看", text)
                elif cid == "M1-08":
                    self.assertEqual(normal["configured"]["display"], "First-7B")
                    self.assertEqual(normal["loaded"]["display"], "Second-7B")
                    self.assertIn("参数规模相同", normal["difference"]["display"])
                    self.assertIn("配置与实际不同", normal["result"]["display"])
                elif cid == "M1-09":
                    self.assertIn("sample-A/Demo-7B", text)
                    self.assertIn("sample-B/Demo-7B", text)
                    self.assertIn("记录路径不同", normal["difference"]["display"])
                    self.assertIn("权重是否一致无法核对",
                                  normal["difference"]["display"])
                    self.assertIn("配置与实际路径不同", normal["result"]["display"])
                elif cid == "M1-10":
                    self.assertEqual(normal["configured"]["display"], "Demo-7B")
                    self.assertEqual(normal["loaded"]["state"], "invalid")
                    self.assertIn("无法核对", normal["loaded"]["display"])
                    self.assertIn("无法核对", normal["result"]["display"])

    def test_placeholder_values_are_not_model_names(self):
        detail = MI.normal_identity({"llm": {
            "configured": "Demo-7B", "loaded": "(未知)"}})
        self.assertEqual(detail["loaded"]["state"], "placeholder")
        self.assertIn("未记录", detail["loaded"]["display"])
        self.assertNotIn("实际加载已记录", detail["result"]["display"])
        self.assertEqual(detail["ledger"]["state"], "recorded")

    def test_config_only_ledger_name_match_does_not_claim_loaded(self):
        detail = MI.normal_identity({"llm": {
            "configured": "Qwen2.5-Coder-7B-Instruct"}})
        self.assertIn("配置基座名称与台账一致", detail["ledger"]["display"])
        self.assertIn("实际加载未记录", detail["ledger"]["display"])
        self.assertNotIn("未在台账登记", detail["ledger"]["display"])
        self.assertIn("加载未记录", detail["result"]["display"])
        text = MI.detail_text(MI.record_model_detail(self.make_archive({
            "configured": "Qwen2.5-Coder-7B-Instruct"})))
        self.assertIn("实际基座：未记录", text)
        self.assertNotIn("未在台账登记", text)

    def test_loaded_only_ledger_name_match(self):
        detail = MI.normal_identity({"llm": {
            "loaded": "C:/models/Qwen2.5-Coder-7B-Instruct"}})
        self.assertIn("实际基座名称与台账一致", detail["ledger"]["display"])
        self.assertIn("配置未记录", detail["ledger"]["display"])
        self.assertNotIn("未在台账登记", detail["ledger"]["display"])


class SpecialIdentityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / "archive"
        self.folder.mkdir()
        (self.folder / "run.json").write_text(json.dumps({
            "input": "synthetic.bin", "mode": "auto", "status": "completed",
            "run_id": "special-sample", "started_at": "2026-12-14 10:00:00",
            "llm": {"configured": "Demo-7B", "loaded": "Demo-7B"}}),
            encoding="utf-8")

    def add_review(self, review_id, model, status="submitted", final=None,
                   failure_stage=None, failure_reason=None, omit_status=False):
        folder = self.folder / "reviews" / review_id
        folder.mkdir(parents=True)
        data = {"review_id": review_id, "created_at": "2026-12-14T10:00:00+0800",
                "status": status, "model": model,
                "failure_stage": failure_stage,
                "failure_reason": failure_reason,
                "final": final}
        if omit_status:
            data.pop("status")
        (folder / "review.json").write_text(json.dumps(data, ensure_ascii=False),
                                           encoding="utf-8")

    def model_for(self, adapter_sha, *, base_ok=True, base_model=None):
        base = base_model or "C:/models/Demo-7B"
        config_sha = MI.LEDGER["base"]["config_sha256"]
        return {
            "base": base, "adapter": "C:/models/adapter",
            "base_identity": {"path": base, "exists": True,
                              "config_sha256": config_sha},
            "adapter_identity": {"path": "C:/models/adapter", "exists": True,
                                 "weight_sha256": adapter_sha,
                                 "base_model_name_or_path": base},
            "base_identity_ok": base_ok,
            "loaded_base_config_sha256": config_sha,
            "loaded_adapter_sha256": adapter_sha,
            "quantization": "4-bit NF4 / FP16 compute",
        }

    def test_r5_review_is_confirmed_and_task_matches(self):
        self.add_review("r5-review", self.model_for(MI.LEDGER["r5"]["weight_sha256"]),
                        final={"claim": "采集无效"})
        detail = MI.record_model_detail(self.folder)
        review = detail["special"]["reviews"][0]
        self.assertEqual(review["result"]["state"], "confirmed")
        self.assertIn("任务匹配", review["task_match"]["display"])
        self.assertIn("R5", review["task_match"]["display"])
        self.assertIn("台账一致", review["ledger"]["base"])
        self.assertIn("基座权重摘要未登记（未核实）", review["ledger"]["base"])
        text = MI.detail_text(detail)
        self.assertIn("已确认加载", text)
        self.assertIn("任务：日志专项复核", text)
        self.assertNotIn("失败/未完成", text)

    def test_r9_review_is_different_task_not_substituted(self):
        self.add_review("r9-review", self.model_for(MI.LEDGER["r9"]["weight_sha256"]))
        detail = MI.record_model_detail(self.folder)
        review = detail["special"]["reviews"][0]
        self.assertIn("任务不匹配", review["task_match"]["display"])
        self.assertIn("归档选读", review["task_match"]["display"])
        self.assertIn("不接日志专项复核", review["task_match"]["display"])
        self.assertNotIn("任务匹配：", review["task_match"]["display"])
        self.assertIn("任务不匹配", MI.detail_text(detail))

    def test_failed_review_explains_stage_and_keeps_missing_model(self):
        self.add_review("failed-review", {}, status="failed",
                        failure_stage="catalog",
                        failure_reason="归档里没有可用的观察记录")
        detail = MI.record_model_detail(self.folder)
        review = detail["special"]["reviews"][0]
        self.assertEqual(review["model_state"], "missing")
        self.assertIn("未记录", review["result"]["display"])
        self.assertIn("阶段：catalog", review["failure"])
        self.assertIn("归档里没有可用的观察记录", review["failure"])
        text = MI.detail_text(detail)
        self.assertIn("失败/未完成：未完成（阶段：catalog", text)
        self.assertIn("加载结果：未记录", text)

    def test_base_identity_failure_is_not_confirmed(self):
        self.add_review("bad-base", self.model_for(
            MI.LEDGER["r5"]["weight_sha256"], base_ok=False))
        review = MI.record_model_detail(self.folder)["special"]["reviews"][0]
        self.assertIn("基座身份核对未通过", review["result"]["display"])
        self.assertIn("未通过", review["result"]["display"])
        self.assertNotEqual(review["result"]["state"], "confirmed")

    def test_negative_flag_alone_keeps_main_failure_and_lists_missing_names(self):
        self.add_review("negative-flag", {"base_identity_ok": False})
        review = MI.record_model_detail(self.folder)["special"]["reviews"][0]
        self.assertEqual(review["result"]["state"], "failed")
        self.assertIn("基座身份核对未通过", review["result"]["display"])
        self.assertIn("基座名称未记录", review["result"]["display"])
        self.assertIn("适配器名称未记录", review["result"]["display"])
        self.assertIn("基座身份核对未通过", MI.detail_text(
            MI.record_model_detail(self.folder)))

    def test_invalid_digest_is_not_confirmed(self):
        bad_adapter = self.model_for("x")
        bad_adapter["loaded_adapter_sha256"] = "x"
        self.add_review("bad-adapter", bad_adapter)
        review = MI.record_model_detail(self.folder)["special"]["reviews"][0]
        self.assertNotEqual(review["result"]["state"], "confirmed")
        self.assertIn("无法核对", review["result"]["display"])
        self.assertIn("格式无效", review["ledger"]["tasks"])
        self.assertNotIn("任务匹配：", review["task_match"]["display"])

        bad_base = self.model_for(MI.LEDGER["r5"]["weight_sha256"])
        bad_base["base_identity"]["config_sha256"] = "x"
        bad_base["loaded_base_config_sha256"] = "x"
        self.add_review("bad-base-digest", bad_base)
        detail = MI.record_model_detail(self.folder)
        review = [r for r in detail["special"]["reviews"]
                  if r["review_id"] == "bad-base-digest"][0]
        self.assertNotEqual(review["result"]["state"], "confirmed")
        self.assertIn("格式无效", review["result"]["display"])
        self.assertIn("格式无效", review["ledger"]["base"])
        self.assertIn("无法核对", MI.detail_text(detail))

    def test_identity_exists_false_conflicts_with_digest(self):
        for field in ("adapter_identity", "base_identity"):
            with self.subTest(field=field):
                model = self.model_for(MI.LEDGER["r5"]["weight_sha256"])
                model[field]["exists"] = False
                rid = "absent-" + field
                self.add_review(rid, model)
                detail = MI.record_model_detail(self.folder)
                review = [r for r in detail["special"]["reviews"]
                          if r["review_id"] == rid][0]
                self.assertEqual(review["result"]["state"], "conflict")
                self.assertIn("无法确认", review["result"]["display"])
                self.assertIn("存在性", review["result"]["display"])
                self.assertIn("冲突", review["result"]["display"])
                # 台账对应版本仍可说明，但不等于当次加载已确认。
                self.assertIn("R5", review["ledger"]["tasks"])
                self.assertIn("任务匹配", review["task_match"]["display"])

    def test_identity_only_is_not_confirmed(self):
        model = {
            "base_identity_ok": True,
            "adapter_identity": {
                "path": "C:/models/adapter", "exists": True,
                "weight_sha256": MI.LEDGER["r5"]["weight_sha256"]},
            "loaded_adapter_sha256": MI.LEDGER["r5"]["weight_sha256"],
        }
        self.add_review("identity-only", model)
        review = MI.record_model_detail(self.folder)["special"]["reviews"][0]
        self.assertNotEqual(review["result"]["state"], "confirmed")
        self.assertIn("仅有身份摘要", review["result"]["display"])
        self.assertIn("不能推断当次加载", review["result"]["display"])
        self.assertIn("R5", review["ledger"]["tasks"])

    def test_status_list_object_and_missing_do_not_break_other_reviews(self):
        valid = self.model_for(MI.LEDGER["r5"]["weight_sha256"])
        self.add_review("normal", valid)
        self.add_review("list-status", valid, status=[])
        self.add_review("object-status", valid, status={})
        self.add_review("missing-status", {}, omit_status=True)
        self.add_review("missing-status-model", valid, omit_status=True)
        detail = MI.record_model_detail(self.folder)
        special = detail["special"]
        self.assertEqual(special["count"], 5)
        by_id = {r["review_id"]: r for r in special["reviews"]}
        # 正常记录仍可确认，其他异常只标在对应记录上。
        self.assertEqual(by_id["normal"]["result"]["state"], "confirmed")
        for rid in ("list-status", "object-status"):
            self.assertIn("无法核对", by_id[rid]["status_display"])
            self.assertIn("状态字段无效", by_id[rid]["failure"])
            self.assertNotEqual(by_id[rid]["result"]["state"], "confirmed")
            self.assertIn("无法确认", by_id[rid]["result"]["display"])
        self.assertEqual(by_id["missing-status"]["status_display"], "未记录")
        self.assertEqual(by_id["missing-status"]["failure"], "")
        self.assertIn("未记录", by_id["missing-status"]["result"]["display"])
        self.assertEqual(by_id["missing-status-model"]["status_display"], "未记录")
        self.assertEqual(by_id["missing-status-model"]["failure"], "")
        self.assertNotEqual(by_id["missing-status-model"]["result"]["state"],
                            "confirmed")
        text = MI.detail_text(detail)
        self.assertIn("normal", text)
        self.assertIn("list-status", text)
        self.assertIn("无法核对（状态字段类型异常）", text)

    def test_one_review_parser_failure_does_not_hide_others(self):
        self.add_review("good-one", self.model_for(MI.LEDGER["r5"]["weight_sha256"]))
        self.add_review("weird-one", {})
        original = MI._special_review

        def flaky(review):
            if review.get("review_id") == "weird-one":
                raise TypeError("unhashable type: 'list'")
            return original(review)

        with patch.object(MI, "_special_review", side_effect=flaky):
            detail = MI.record_model_detail(self.folder)
        reviews = {r["review_id"]: r for r in detail["special"]["reviews"]}
        self.assertEqual(reviews["good-one"]["result"]["state"], "confirmed")
        self.assertEqual(reviews["weird-one"]["result"]["state"], "invalid")
        self.assertIn("解析异常", reviews["weird-one"]["result"]["display"])
        self.assertIn("无法核对", MI.detail_text(detail))

    def test_malformed_model_field_is_not_a_crash(self):
        self.add_review("bad-model", ["not", "an", "object"])
        detail = MI.record_model_detail(self.folder)
        review = detail["special"]["reviews"][0]
        self.assertEqual(review["model_state"], "invalid")
        self.assertIn("无法核对", review["result"]["display"])
        self.assertIn("无法核对", MI.detail_text(detail))

    def test_unreadable_and_mismatched_reviews_are_reported(self):
        self.add_review("good-review", self.model_for(MI.LEDGER["r5"]["weight_sha256"]))
        bad = self.folder / "reviews" / "broken-review"
        bad.mkdir()
        (bad / "review.json").write_text("[", encoding="utf-8")
        mismatch = self.folder / "reviews" / "wrong-id"
        mismatch.mkdir()
        (mismatch / "review.json").write_text(json.dumps({
            "review_id": "another-id", "status": "submitted"}), encoding="utf-8")
        detail = MI.record_model_detail(self.folder)
        special = detail["special"]
        self.assertEqual(special["count"], 1)
        self.assertEqual(len(special["errors"]), 2)
        text = MI.detail_text(detail)
        self.assertIn("无法读取的复核记录", text)
        self.assertIn("review_id 与目录不一致", text)

    def test_not_a_read_only_mutation(self):
        self.add_review("r5-review", self.model_for(MI.LEDGER["r5"]["weight_sha256"]))
        paths = [self.folder / "run.json"] + sorted(
            (self.folder / "reviews").glob("*/review.json"))
        before = {p: p.read_bytes() for p in paths}
        MI.detail_text(MI.record_model_detail(self.folder))
        self.assertEqual(before, {p: p.read_bytes() for p in paths})


class LedgerTests(unittest.TestCase):
    def test_ledger_states_roles_and_unverified_weight(self):
        text = MI.ledger_text()
        self.assertIn("基座 + R5", text)
        self.assertIn("R9", text)
        self.assertIn("任务不匹配", text)
        self.assertIn("归档选读", text)
        self.assertIn("不能直接互换", text)
        self.assertIn("配置文件摘要", text)
        self.assertIn("基座权重摘要：未登记（未核实）", text)
        self.assertIn(MI.LEDGER["base"]["config_sha256"], text)
        self.assertIn(MI.LEDGER["r9"]["weight_sha256"], text)
        summary = MI.ledger_summary()
        self.assertIn("基座 + R5", summary)
        self.assertIn("R9", summary)
        self.assertIn("不接日志专项复核", summary)

    def test_applicability_rows_keep_tasks_separate(self):
        rows = dict(MI.applicability_rows())
        self.assertIn("普通复核", rows)
        self.assertIn("日志专项复核", rows)
        self.assertIn("R9", rows["归档选读候选"])
        self.assertIn("不接日志专项复核", rows["归档选读候选"])


if __name__ == "__main__":
    unittest.main()
