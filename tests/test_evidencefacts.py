#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""R13 事实解释与计时口径：抽样合成样例，不加载模型、不访问归档。"""

import json
import os
import sys
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import evidencefacts, timing  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "r13_acceptance.json"


def cases():
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return {c["id"]: c for c in data.get("display") or []}


class EvidenceFactsTests(unittest.TestCase):
    def test_f01_complete_range_time_unknown(self):
        case = cases()["F01"]
        facts = evidencefacts.facts_from_observation(case["input"]["observation"])
        self.assertEqual(facts["channel"]["text"], "通过")
        self.assertEqual(facts["range"]["text"], "完整")
        self.assertEqual(facts["time_relation"]["text"], "未核实")
        self.assertEqual(facts["app_events"]["app_lines"], 0)
        self.assertEqual(facts["app_events"]["related_events"], 0)
        self.assertEqual(facts["original"]["kind"], "no_event")
        flag = evidencefacts.review_flag(
            case["input"]["review"]["final"]["claim"], facts)
        self.assertEqual(flag["flag"], "待人工核对")
        self.assertEqual(flag["advice"], "采集无效")
        self.assertFalse(flag["rewrite_original"])
        self.assertIn("时间", flag["reason"])

    def test_f02_incomplete_zero_is_not_measured(self):
        case = cases()["F02"]
        facts = evidencefacts.facts_from_observation(case["input"]["observation"])
        self.assertEqual(facts["channel"]["text"], "未记录")
        self.assertEqual(facts["range"]["text"], "未核实")
        self.assertEqual(facts["time_relation"]["text"], "未核实")
        self.assertIsNone(facts["app_events"]["app_lines"])
        self.assertEqual(facts["app_events"]["display"], "未记录")
        self.assertIsNone(facts["app_events"]["related_events"])
        self.assertEqual(facts["app_events"]["related_display"], "未记录")
        self.assertFalse(evidencefacts.review_flag(
            "本窗口未观察到", facts)["rewrite_original"])

    def test_f03_channel_failure_and_incomplete_range(self):
        case = cases()["F03"]
        facts = evidencefacts.facts_from_observation(case["input"]["observation"])
        self.assertEqual(facts["channel"]["text"], "未通过")
        self.assertEqual(facts["range"]["text"], "不完整")
        self.assertEqual(facts["time_relation"]["text"], "未核实")
        flag = evidencefacts.review_flag("本窗口未观察到", facts)
        self.assertEqual(flag["flag"], "待人工核对")

    def test_f04_app_lines_and_related_events_separate(self):
        case = cases()["F04"]
        facts = evidencefacts.facts_from_observation(case["input"]["observation"])
        self.assertEqual(facts["app_events"]["app_lines"], 2)
        self.assertEqual(facts["app_events"]["related_events"], 0)
        self.assertEqual(facts["app_events"]["scope"], "仅限本次操作和日志来源")
        self.assertIn("应用行数：2 行", evidencefacts.summary_text(facts))
        flag = evidencefacts.review_flag("观察到本次事件", facts)
        self.assertEqual(flag["flag"], "待人工核对")
        self.assertIn("关联事件", flag["reason"])

    def test_incomplete_placeholder_zero_is_not_measured(self):
        obs = cases()["F03"]["input"]["observation"]
        facts = evidencefacts.facts_from_observation(obs)
        self.assertIsNone(facts["app_events"]["app_lines"])
        self.assertEqual(facts["app_events"]["display"], "未记录")
        self.assertFalse(facts["no_event_confirmed"])
        self.assertEqual(evidencefacts.review_flag(
            "本窗口未观察到", facts)["flag"], "待人工核对")

    def test_incomplete_related_events_placeholder_zero_is_not_measured(self):
        obs = json.loads(json.dumps(cases()["F03"]["input"]["observation"]))
        obs["related_events"] = 0                 # 未完成时的占位零
        facts = evidencefacts.facts_from_observation(obs)
        self.assertIsNone(facts["app_events"]["related_events"])
        self.assertEqual(facts["app_events"]["related_display"], "未记录")
        self.assertFalse(facts["no_event_confirmed"])
        self.assertNotIn("关联事件 0 条", evidencefacts.summary_text(facts))

    def test_conflicting_window_range_is_not_complete(self):
        facts = evidencefacts.facts_from_observation({
            "observation_ok": True,
            "log": {"collected": True, "app_lines": 0,
                    "channel": {"ok": True},
                    "window": {"complete": True, "start": 20, "end": 10}},
            "result": {"kind": "no_event"},
        })
        self.assertEqual(facts["range"]["state"], "conflict")
        self.assertIn("冲突", facts["range"]["text"])
        self.assertFalse(facts["no_event_confirmed"])


class TimingTests(unittest.TestCase):
    def test_t01_separate_ranges(self):
        case = cases()["T01"]
        view = timing.view(case["input"]["run"], case["input"]["report"],
                           case["input"]["review"])
        self.assertEqual(view["host_seconds"], 810)
        self.assertEqual(view["analysis_seconds"], 784.5)
        self.assertEqual(view["review_seconds"], 43.256)

    def test_t02_missing_finished_not_invented(self):
        case = cases()["T02"]
        view = timing.view(case["input"]["run"])
        self.assertIsNone(view["host_seconds"])
        self.assertEqual(view["host_display"], "未记录")

    def test_t03_timezone_mismatch_and_negative_not_displayed(self):
        view = timing.view({"started_at": "2026-12-01T10:00:00+08:00",
                            "finished_at": "2026-12-01 10:13:30"})
        self.assertIsNone(view["host_seconds"])
        self.assertIn("无法核对", view["host_display"])
        self.assertIn("时区", view["host_display"])
        negative = timing.view({"started_at": "2026-12-01 10:13:30",
                                "finished_at": "2026-12-01 10:00:00"})
        self.assertIsNone(negative["host_seconds"])
        self.assertIn("无法核对", negative["host_display"])
        self.assertIn("早于", negative["host_display"])

    def test_t04_negative_phase_and_review_seconds_not_displayed(self):
        view = timing.view(
            {}, {"stats": {"elapsed": -3}},
            {"timings": {"total_s": -4}})
        self.assertIsNone(view["analysis_seconds"])
        self.assertIsNone(view["review_seconds"])
        self.assertIn("无法核对", view["analysis_display"])
        self.assertIn("原值为负（-3 秒）", view["analysis_display"])
        self.assertIn("无法核对", view["review_display"])
        self.assertIn("原值为负（-4 秒）", view["review_display"])
        self.assertFalse(view["analysis_display"].startswith("-"))
        self.assertFalse(view["review_display"].startswith("-"))


if __name__ == "__main__":
    unittest.main()
