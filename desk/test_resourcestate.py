"""M2 资源状态与等待的原有 12 项测试（按第二轮接口调整，覆盖范围保留）。

不读真实资源，不启动进程。A–F 及新增边界见
desk/test_resourcestate_boundaries.py。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk.resourcestate import (  # noqa: E402
    FakeClock, Measure, Owner, ResourceReading, ResourceSession, ResourceSnapshot,
    ResourceStatus, WaitAction, WaitPolicy,
)


def starting(task="T", *, policy=None, existing=False):
    clock = FakeClock()
    session = ResourceSession(task, model_label="7B", clock=clock,
                              policy=policy or WaitPolicy(),
                              existing_result_readable=existing)
    session.begin_wait("正在等待专用显存", owner=Owner.UNKNOWN)
    clock.advance(session.policy.interval_seconds)
    request = session.poll()
    if request is None:
        return session, clock, None
    return session, clock, request


def started(task="T", *, policy=None, existing=False):
    session, clock, request = starting(task, policy=policy, existing=existing)
    assert request is not None
    assert session.accept_result(request, True, now=clock())
    assert session.start_once()
    return session, clock


class FormattingTests(unittest.TestCase):
    def test_unknown_zero_and_stale_are_distinct(self):
        unknown = ResourceReading()
        zero = ResourceReading(value=0, sampled_at="17:00", source="nvidia-smi",
                               owner=Owner.THIS_TASK, measure=Measure.USED)
        stale = ResourceReading(value=1 << 30, sampled_at="16:50", stale=True,
                                owner=Owner.EXTERNAL, measure=Measure.USED)
        unknown_text = unknown.describe("专用显存")
        self.assertIn("未知", unknown_text)
        self.assertIn("未采样", unknown_text)
        self.assertNotIn("0 B", unknown_text)
        zero_text = zero.describe("专用显存")
        self.assertIn("0 B（已用；实测为 0", zero_text)
        self.assertIn("归属 本任务", zero_text)
        stale_text = stale.describe("专用显存")
        self.assertIn("1.0 GB", stale_text)
        self.assertIn("上次采样 16:50", stale_text)
        self.assertNotIn("0 B", stale_text)

    def test_snapshot_keeps_three_values_separate(self):
        snapshot = ResourceSnapshot(
            system_available=ResourceReading(
                value=8 << 30, sampled_at="17:00", source="GlobalMemoryStatusEx",
                owner=Owner.EXTERNAL, measure=Measure.AVAILABLE),
            dedicated_vram=ResourceReading(
                value=0, sampled_at="17:00", source="nvidia-smi",
                owner=Owner.THIS_TASK, measure=Measure.USED),
            shared_vram=ResourceReading(owner=Owner.UNKNOWN, measure=Measure.USED),
        )
        lines = snapshot.lines()
        self.assertEqual(len(lines), 4)
        self.assertIn("系统可用内存：8.0 GB（可用", lines[0])
        self.assertIn("专用显存：0 B（已用", lines[1])
        self.assertIn("共享显存：未知（已用", lines[2])
        self.assertIn("不相加", lines[3])

    def test_stale_unknown_does_not_become_zero(self):
        reading = ResourceReading(sampled_at="16:50", stale=True,
                                  owner=Owner.UNKNOWN, measure=Measure.USED)
        text = reading.describe("共享显存")
        self.assertIn("未知（已用；上次采样 16:50", text)
        self.assertNotIn("0 B", text)


class WaitTests(unittest.TestCase):
    def test_wait_limit_stops_auto_then_manual_check_starts_once(self):
        policy = WaitPolicy(interval_seconds=5, max_checks=5,
                            max_auto_seconds=100, check_timeout_seconds=10)
        session, clock, request = starting("task-1", policy=policy, existing=True)
        self.assertIsNotNone(request)
        self.assertEqual(session.auto_checks_left, 4)
        self.assertIn("暂停检查", session.actions())
        self.assertIn("取消等待", session.actions())
        self.assertIn("查看已保存结果", session.actions())
        self.assertIn("正在等待专用显存，占用方未知", session.summary())
        self.assertIn("已选配置保持不变", session.summary())
        self.assertIn("已有可查看结果", session.summary())

        self.assertTrue(session.accept_result(request, False, now=clock()))
        for _ in range(4):
            clock.advance(5)
            request = session.poll()
            self.assertIsNotNone(request)
            self.assertIsNone(session.poll())
            self.assertTrue(session.accept_result(request, False, now=clock()))
        self.assertEqual(session.action, WaitAction.LIMIT)
        self.assertTrue(session.manual_offered)
        self.assertIn("已停止自动检查，可手动检查一次", session.summary())
        self.assertIsNone(session.poll())
        self.assertFalse(session.start_once())
        manual = session.manual_check()
        self.assertIsNotNone(manual)
        self.assertIsNone(session.manual_check())
        self.assertTrue(session.accept_result(manual, True, now=clock()))
        self.assertTrue(session.start_once())
        self.assertFalse(session.start_once())
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertEqual(session.model_label, "7B")

    def test_pause_and_resume_require_new_request(self):
        policy = WaitPolicy(interval_seconds=5, max_checks=3, max_auto_seconds=30)
        session, clock, request = starting("task-2", policy=policy)
        self.assertTrue(session.pause(now=clock()))
        self.assertEqual(session.action, WaitAction.PAUSED)
        self.assertIn("已暂停检查，手动继续后再检查", session.summary())
        self.assertFalse(session.accept_result(request, True, now=clock()))
        self.assertFalse(session.start_once())
        self.assertEqual(session.auto_checks_left, 2)
        self.assertAlmostEqual(session.auto_time_left, 25.0)
        self.assertTrue(session.resume(now=clock()))
        self.assertEqual(session.auto_checks_left, 2)
        self.assertEqual(session.model_label, "7B")
        clock.advance(5)
        request = session.poll()
        self.assertIsNotNone(request)
        self.assertTrue(session.accept_result(request, True, now=clock()))
        self.assertTrue(session.start_once())

    def test_s1_external_ownership_and_cancel(self):
        session = ResourceSession("task-3", model_label="7B", clock=FakeClock(),
                                  existing_result_readable=True)
        session.begin_wait("正在等待专用显存", owner=Owner.EXTERNAL)
        self.assertIn("占用方为外部程序", session.summary())
        self.assertIn("查看已保存结果", session.actions())
        self.assertTrue(session.cancel_wait())
        self.assertEqual(session.status, ResourceStatus.UNUSED)
        self.assertEqual(session.action, WaitAction.CANCELLED)
        self.assertTrue(session.cancelled)
        self.assertFalse(session.start_once())
        self.assertIsNone(session.poll())
        self.assertEqual(session.model_label, "7B")
        self.assertIn("已取消等待，不会自动开始", session.summary())

    def test_s1_ready_starts_at_most_once(self):
        session, clock, request = starting("task-4")
        self.assertFalse(session.start_once())
        self.assertTrue(session.accept_result(request, True, now=clock()))
        self.assertTrue(session.ready_available)
        self.assertTrue(session.start_once())
        self.assertFalse(session.start_once())
        self.assertFalse(session.accept_result(request, True, now=clock()))
        self.assertEqual(session.status, ResourceStatus.IN_USE)

    def test_s2_save_and_release_evidence_gate(self):
        session, clock = started("task-6")
        self.assertEqual(session.missing_release_evidence(),
                         ["结果保存完成且可读", "对应进程退出确认", "退出后资源回收确认"])
        self.assertTrue(session.record_save(False))
        self.assertFalse(session.view_available)
        self.assertIn("保存未确认", session.result_text())
        self.assertTrue(session.record_save(True))
        self.assertTrue(session.view_available)
        self.assertIn("已保存本次结果，可以查看", session.result_text())
        self.assertTrue(session.record_process_exit(False))
        self.assertEqual(session.status, ResourceStatus.RELEASING)
        self.assertFalse(session.record_reclaim(True))
        self.assertTrue(session.record_process_exit(True))
        self.assertEqual(session.status, ResourceStatus.RECLAIM_UNVERIFIED)
        self.assertIn("不能显示已释放", session.summary())
        self.assertTrue(session.record_reclaim(True))
        self.assertEqual(session.status, ResourceStatus.RELEASED)
        self.assertIn("本任务占用的资源已释放，其他程序仍可能占用显存",
                      session.summary())

    def test_s2_release_failure_is_not_released(self):
        session, clock = started("task-7")
        self.assertTrue(session.record_save(True))
        self.assertTrue(session.record_process_exit(True))
        self.assertTrue(session.record_release_failure("释放命令返回失败"))
        self.assertEqual(session.status, ResourceStatus.RELEASE_FAILED)
        self.assertIn("释放失败", session.summary())
        self.assertIn("释放命令返回失败", session.summary())
        self.assertFalse(session.record_reclaim(True))
        self.assertEqual(session.status, ResourceStatus.RELEASE_FAILED)
        self.assertFalse(any("已释放" in item for item in session.history))

    def test_s3_sampling_failure_and_stale_events(self):
        session, clock, request = starting("task-8")
        session.record_sample_failure("采样中断")
        self.assertEqual(session.sampling_note, "采样中断")
        self.assertEqual(session.status, ResourceStatus.WAITING)
        self.assertTrue(session.accept_event("task-8"))
        self.assertFalse(session.accept_event("task-9"))
        new = ResourceSession("task-9", model_label="7B", clock=FakeClock())
        new.begin_wait("正在等待专用显存")
        self.assertFalse(session.accept_event(new.token))
        self.assertFalse(new.accept_result(request, True, now=new.clock()))
        self.assertTrue(new.cancel_wait())
        self.assertEqual(new.action, WaitAction.CANCELLED)
        self.assertIsNone(new.poll())
        self.assertFalse(new.start_once())
        self.assertEqual(new.model_label, "7B")


class VocabularyTests(unittest.TestCase):
    def test_status_vocabulary_matches_review_table(self):
        self.assertEqual(
            {status.value for status in ResourceStatus},
            {"未知", "未使用", "等待", "使用中", "释放中", "回收未核实",
             "已释放", "释放失败"})

    def test_session_does_not_switch_model(self):
        session, clock = started("task-10")
        self.assertTrue(session.record_save(True))
        self.assertTrue(session.record_process_exit(True))
        self.assertTrue(session.record_reclaim(True))
        self.assertEqual(session.status, ResourceStatus.RELEASED)
        self.assertEqual(session.model_label, "7B")


if __name__ == "__main__":
    unittest.main()
