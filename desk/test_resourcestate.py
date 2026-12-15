"""M2 资源状态与等待的纯逻辑测试；不读真实资源，不启动进程。"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk.resourcestate import (Owner, ResourceReading, ResourceSession,  # noqa: E402
                                ResourceSnapshot, ResourceStatus, WaitDecision)


class FormattingTests(unittest.TestCase):
    def test_unknown_zero_and_stale_are_distinct(self):
        unknown = ResourceReading()
        zero = ResourceReading(value=0, sampled_at="17:00", source="nvidia-smi",
                               owner=Owner.THIS_TASK)
        stale = ResourceReading(value=1 << 30, sampled_at="16:50", stale=True,
                                owner=Owner.EXTERNAL)
        self.assertIn("未知", unknown.describe("专用显存"))
        self.assertNotIn("0 B", unknown.describe("专用显存"))
        self.assertIn("0 B（实测为 0", zero.describe("专用显存"))
        self.assertIn("归属 本任务", zero.describe("专用显存"))
        self.assertIn("1.0 GB", stale.describe("专用显存"))
        self.assertIn("上次采样 16:50", stale.describe("专用显存"))
        self.assertNotIn("0 B", stale.describe("专用显存"))

    def test_snapshot_keeps_three_values_separate(self):
        snapshot = ResourceSnapshot(
            system_available=ResourceReading(value=8 << 30, sampled_at="17:00",
                                             source="GlobalMemoryStatusEx",
                                             owner=Owner.EXTERNAL),
            dedicated_vram=ResourceReading(value=0, sampled_at="17:00",
                                           source="nvidia-smi", owner=Owner.THIS_TASK),
            shared_vram=ResourceReading(),
        )
        lines = snapshot.lines()
        self.assertEqual(len(lines), 4)
        self.assertIn("系统可用内存：8.0 GB", lines[0])
        self.assertIn("专用显存：0 B", lines[1])
        self.assertIn("共享显存：未知", lines[2])
        self.assertIn("不相加", lines[3])

    def test_stale_unknown_does_not_become_zero(self):
        reading = ResourceReading(sampled_at="16:50", stale=True,
                                  owner=Owner.UNKNOWN)
        text = reading.describe("共享显存")
        self.assertIn("未知（上次采样 16:50）", text)
        self.assertNotIn("0 B", text)


class WaitTests(unittest.TestCase):
    def test_wait_limit_stops_automatic_checks_and_starts_once(self):
        session = ResourceSession("task-1", "7B")
        session.begin_wait("正在等待专用显存", owner=Owner.UNKNOWN,
                           next_check="17:30")
        self.assertEqual(session.status, ResourceStatus.WAITING)
        self.assertIn("继续等待", session.actions())
        self.assertIn("稍后继续", session.actions())
        self.assertIn("取消等待", session.actions())
        self.assertNotIn("查看已保存结果", session.actions())
        session.record_save(True)
        self.assertIn("查看已保存结果", session.actions())
        self.assertEqual(
            session.summary(),
            "已保存本次结果，可以查看。下一步正在等待专用显存，当前占用方未知。"
            "下次检查：17:30。仍使用你选择的配置，模型尚未加载。")

        for _ in range(session.max_checks - 1):
            self.assertEqual(session.tick(), WaitDecision.CHECK)
        self.assertEqual(session.tick(), WaitDecision.STOP)
        self.assertFalse(session.auto_retry)
        self.assertEqual(session.tick(), WaitDecision.IDLE)
        self.assertEqual(session.wait_next(), WaitDecision.IDLE)
        self.assertIn("等待上限", session.summary())
        self.assertTrue(session.resource_ready())
        self.assertTrue(session.start_once())
        self.assertFalse(session.start_once())
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertEqual(session.model_label, "7B")

    def test_defer_and_resume_preserve_request(self):
        session = ResourceSession("task-2", "7B")
        session.begin_wait("正在等待共享显存", owner=Owner.EXTERNAL,
                           next_check="17:40")
        self.assertTrue(session.defer())
        self.assertFalse(session.auto_retry)
        self.assertIn("暂停自动检查", session.summary())
        self.assertEqual(session.tick(), WaitDecision.IDLE)
        self.assertEqual(session.resume(), WaitDecision.CHECK)
        self.assertTrue(session.auto_retry)
        self.assertEqual(session.model_label, "7B")
        self.assertIn("正在等待共享显存", session.summary())

    def test_s1_external_ownership_and_cancel(self):
        session = ResourceSession("task-3", "7B")
        session.begin_wait("正在等待专用显存", owner=Owner.EXTERNAL,
                           next_check="17:35")
        session.record_save(True)
        self.assertIn("外部程序", session.summary())
        self.assertIn("查看已保存结果", session.actions())
        self.assertTrue(session.cancel_wait())
        self.assertEqual(session.status, ResourceStatus.UNUSED)
        self.assertTrue(session.cancelled)
        self.assertFalse(session.resource_ready())
        self.assertFalse(session.start_once())
        self.assertEqual(session.tick(), WaitDecision.IDLE)
        self.assertEqual(session.model_label, "7B")
        self.assertIn("等待已取消", session.summary())

    def test_s1_ready_starts_at_most_once(self):
        session = ResourceSession("task-4", "7B")
        session.begin_wait("正在等待专用显存", owner=Owner.UNKNOWN)
        session.cancel_wait()
        self.assertFalse(session.start_once())
        # 新任务的条件恢复只影响新任务；旧事件不能启动旧任务。
        self.assertFalse(session.accept_event("task-5"))
        self.assertTrue(session.accept_event("task-4"))
        self.assertFalse(session.resource_ready())

    def test_s2_save_and_release_evidence_gate(self):
        session = ResourceSession("task-6", "7B")
        session.begin_wait("正在等待专用显存")
        self.assertTrue(session.start_once())
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        session.record_save(False)
        self.assertFalse(session.save_confirmed)
        session.record_process_exit(True)
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertIn("保存未确认", session.summary())
        session.record_save(True)
        session.record_process_exit(False)
        self.assertEqual(session.status, ResourceStatus.RELEASING)
        self.assertFalse(session.record_reclaim(True))
        self.assertEqual(session.status, ResourceStatus.RELEASING)
        session.record_process_exit(True)
        self.assertEqual(session.status, ResourceStatus.RECLAIM_UNVERIFIED)
        self.assertIn("不能显示已释放", session.summary())
        self.assertTrue(session.record_reclaim(True))
        self.assertEqual(session.status, ResourceStatus.RELEASED)
        self.assertIn("仍可能有其他占用", session.summary())
        self.assertIn("查看已保存结果", session.actions())

    def test_s2_release_failure_is_not_released(self):
        session = ResourceSession("task-7", "7B")
        session.begin_wait("正在等待专用显存")
        session.start_once()
        session.record_save(True)
        session.record_process_exit(True)
        session.record_release_failure("释放命令返回失败")
        self.assertEqual(session.status, ResourceStatus.RELEASE_FAILED)
        self.assertIn("释放失败", session.summary())
        self.assertIn("释放命令返回失败", session.summary())
        self.assertNotIn("已释放", session.history)

    def test_s3_sampling_failure_and_stale_events(self):
        session = ResourceSession("task-8", "7B")
        session.begin_wait("正在等待专用显存")
        session.start_once()
        session.record_sample_failure("采样中断")
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertEqual(session.sampling_note, "采样中断")
        self.assertTrue(session.accept_event("task-8"))
        self.assertFalse(session.accept_event("task-9"))
        new = ResourceSession("task-9", "7B")
        self.assertFalse(session.accept_event(new.task_id))
        self.assertTrue(new.accept_event("task-9"))
        self.assertFalse(new.cancel_wait())
        new.begin_wait("正在等待专用显存")
        self.assertTrue(new.cancel_wait())
        self.assertEqual(new.tick(), WaitDecision.IDLE)
        self.assertFalse(new.start_once())
        self.assertEqual(new.model_label, "7B")


class VocabularyTests(unittest.TestCase):
    def test_status_vocabulary_matches_review_table(self):
        self.assertEqual(
            {status.value for status in ResourceStatus},
            {"未知", "未使用", "等待", "使用中", "释放中", "回收未核实",
             "已释放", "释放失败"})

    def test_session_does_not_switch_model(self):
        session = ResourceSession("task-10", "配置 7B")
        session.begin_wait("正在等待专用显存")
        session.start_once()
        session.record_save(True)
        session.record_process_exit(True)
        session.record_reclaim(True)
        self.assertEqual(session.model_label, "配置 7B")


if __name__ == "__main__":
    unittest.main()
