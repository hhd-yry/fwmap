"""M2 第一批整改：A–F 六组边界与证据关联测试。

对象是纯模拟层，不读取真实系统/GPU，不启动进程。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk.resourcestate import (  # noqa: E402
    EventToken, EvidenceRecord, ExitState, FakeClock, Owner, ResourceSession, SaveState,
    WaitAction, WaitPolicy, ResourceStatus,
)


def waiting(task="T", *, owner=Owner.UNKNOWN, policy=None, clock=None,
            existing=False, resource_id="dedicated-vram", model_label="7B"):
    clock = clock or FakeClock()
    session = ResourceSession(
        task, model_label=model_label, resource_id=resource_id, clock=clock,
        policy=policy or WaitPolicy(), existing_result_readable=existing)
    session.begin_wait("正在等待专用显存", owner=owner)
    return session, clock


def start_used(task="T", *, policy=None, clock=None, existing=False,
               resource_id="dedicated-vram"):
    session, clock = waiting(task, policy=policy, clock=clock, existing=existing,
                             resource_id=resource_id)
    clock.advance(session.policy.interval_seconds)
    request = session.poll()
    assert request is not None
    assert session.accept_result(request, True, now=clock())
    assert session.start_once()
    return session, clock


class ABoundaryTests(unittest.TestCase):
    def test_a_waiting_owners_never_release_without_use(self):
        for owner in (Owner.UNKNOWN, Owner.EXTERNAL, Owner.MIXED):
            with self.subTest(owner=owner):
                session, _ = waiting(owner=owner)
                self.assertFalse(session.record_save(True))
                self.assertFalse(session.record_process_exit(True))
                self.assertFalse(session.record_reclaim(True))
                self.assertFalse(session.started_once)
                self.assertEqual(session.status, ResourceStatus.WAITING)
                self.assertNotIn("已释放", session.summary())
                self.assertNotIn("已保存本次结果", session.summary())
                self.assertFalse(session.view_available)

    def test_a_evidence_needs_same_task_round_and_resource(self):
        session, clock = start_used("A-token")
        bad_round = EventToken(session.task_id, session.round_id + 100, session.resource_id)
        bad_resource = EventToken(session.task_id, session.round_id, "other-resource")
        for token in (bad_round, bad_resource):
            self.assertFalse(session.record_save(True, token=token))
            self.assertFalse(session.record_process_exit(True, token=token))
            self.assertFalse(session.record_reclaim(True, token=token))
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertTrue(session.record_save(True, token=session.token))
        self.assertTrue(session.record_process_exit(True, token=session.token))
        self.assertTrue(session.record_reclaim(True, token=session.token))
        self.assertEqual(session.status, ResourceStatus.RELEASED)


class BBoundaryTests(unittest.TestCase):
    def test_b_pause_invalidates_inflight_and_resume_needs_new_check(self):
        policy = WaitPolicy(interval_seconds=5, max_checks=3, max_auto_seconds=30)
        session, clock = waiting("B", policy=policy)
        self.assertEqual(session.auto_checks_left, 3)
        clock.advance(5)
        old = session.poll()
        self.assertIsNotNone(old)
        self.assertIsNone(session.poll())
        self.assertTrue(session.pause(now=clock()))
        clock.advance(10)
        self.assertEqual(session.auto_checks_left, 2)
        self.assertAlmostEqual(session.auto_time_left, 25.0)
        self.assertFalse(session.ready_available)
        self.assertFalse(session.start_once())
        self.assertFalse(session.accept_result(old, True, now=clock()))
        self.assertFalse(session.start_once())
        self.assertTrue(session.resume(now=clock()))
        self.assertEqual(session.auto_checks_left, 2)
        self.assertAlmostEqual(session.auto_time_left, 25.0)
        clock.advance(5)
        new = session.poll()
        self.assertIsNotNone(new)
        self.assertNotEqual(new.request_id, old.request_id)
        self.assertFalse(session.accept_result(old, True, now=clock()))
        self.assertTrue(session.accept_result(new, True, now=clock()))
        self.assertTrue(session.start_once())
        self.assertFalse(session.start_once())
        self.assertFalse(session.accept_result(new, True, now=clock()))
        self.assertEqual(session.status, ResourceStatus.IN_USE)

    def test_b_pause_freezes_remaining_budget(self):
        policy = WaitPolicy(interval_seconds=5, max_checks=5, max_auto_seconds=60)
        session, clock = waiting("B-freeze", policy=policy)
        clock.advance(5)
        first = session.poll()
        self.assertTrue(session.accept_result(first, False, now=clock()))
        self.assertEqual(session.auto_checks_left, 4)
        self.assertAlmostEqual(session.auto_time_left, 55.0)
        self.assertTrue(session.pause(now=clock()))
        clock.advance(100)
        self.assertEqual(session.auto_checks_left, 4)
        self.assertAlmostEqual(session.auto_time_left, 55.0)
        self.assertTrue(session.resume(now=clock()))
        self.assertEqual(session.auto_checks_left, 4)
        self.assertAlmostEqual(session.auto_time_left, 55.0)


class CBoundaryTests(unittest.TestCase):
    def _drain(self, max_checks):
        policy = WaitPolicy(interval_seconds=5, max_checks=max_checks,
                            max_auto_seconds=100, check_timeout_seconds=10)
        session, clock = waiting("C", policy=policy)
        requests = []
        for _ in range(max_checks):
            clock.advance(5)
            request = session.poll()
            self.assertIsNotNone(request)
            requests.append(request)
            self.assertIsNone(session.poll())       # 不得并行发第二个检查
            self.assertTrue(session.accept_result(request, False, now=clock()))
        return session, clock, requests

    def test_c_auto_requests_match_actual_count_at_limit_1_and_5(self):
        for max_checks in (1, 5):
            with self.subTest(max_checks=max_checks):
                session, clock, requests = self._drain(max_checks)
                self.assertEqual(len(requests), max_checks)
                self.assertEqual([r.kind for r in requests], ["auto"] * max_checks)
                self.assertEqual(session.auto_checks_left, 0)
                self.assertEqual(session.action, WaitAction.LIMIT)
                self.assertTrue(session.manual_offered)
                self.assertIsNone(session.poll())

    def test_c_limit_rejects_old_messages_and_allows_one_manual_check(self):
        session, clock, requests = self._drain(5)
        old = requests[-1]
        self.assertFalse(session.accept_result(old, True, now=clock()))
        self.assertFalse(session.start_once())
        manual = session.manual_check()
        self.assertIsNotNone(manual)
        self.assertEqual(manual.kind, "manual")
        self.assertNotEqual(manual.request_id, old.request_id)
        self.assertIsNone(session.manual_check())
        self.assertFalse(session.accept_result(old, True, now=clock()))
        self.assertTrue(session.accept_result(manual, True, now=clock()))
        self.assertTrue(session.start_once())
        self.assertEqual(session.status, ResourceStatus.IN_USE)

    def test_c_last_request_can_be_processed_normally(self):
        policy = WaitPolicy(interval_seconds=5, max_checks=2, max_auto_seconds=20)
        session, clock = waiting("C-last", policy=policy)
        clock.advance(5)
        first = session.poll()
        self.assertTrue(session.accept_result(first, False, now=clock()))
        clock.advance(5)
        last = session.poll()
        self.assertIsNotNone(last)
        self.assertEqual(session.auto_checks_left, 0)
        self.assertIsNone(session.poll())
        self.assertTrue(session.accept_result(last, True, now=clock()))
        self.assertTrue(session.start_once())
        self.assertEqual(session.status, ResourceStatus.IN_USE)

    def test_c_twelfth_check_at_deadline_and_timeout(self):
        policy = WaitPolicy(interval_seconds=5, max_checks=12,
                            max_auto_seconds=60, check_timeout_seconds=10)
        session, clock = waiting("C-12", policy=policy)
        for index in range(11):
            clock.advance(5)
            request = session.poll()
            self.assertIsNotNone(request)
            self.assertTrue(session.accept_result(request, False, now=clock()))
        self.assertEqual(session.auto_checks_left, 1)
        clock.advance(5)
        last = session.poll()
        self.assertIsNotNone(last)
        self.assertEqual(session.auto_checks_left, 0)
        self.assertAlmostEqual(session.auto_time_left, 0.0)
        clock.advance(5)
        self.assertTrue(session.accept_result(last, True, now=clock()))
        self.assertTrue(session.start_once())

        # 同一序列换成超时：第 12 次过期，不能再被消费。
        session2, clock2 = waiting("C-12-timeout", policy=policy)
        for _ in range(11):
            clock2.advance(5)
            request = session2.poll()
            self.assertTrue(session2.accept_result(request, False, now=clock2()))
        clock2.advance(5)
        last2 = session2.poll()
        clock2.advance(11)
        self.assertFalse(session2.accept_result(last2, True, now=clock2()))
        self.assertFalse(session2.start_once())
        self.assertEqual(session2.action, WaitAction.LIMIT)
        self.assertIsNotNone(session2.manual_check())


class DBoundaryTests(unittest.TestCase):
    def test_d_cancel_rejects_later_state_and_same_round_messages(self):
        session, clock = waiting("D")
        clock.advance(5)
        request = session.poll()
        self.assertTrue(session.cancel_wait(now=clock()))
        self.assertEqual(session.status, ResourceStatus.UNUSED)
        self.assertEqual(session.action, WaitAction.CANCELLED)
        self.assertFalse(session.accept_result(request, True, now=clock()))
        self.assertFalse(session.accept_event("D"))
        self.assertFalse(session.start_once())
        self.assertFalse(session.record_save(True))
        self.assertFalse(session.record_process_exit(True))
        self.assertFalse(session.record_reclaim(True))
        self.assertNotIn("已释放", session.summary())

    def test_d_same_task_new_round_rejects_old_token_and_requests(self):
        old, clock = waiting("D-round")
        clock.advance(5)
        old_request = old.poll()
        new = ResourceSession("D-round", clock=FakeClock())
        new.begin_wait("正在等待专用显存")
        self.assertNotEqual(new.round_id, old.round_id)
        self.assertFalse(new.accept_result(old_request, True, now=5))
        self.assertFalse(new.record_save(True, token=old.token))
        # 新轮正常启动后，旧轮 token 仍不能覆盖新轮状态。
        clock2 = new.clock
        clock2.advance(5)
        request = new.poll()
        self.assertTrue(new.accept_result(request, True, now=clock2()))
        self.assertTrue(new.start_once())
        self.assertFalse(new.record_process_exit(True, token=old.token))
        self.assertFalse(new.record_reclaim(True, token=old.token))
        self.assertEqual(new.status, ResourceStatus.IN_USE)
        self.assertTrue(new.record_save(True, token=new.token))

    def test_d_close_page_rejects_late_notifications(self):
        session, clock = waiting("D-close")
        clock.advance(5)
        request = session.poll()
        self.assertTrue(session.close(now=clock()))
        self.assertFalse(session.accept_result(request, True, now=clock()))
        self.assertFalse(session.accept_event("D-close"))
        self.assertFalse(session.start_once())
        self.assertIsNone(session.poll())
        self.assertFalse(session.record_save(True))
        self.assertFalse(session.record_process_exit(True))
        self.assertFalse(session.record_reclaim(True))
        self.assertEqual(session.action, WaitAction.CLOSED)


class EBoundaryTests(unittest.TestCase):
    def test_e_failure_before_save_is_ignored_and_not_reported_as_saved(self):
        session = ResourceSession("E")
        self.assertFalse(session.record_release_failure("模拟失败"))
        self.assertFalse(session.release_failed)
        self.assertTrue(session.release_error == "")
        self.assertFalse(session.view_available)
        self.assertNotIn("已保存本次结果", session.summary())
        self.assertIn("尚无已保存结果", session.summary())
        self.assertNotIn("查看已保存结果", session.actions())

    def test_e_save_states_and_view_button(self):
        session, clock = start_used("E-save")
        self.assertFalse(session.view_available)
        self.assertTrue(session.record_save(False))
        self.assertFalse(session.view_available)
        self.assertIn("保存未确认", session.result_text())
        self.assertNotIn("已保存本次结果", session.summary())
        self.assertFalse(session.record_release_failure("模拟失败"))
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertTrue(session.record_save(True, readable=False))
        self.assertFalse(session.view_available)
        self.assertIn("暂不可读", session.result_text())
        self.assertTrue(session.record_save(True, readable=True))
        self.assertTrue(session.view_available)
        self.assertIn("已保存本次结果，可以查看", session.result_text())
        self.assertIn("查看已保存结果", session.actions())

    def test_e_previous_result_remains_viewable_when_current_save_fails(self):
        session, clock = start_used("E-old", existing=True)
        self.assertTrue(session.view_available)
        self.assertTrue(session.record_save(True))
        self.assertTrue(session.record_save(False))
        self.assertTrue(session.view_available)
        self.assertEqual(session.save_state, SaveState.UNCONFIRMED)
        text = session.result_text()
        self.assertIn("保存未确认", text)
        self.assertIn("已有可查看结果仍可查看", text)
        self.assertIn("查看已保存结果", session.actions())
        self.assertFalse(session.record_release_failure("模拟失败"))
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertNotIn("已保存本次结果", session.summary())

    def test_e_saved_but_unreadable_and_existing_result(self):
        session, clock = start_used("E-unreadable", existing=True)
        self.assertTrue(session.record_save(True, readable=False))
        self.assertTrue(session.view_available)
        self.assertIn("暂不可读", session.result_text())
        self.assertIn("已有可查看结果仍可查看", session.result_text())


class FBoundaryTests(unittest.TestCase):
    def test_f_release_failure_is_terminal_for_late_success(self):
        session, clock = start_used("F")
        self.assertTrue(session.record_save(True))
        self.assertTrue(session.record_process_exit(True))
        self.assertTrue(session.record_release_failure("模拟失败"))
        self.assertEqual(session.status, ResourceStatus.RELEASE_FAILED)
        self.assertEqual(session.release_error, "模拟失败")
        before = list(session.history)
        self.assertFalse(session.record_reclaim(True))
        self.assertFalse(session.record_process_exit(True))
        self.assertFalse(session.record_save(True))
        self.assertEqual(session.status, ResourceStatus.RELEASE_FAILED)
        self.assertEqual(session.release_error, "模拟失败")
        self.assertEqual(session.history, before)
        self.assertIn("释放失败", session.summary())
        self.assertNotIn("已释放", session.summary())
        self.assertFalse(session.manual_check())

    def test_f_release_failure_requires_confirmed_readable_save(self):
        session, clock = start_used("F-save")
        self.assertFalse(session.record_release_failure("模拟失败"))
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertTrue(session.record_save(True, readable=False))
        self.assertFalse(session.record_release_failure("模拟失败"))
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertTrue(session.record_save(True, readable=True))
        self.assertTrue(session.record_process_exit(True))
        self.assertTrue(session.record_release_failure("模拟失败"))
        self.assertEqual(session.status, ResourceStatus.RELEASE_FAILED)

    def test_late_messages_after_released_do_not_downgrade(self):
        session, clock = start_used("F-released")
        self.assertTrue(session.record_save(True))
        self.assertTrue(session.record_process_exit(True))
        self.assertTrue(session.record_reclaim(True))
        self.assertEqual(session.status, ResourceStatus.RELEASED)
        self.assertFalse(session.record_release_failure("迟到失败"))
        self.assertFalse(session.record_save(True, readable=False))
        self.assertFalse(session.record_process_exit(False))
        self.assertFalse(session.record_reclaim(False))
        self.assertEqual(session.status, ResourceStatus.RELEASED)
        self.assertFalse(session.release_failed)
        self.assertEqual(session.release_error, "")


class EvidenceGateTests(unittest.TestCase):
    def test_evidence_records_carry_times_and_same_token(self):
        session, clock = start_used("G-time")
        records = {record.item: record for record in session.release_evidence()}
        self.assertTrue(records["本次资源归属"].ready)
        self.assertEqual(records["本次资源归属"].token, session.token)
        self.assertIsNotNone(records["本次资源归属"].recorded_at)
        for item in ("结果保存完成且可读", "对应进程退出确认", "退出后资源回收确认"):
            self.assertFalse(records[item].ready)
            self.assertIsNone(records[item].recorded_at)
        clock.advance(2)
        self.assertTrue(session.record_save(True, now=clock()))
        clock.advance(3)
        self.assertTrue(session.record_process_exit(True, now=clock()))
        clock.advance(4)
        self.assertTrue(session.record_reclaim(True, now=clock()))
        records = {record.item: record for record in session.release_evidence()}
        self.assertEqual(session.missing_release_evidence(), [])
        for record in records.values():
            self.assertTrue(record.ready)
            self.assertIsNotNone(record.recorded_at)
            self.assertEqual(record.token, session.token)
        self.assertLessEqual(records["本次资源归属"].recorded_at,
                             records["结果保存完成且可读"].recorded_at)
        self.assertLessEqual(records["结果保存完成且可读"].recorded_at,
                             records["对应进程退出确认"].recorded_at)
        self.assertLessEqual(records["对应进程退出确认"].recorded_at,
                             records["退出后资源回收确认"].recorded_at)
        self.assertTrue(all(isinstance(record, EvidenceRecord)
                            for record in session.release_evidence()))

    def test_evidence_times_clear_when_current_step_is_not_confirmed(self):
        session, clock = start_used("G-clear")
        self.assertTrue(session.record_save(True))
        self.assertIsNotNone(session.save_evidence_at)
        self.assertTrue(session.record_save(False))
        self.assertIsNone(session.save_evidence_at)
        self.assertIn("结果保存完成且可读", session.missing_release_evidence())
        self.assertTrue(session.record_save(True, readable=False))
        self.assertIsNone(session.save_evidence_at)
        self.assertTrue(session.record_process_exit(False))
        self.assertIsNone(session.exit_evidence_at)
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertTrue(session.record_process_exit(True))
        self.assertIsNotNone(session.exit_evidence_at)
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertTrue(session.record_save(True))
        self.assertEqual(session.status, ResourceStatus.RECLAIM_UNVERIFIED)

    def test_four_evidence_items_missing_one_keeps_unverified(self):
        session, clock = start_used("G")
        self.assertEqual(session.missing_release_evidence(),
                         ["结果保存完成且可读", "对应进程退出确认", "退出后资源回收确认"])
        self.assertTrue(session.record_save(True))
        self.assertIn("对应进程退出确认", session.missing_release_evidence())
        self.assertTrue(session.record_process_exit(False))
        self.assertEqual(session.status, ResourceStatus.RELEASING)
        self.assertTrue(session.record_process_exit(True))
        self.assertEqual(session.status, ResourceStatus.RECLAIM_UNVERIFIED)
        self.assertEqual(session.missing_release_evidence(), ["退出后资源回收确认"])
        self.assertNotIn("本任务占用的资源已释放", session.summary())
        self.assertTrue(session.record_reclaim(True))
        self.assertEqual(session.status, ResourceStatus.RELEASED)
        self.assertEqual(session.missing_release_evidence(), [])
        self.assertIn("本任务占用的资源已释放，其他程序仍可能占用显存",
                      session.summary())

    def test_save_missing_blocks_release_even_after_exit_and_reclaim(self):
        session, clock = start_used("G2")
        self.assertTrue(session.record_process_exit(True))
        self.assertTrue(session.record_reclaim(True))
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertIn("结果保存完成且可读", session.missing_release_evidence())
        self.assertTrue(session.record_save(True))
        self.assertEqual(session.status, ResourceStatus.RELEASED)

    def test_reclaim_before_exit_is_rejected(self):
        session, clock = start_used("G3")
        self.assertTrue(session.record_save(True))
        self.assertFalse(session.record_reclaim(True))
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertTrue(session.record_process_exit(True))
        self.assertEqual(session.status, ResourceStatus.RECLAIM_UNVERIFIED)
        self.assertTrue(session.record_reclaim(True))
        self.assertEqual(session.status, ResourceStatus.RELEASED)


class CheckValidityTests(unittest.TestCase):
    def test_ready_requires_valid_check_and_is_consumed_once(self):
        session, clock = waiting("H")
        self.assertFalse(session.start_once())
        self.assertIsNone(session.poll())
        clock.advance(5)
        request = session.poll()
        self.assertIsNotNone(request)
        self.assertIsNone(session.poll())
        self.assertTrue(session.accept_result(request, True, now=clock()))
        self.assertTrue(session.ready_available)
        self.assertFalse(session.accept_result(request, True, now=clock()))
        self.assertTrue(session.start_once())
        self.assertFalse(session.start_once())
        self.assertFalse(session.ready_available)
        self.assertEqual(session.status, ResourceStatus.IN_USE)
        self.assertEqual(session.save_state, SaveState.NONE)
        self.assertEqual(session.exit_state, ExitState.NOT_REPORTED)

    def test_timeout_consumes_request_and_does_not_allow_old_ready(self):
        session, clock = waiting("H2")
        clock.advance(5)
        request = session.poll()
        clock.advance(11)
        self.assertFalse(session.accept_result(request, True, now=clock()))
        self.assertFalse(session.start_once())
        self.assertIsNone(session.active_request)
        self.assertFalse(session.record_save(True))

    def test_cancel_and_pause_after_start_are_rejected(self):
        session, clock = waiting("H3")
        clock.advance(5)
        request = session.poll()
        self.assertTrue(session.accept_result(request, True, now=clock()))
        self.assertTrue(session.start_once())
        self.assertFalse(session.cancel_wait(now=clock()))
        self.assertFalse(session.pause(now=clock()))
        self.assertFalse(session.resume(now=clock()))


if __name__ == "__main__":
    unittest.main()
