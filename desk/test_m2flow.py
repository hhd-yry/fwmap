"""M2 第四批：等待控制与真实释放证据测试（FakeClock/FakeSampler，不读本机 GPU）。"""
from datetime import datetime
from pathlib import Path
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk import resourcestate as rs  # noqa: E402
from desk.m2flow import (  # noqa: E402
    M2FlowController, M2ReleaseTracker, TRIAL_POLICY, estimate_need_vram_gb,
    inspect_saved_result, model_weight_gb,
)
from desk.resourcesample import (  # noqa: E402
    ResourceSampler, SystemMemory, evaluate_wait,
)
from desk.test_resourcesample import (  # noqa: E402
    FakeRunner, MIB, smi_csv,
)

GIB = 1 << 30


class FakeClock:
    def __init__(self, value=100.0):
        self.value = float(value)

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += float(seconds)


def make_sample(*, used=551, free=7406, total=8188, smi_rc=0, memory_ok=True):
    runner = FakeRunner(
        smi_rc=smi_rc,
        smi_out=smi_csv(used=used, free=free, total=total) if smi_rc == 0 else None,
        smi_err="smi failed" if smi_rc else "")
    if smi_rc:
        runner.smi_out = ""
    memory = (SystemMemory(5 * GIB, 16 * GIB, "GlobalMemoryStatusEx")
              if memory_ok else SystemMemory(None, None, "GlobalMemoryStatusEx", "内存失败"))
    sampler = ResourceSampler(
        platform_name="win32", nvidia_smi="nvidia-smi", runner=runner,
        which=lambda name: name, timeout=2.0,
        memory_reader=lambda: memory,
        now=lambda: datetime(2026, 12, 16, 14, 20, 5),
        clock=lambda: 0.0, windows_counters=True)
    return sampler.sample()


class FakeSampler:
    def __init__(self, samples):
        self.samples = list(samples)
        self.calls = 0

    def sample(self):
        self.calls += 1
        if not self.samples:
            raise AssertionError("FakeSampler 样本用尽")
        sample = self.samples.pop(0)
        if isinstance(sample, Exception):
            raise sample
        return sample


def controller(samples, *, clock=None, policy=None):
    updates = []
    ctrl = M2FlowController(
        sampler=FakeSampler(samples), clock=clock or FakeClock(),
        policy=policy or TRIAL_POLICY, need_vram_gb=4.0,
        on_update=lambda: updates.append(1))
    ctrl.updates = updates
    return ctrl


class EstimateAndInspectTests(unittest.TestCase):
    def test_estimate_need_no_model_and_with_weights(self):
        value, source = estimate_need_vram_gb("")
        self.assertEqual(value, 4.0)
        self.assertIn("默认试用值", source)
        with tempfile.TemporaryDirectory() as tmp:
            model = Path(tmp)
            weights = model / "model.safetensors"
            with open(weights, "wb") as fh:
                fh.write(b"0" * (4 * MIB))
            self.assertAlmostEqual(model_weight_gb(str(model)),
                                   4 * MIB / GIB, places=5)
            with patch("desk.m2flow.model_weight_gb", return_value=12.0):
                value, source = estimate_need_vram_gb(str(model))
            self.assertEqual(value, 4.0)
            self.assertIn("4-bit 粗估", source)

    def test_inspect_saved_result_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            report = out / "体检报告.html"
            report.write_text("<html>ok</html>", encoding="utf-8")
            state, path, _ = inspect_saved_result(str(out), str(report), "run-1")
            self.assertIs(state, rs.SaveState.UNCONFIRMED)
            self.assertEqual(path, "")
            (out / "run.json").write_text(json.dumps({"status": "completed", "run_id": "run-1"}),
                                          encoding="utf-8")
            state, path, _ = inspect_saved_result(str(out), str(report), "run-1")
            self.assertIs(state, rs.SaveState.CONFIRMED_READABLE)
            self.assertEqual(path, str(report))
            state, path, _ = inspect_saved_result(str(out), "", "run-1")
            self.assertIs(state, rs.SaveState.CONFIRMED_UNREADABLE)
            self.assertEqual(path, "")
        state, path, _ = inspect_saved_result("", "")
        self.assertIs(state, rs.SaveState.UNCONFIRMED)
        self.assertEqual(path, "")


class ReleaseTrackerTests(unittest.TestCase):
    def tracker(self):
        t = M2ReleaseTracker(task_label="demo.bin", task_id="run-1", pid=1234,
                             started_at="14:20:00")
        self.assertIs(t.status, rs.ResourceStatus.IN_USE)
        self.assertIn("运行中", t.state_text())
        return t

    def test_real_style_evidence_is_reclaim_unverified(self):
        t = self.tracker()
        t.finish(0, save_state=rs.SaveState.CONFIRMED_READABLE,
                 save_at="14:20:08", result_path=r"C:\out\体检报告.html",
                 finished_at="14:20:08", exit_confirmed=True)
        self.assertIs(t.status, rs.ResourceStatus.RECLAIM_UNVERIFIED)
        self.assertEqual(t.missing_evidence(), ["本次资源归属", "退出后资源回收确认"])
        self.assertTrue(t.view_available)
        self.assertIn("回收未核实", t.state_text())
        self.assertIn("归属 缺", t.evidence_text())
        self.assertIn("保存 有(14:20:08)", t.evidence_text())
        self.assertIn("退出 有(14:20:08)", t.evidence_text())
        self.assertIn("回收 缺", t.evidence_text())
        self.assertNotIn("已释放", t.summary())

    def test_released_only_when_all_four_evidence_present(self):
        t = self.tracker()
        t.finish(0, save_state=rs.SaveState.CONFIRMED_READABLE,
                 result_path=r"C:\out\报告.html", ownership_ready=True,
                 ownership_at="14:20:01", reclaim_ready=True, reclaim_at="14:20:09",
                 exit_confirmed=True)
        self.assertIs(t.status, rs.ResourceStatus.RELEASED)
        self.assertEqual(t.missing_evidence(), [])
        self.assertIn("本任务占用的资源已释放", t.state_text())
        self.assertNotIn("回收未核实", t.summary())

    def test_ownership_without_reclaim_still_unverified(self):
        t = self.tracker()
        t.finish(0, save_state=rs.SaveState.CONFIRMED_READABLE,
                 result_path="r", ownership_ready=True, exit_confirmed=True)
        self.assertIs(t.status, rs.ResourceStatus.RECLAIM_UNVERIFIED)
        self.assertEqual(t.missing_evidence(), ["退出后资源回收确认"])

    def test_unreadable_or_unconfirmed_save(self):
        t = self.tracker()
        t.finish(1, save_state=rs.SaveState.CONFIRMED_UNREADABLE,
                 exit_confirmed=True)
        self.assertIs(t.status, rs.ResourceStatus.RECLAIM_UNVERIFIED)
        self.assertFalse(t.view_available)
        self.assertEqual(t.view_text, "已保存但暂不可读")
        self.assertIn("暂不可读", t.result_text())
        t2 = self.tracker()
        t2.finish(1, save_state=rs.SaveState.UNCONFIRMED, exit_confirmed=True)
        self.assertFalse(t2.view_available)
        self.assertEqual(t2.view_text, "尚无已保存结果")
        self.assertIn("保存未确认", t2.result_text())

    def test_failure_is_release_failed(self):
        t = self.tracker()
        t.finish(1, save_state=rs.SaveState.UNCONFIRMED, failure="模拟失败",
                 exit_confirmed=True)
        self.assertIs(t.status, rs.ResourceStatus.RELEASE_FAILED)
        self.assertIn("释放失败", t.state_text())

    def test_unconfirmed_exit_is_not_marked_as_exited(self):
        t = self.tracker()
        t.finish(-1, save_state=rs.SaveState.UNCONFIRMED,
                 exit_confirmed=False)
        self.assertIs(t.exit_state, rs.ExitState.NOT_REPORTED)
        self.assertIn("退出 缺", t.evidence_text())
        self.assertIn("未确认启动/退出", t.state_text())
        self.assertIs(t.status, rs.ResourceStatus.UNKNOWN)


class ControllerWaitTests(unittest.TestCase):
    def test_refresh_sufficient_and_unknown(self):
        ctrl = controller([make_sample()])
        evaluation = ctrl.refresh()
        self.assertTrue(evaluation.sufficient)
        self.assertTrue(evaluation.known)
        self.assertIsNone(ctrl.session)
        ctrl2 = controller([make_sample(smi_rc=1)])
        evaluation = ctrl2.refresh()
        self.assertFalse(evaluation.known)
        self.assertFalse(evaluation.sufficient)
        self.assertIn("未知", ctrl2.evaluation_text())

    def test_wait_checks_until_ready_starts_once(self):
        clock = FakeClock(100)
        started = []
        ctrl = controller(
            [make_sample(used=7900, free=288),
             make_sample(used=7900, free=288),
             make_sample(used=551, free=7406)],
            clock=clock)
        self.assertTrue(ctrl.begin_wait(task_mode="auto", label="demo.bin",
                                        on_ready=lambda mode: started.append(mode)))
        self.assertTrue(ctrl.in_wait)
        self.assertTrue(ctrl.needs_timer)
        self.assertEqual(ctrl.tick(), "idle")          # 未到 5 秒，不采样
        self.assertEqual(ctrl.sampler.calls, 0)
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "checked")       # 第 1 次不足
        self.assertEqual(ctrl.sampler.calls, 1)
        self.assertTrue(ctrl.in_wait)
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "checked")       # 第 2 次不足
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "started")       # 第 3 次满足 -> 启动一次
        self.assertEqual(started, ["auto"])
        self.assertEqual(ctrl.sampler.calls, 3)
        s = ctrl.session
        self.assertTrue(s.started_once)
        self.assertFalse(ctrl.in_wait)
        self.assertFalse(ctrl.needs_timer)
        clock.advance(10)
        self.assertIsNone(ctrl.tick())
        self.assertEqual(ctrl.sampler.calls, 3)
        self.assertEqual(started, ["auto"])
        self.assertIn("任务已启动一次", ctrl.state_text())

    def test_limit_then_single_manual_check(self):
        clock = FakeClock(100)
        started = []
        ctrl = controller(
            [make_sample(used=7900, free=288),
             make_sample(used=7900, free=288),
             make_sample(used=551, free=7406)],
            clock=clock, policy=rs.WaitPolicy(
                interval_seconds=5, max_checks=2, max_auto_seconds=60,
                check_timeout_seconds=10))
        self.assertTrue(ctrl.begin_wait(task_mode="report", label="demo.bin",
                                        on_ready=started.append))
        self.assertIsNone(ctrl.manual_check())          # 未到限不能手动
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "checked")
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "limit")
        s = ctrl.session
        self.assertIs(s.action, rs.WaitAction.LIMIT)
        self.assertTrue(s.manual_offered)
        self.assertTrue(ctrl.in_wait)
        self.assertIn("立即检查一次", ctrl.progress_text())
        self.assertEqual(ctrl.manual_check(), "started")
        self.assertEqual(started, ["report"])
        self.assertEqual(ctrl.sampler.calls, 3)
        self.assertIs(s.action, rs.WaitAction.IDLE)
        self.assertTrue(s.manual_used)
        self.assertEqual(ctrl.manual_check(), None)
        clock.advance(20)
        self.assertIsNone(ctrl.tick())
        self.assertEqual(started, ["report"])

    def test_limit_manual_fails_then_no_more_checks(self):
        clock = FakeClock(100)
        started = []
        ctrl = controller(
            [make_sample(used=7900, free=288)] * 3,
            clock=clock, policy=rs.WaitPolicy(
                interval_seconds=5, max_checks=1, max_auto_seconds=60,
                check_timeout_seconds=10))
        ctrl.begin_wait(task_mode="auto", on_ready=started.append)
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "limit")
        self.assertEqual(ctrl.manual_check(), "limit")
        self.assertFalse(ctrl.session.manual_offered)
        self.assertTrue(ctrl.session.manual_used)
        self.assertEqual(ctrl.manual_check(), None)
        self.assertEqual(ctrl.sampler.calls, 2)
        self.assertEqual(started, [])
        self.assertFalse(ctrl.session.started_once)

    def test_unknown_is_never_ready(self):
        clock = FakeClock(100)
        started = []
        ctrl = controller(
            [make_sample(smi_rc=1), make_sample(smi_rc=1)],
            clock=clock, policy=rs.WaitPolicy(
                interval_seconds=5, max_checks=2, max_auto_seconds=60,
                check_timeout_seconds=10))
        ctrl.begin_wait(task_mode="auto", on_ready=started.append)
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "checked")
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "limit")
        self.assertEqual(started, [])
        self.assertFalse(ctrl.session.started_once)
        self.assertIn("未知", ctrl.evaluation_text())

    def test_pause_resume_freezes_budget(self):
        clock = FakeClock(100)
        ctrl = controller(
            [make_sample(used=7900, free=288),
             make_sample(used=7900, free=288),
             make_sample(used=551, free=7406)],
            clock=clock,
            policy=rs.WaitPolicy(interval_seconds=5, max_checks=2,
                                 max_auto_seconds=11, check_timeout_seconds=10))
        ctrl.begin_wait(task_mode="auto")
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "checked")
        self.assertTrue(ctrl.pause())
        self.assertIs(ctrl.session.action, rs.WaitAction.PAUSED)
        self.assertFalse(ctrl.needs_timer)
        clock.advance(30)                              # 暂停不计入自动等待时间
        self.assertIsNone(ctrl.tick())
        self.assertEqual(ctrl.sampler.calls, 1)
        self.assertTrue(ctrl.resume())
        self.assertTrue(ctrl.needs_timer)
        # 恢复不重置剩余次数/时间：到限后只能手动一次
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "limit")
        self.assertIs(ctrl.session.action, rs.WaitAction.LIMIT)
        self.assertEqual(ctrl.sampler.calls, 2)
        self.assertTrue(ctrl.session.manual_offered)

    def test_cancel_prevents_checks_and_start(self):
        clock = FakeClock(100)
        started = []
        ctrl = controller([make_sample(used=7900, free=288)], clock=clock)
        ctrl.begin_wait(task_mode="auto", on_ready=started.append)
        self.assertTrue(ctrl.cancel_wait())
        self.assertFalse(ctrl.in_wait)
        self.assertFalse(ctrl.needs_timer)
        clock.advance(30)
        self.assertIsNone(ctrl.tick())
        self.assertEqual(ctrl.sampler.calls, 0)
        self.assertEqual(started, [])
        self.assertIn("已取消等待", ctrl.state_text())
        self.assertFalse(ctrl.direct_start())

    def test_direct_start_cancels_wait_and_starts_once(self):
        clock = FakeClock(100)
        started = []
        ctrl = controller([make_sample(used=7900, free=288)], clock=clock)
        ctrl.begin_wait(task_mode="auto", on_ready=started.append)
        self.assertTrue(ctrl.direct_start())
        self.assertEqual(started, ["auto"])
        self.assertFalse(ctrl.in_wait)
        self.assertFalse(ctrl.direct_start())
        clock.advance(30)
        self.assertIsNone(ctrl.tick())
        self.assertEqual(ctrl.sampler.calls, 0)
        self.assertEqual(started, ["auto"])

    def test_drill_ready_does_not_claim_ownership_or_start_task(self):
        clock = FakeClock(100)
        ctrl = controller(
            [make_sample(used=7900, free=288), make_sample()], clock=clock)
        self.assertTrue(ctrl.drill_wait())
        self.assertIsNone(ctrl.task_mode)
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "checked")
        clock.advance(5)
        self.assertEqual(ctrl.tick(), "ready")
        self.assertTrue(ctrl.drill_done)
        self.assertFalse(ctrl.in_wait)
        self.assertFalse(ctrl.needs_timer)
        self.assertFalse(ctrl.session.started_once)
        self.assertIsNone(ctrl.release)
        self.assertIn("演练", ctrl.state_text())
        self.assertIn("未启动任务", ctrl.progress_text())
        clock.advance(20)
        self.assertIsNone(ctrl.tick())

    def test_begin_wait_guard_and_override(self):
        clock = FakeClock(100)
        ctrl = controller([make_sample(used=7900, free=288)], clock=clock)
        ctrl.begin_wait(task_mode="auto")
        self.assertFalse(ctrl.begin_wait(task_mode="auto"))
        ctrl.cancel_wait()
        ctrl.set_need_override(6.5)
        self.assertEqual(ctrl.need_vram_gb, 6.5)
        self.assertIn("手动设置", ctrl.need_source)
        ctrl.set_need_override(None)
        self.assertEqual(ctrl.need_vram_gb, 4.0)
        self.assertIn("默认试用值", ctrl.need_source)

    def test_ready_but_start_blocked_cancels_without_claiming_start(self):
        clock = FakeClock(100)
        ctrl = M2FlowController(
            sampler=FakeSampler([make_sample()]), clock=clock,
            policy=rs.WaitPolicy(interval_seconds=5, max_checks=2,
                                 max_auto_seconds=60, check_timeout_seconds=10),
            need_vram_gb=4.0, can_start=lambda: False)
        ctrl.begin_wait(task_mode="auto")
        clock.advance(5)
        result = ctrl.tick()
        self.assertIn(result, ("blocked", "checked"))
        if result == "checked":
            clock.advance(5)
            result = ctrl.tick()
        self.assertEqual(result, "blocked")
        self.assertTrue(ctrl.blocked_start)
        self.assertFalse(ctrl.session.started_once)
        self.assertIs(ctrl.session.action, rs.WaitAction.CANCELLED)
        self.assertFalse(ctrl.in_wait)

    def test_accept_sample_after_request_timeout_is_rejected(self):
        clock = FakeClock(100)
        ctrl = M2FlowController(
            sampler=FakeSampler([make_sample()]), clock=clock,
            policy=rs.WaitPolicy(interval_seconds=5, max_checks=2,
                                 max_auto_seconds=60, check_timeout_seconds=10),
            need_vram_gb=4.0)
        ctrl.begin_wait(task_mode="auto")
        self.assertIsNone(ctrl.poll_check())
        clock.advance(5)
        request = ctrl.poll_check()
        self.assertIsNotNone(request)
        clock.advance(11)                        # 已超过单次检查 10 秒
        self.assertEqual(ctrl.accept_sample(request, make_sample()), "timeout")
        self.assertTrue(ctrl.last_check_timed_out)
        self.assertFalse(ctrl.session.started_once)

    def test_threshold_change_reevaluates_existing_reading(self):
        ctrl = controller([make_sample()])
        ctrl.refresh()
        self.assertTrue(ctrl.last_eval.sufficient)
        ctrl.set_need_override(8.0)
        self.assertFalse(ctrl.last_eval.sufficient)
        self.assertEqual(ctrl.sampler.calls, 1)       # 不额外采样
        ctrl.set_need_override(None)
        self.assertTrue(ctrl.last_eval.sufficient)

    def test_nan_threshold_is_ignored(self):
        ctrl = controller([make_sample()])
        ctrl.refresh()
        ctrl.set_need_override(4.0)
        ctrl.set_need_override(float("nan"))
        self.assertEqual(ctrl.need_vram_gb, 4.0)
        self.assertTrue(ctrl.last_eval.sufficient)


class ControllerReleaseTests(unittest.TestCase):
    def test_only_matching_task_and_top_level_report_can_be_confirmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            sibling = folder / "another"
            sibling.mkdir()
            report = folder / "体检报告.html"
            foreign = sibling / report.name
            unrelated = folder / "unrelated.html"
            for item in (report, foreign, unrelated):
                item.write_text("demo", encoding="utf-8")
            manifest = folder / "run.json"
            manifest.write_text(json.dumps({"run_id": "A"}), encoding="utf-8")
            ctrl = controller([])
            for task_id, candidate in [("B", report), ("B", ""), ("", report),
                                       (" ", report), ("A", foreign), ("A", unrelated)]:
                with self.subTest(task_id=task_id, report=candidate):
                    tracker = ctrl.record_finished_task(
                        task_label="demo", task_id=task_id, outdir=str(folder),
                        report=str(candidate), exit_code=0, exit_confirmed=True)
                    self.assertIs(tracker.save_state, rs.SaveState.UNCONFIRMED)
                    self.assertFalse(ctrl.view_available)
                    self.assertFalse(tracker.evidence()[1].ready)
                    self.assertNotIn("步骤已保存", tracker.result_text())
            for bad in [{}, {"run_id": ["A"]}, {"run_id": "A", "files": []},
                        {"run_id": "A", "files": {"home_html": str(foreign)}}]:
                manifest.write_text(json.dumps(bad), encoding="utf-8")
                self.assertIs(inspect_saved_result(str(folder), str(report), "A")[0],
                              rs.SaveState.UNCONFIRMED)
            for path in (report.name, str(report)):
                manifest.write_text(json.dumps({"run_id": "A", "files": {"home_html": path}}),
                                    encoding="utf-8")
                self.assertIs(inspect_saved_result(str(folder), str(report), "A")[0],
                              rs.SaveState.CONFIRMED_READABLE)

    def test_record_finished_task_with_real_style_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            report = out / "体检报告.html"
            report.write_text("<html>ok</html>", encoding="utf-8")
            (out / "run.json").write_text(json.dumps({"status": "completed", "run_id": "run-1"}),
                                          encoding="utf-8")
            ctrl = controller([])
            tracker = ctrl.record_finished_task(
                task_label="demo.bin", task_id="run-1", pid=4321, exit_code=0,
                started_at="14:20:00", outdir=str(out), report=str(report),
                exit_confirmed=True)
            self.assertIs(ctrl.release, tracker)
            self.assertIs(tracker.status, rs.ResourceStatus.RECLAIM_UNVERIFIED)
            self.assertTrue(ctrl.view_available)
            self.assertEqual(ctrl.view_path(), str(report))
            self.assertIn("回收未核实", tracker.summary())

    def test_same_path_same_timestamp_replacement_invalidates_both_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "run.json").write_text('{"run_id":"A"}', encoding="utf8")
            for name in ("report.html", "体检报告.html"):
                report = folder / name
                for tracked in (True, False):
                    with self.subTest(name=name, tracked=tracked):
                        ctrl = controller([])
                        report.write_bytes(b"x" * 300000 + b"AA")
                        stamp = report.stat().st_mtime_ns
                        if tracked:
                            tracker = ctrl.record_finished_task(
                                task_label="A", task_id="A", outdir=tmp, report=str(report),
                                exit_code=0, exit_confirmed=True, ownership_ready=True,
                                reclaim_ready=True)
                        else:
                            ctrl.bind_existing_result(tmp, "A", str(report))
                        self.assertTrue(ctrl.recheck_view())
                        with report.open("r+b") as stream:
                            stream.seek(-2, 2)
                            stream.write(b"BB")
                        os.utime(report, ns=(stamp, stamp))
                        self.assertFalse(ctrl.recheck_view())
                        self.assertFalse(ctrl.view_available)
                        if tracked:
                            self.assertIs(tracker.save_state, rs.SaveState.UNCONFIRMED)
                            self.assertNotEqual(tracker.status, rs.ResourceStatus.RELEASED)
                            self.assertIn("变化", tracker.save_note)
                        self.assertFalse(ctrl.recheck_view())

    def test_timestamp_only_or_identical_replacement_preserves_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "run.json").write_text('{"run_id":"A"}', encoding="utf8")
            report = out / "report.html"
            report.write_bytes(b"unchanged")
            ctrl = controller([])
            ctrl.bind_existing_result(tmp, "A", str(report))
            newer = report.stat().st_mtime_ns + 2000000000
            os.utime(report, ns=(newer, newer))
            self.assertTrue(ctrl.recheck_view())
            copy = out / "other"
            copy.write_bytes(report.read_bytes())
            copy.replace(report)
            self.assertTrue(ctrl.recheck_view())

    def test_changed_current_result_never_falls_back_to_readable_old_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "run.json").write_text('{"run_id":"A"}', encoding="utf8")
            old, latest = out / "report.html", out / "体检报告.html"
            old.write_bytes(b"old")
            latest.write_bytes(b"new")
            ctrl = controller([])
            ctrl.bind_existing_result(tmp, "A", str(old))
            ctrl.record_finished_task(task_label="A", task_id="A", outdir=tmp,
                                      report=str(latest))
            latest.write_bytes(b"alt")
            self.assertFalse(ctrl.recheck_view())
            self.assertEqual(ctrl.view_path(), "")

    def test_result_rechecks_manifest_if_changed_during_body_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            report = out / "report.html"
            report.write_bytes(b"unchanged")
            manifest = out / "run.json"
            manifest.write_bytes(b'{"run_id":"A"}')
            ctrl = controller([])
            ctrl.bind_existing_result(tmp, "A", str(report))
            original = Path.open

            def replace_run(path, *args, **kwargs):
                if path == report:
                    with original(manifest, "wb") as stream:
                        stream.write(b'{"run_id":"B"}')
                return original(path, *args, **kwargs)

            with patch.object(Path, "open", replace_run):
                self.assertFalse(ctrl.recheck_view())
            self.assertFalse(ctrl.view_available)

    def test_result_snapshot_rejects_empty_oversized_unreadable_or_growing_report(self):
        from desk import projectrecord
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                projectrecord, "MAX_REPORT_BYTES", 8):
            out = Path(tmp)
            report = out / "report.html"
            (out / "run.json").write_bytes(b'{"run_id":"A"}')
            for body in (b"", b"12345678", b"123456789"):
                report.write_bytes(body)
                snap = projectrecord.report_snapshot(out, str(report))
                self.assertEqual(snap is not None, len(body) == 8)
            report.write_bytes(b"valid")
            with patch.object(Path, "open", side_effect=PermissionError):
                self.assertIsNone(projectrecord.report_snapshot(out, str(report)))
            original = Path.open

            def grow(path, *args, **kwargs):
                if path == report:
                    with original(path, "ab") as stream:
                        stream.write(b"more")
                return original(path, *args, **kwargs)

            with patch.object(Path, "open", grow):
                self.assertIsNone(projectrecord.report_snapshot(out, str(report)))

    def test_existing_result_requires_same_folder_number_and_registered_path(self):
        ctrl = controller([])
        with tempfile.TemporaryDirectory() as tmp:
            first, other = Path(tmp) / "first", Path(tmp) / "other"
            for out in (first, other):
                out.mkdir()
                (out / "run.json").write_text('{"run_id":"same"}', encoding="utf-8")
                (out / "report.html").write_text("old", encoding="utf-8")
            report = first / "report.html"
            for folder, run_id in [(other, "same"), (first, ""), (first, "changed")]:
                ctrl.bind_existing_result(str(folder), run_id, str(report))
                self.assertFalse(ctrl.view_available)
                self.assertFalse(ctrl.recheck_view())
            ctrl.bind_existing_result(str(first), "same", str(report))
            self.assertTrue(ctrl.recheck_view())
            (first / "run.json").write_text(
                '{"run_id":"same","files":{"report_html":"elsewhere.html"}}', encoding="utf-8")
            self.assertFalse(ctrl.recheck_view())
            self.assertFalse(ctrl.view_available)

    def test_existing_result_remains_viewable_when_new_save_unreadable(self):
        ctrl = controller([])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name)
        (out / "run.json").write_text('{"run_id":"old"}', encoding="utf-8")
        report = out / "report.html"
        report.write_text("old", encoding="utf-8")
        ctrl.bind_existing_result(str(out), "old", str(report))
        tracker = ctrl.record_finished_task(
            task_label="demo.bin", exit_code=1, outdir="", report="",
            exit_confirmed=True)
        self.assertIs(tracker.save_state, rs.SaveState.UNCONFIRMED)
        self.assertTrue(ctrl.view_available)
        self.assertEqual(ctrl.view_path(), str(report))
        self.assertTrue(ctrl.recheck_view())
        self.assertIn("回收未核实", tracker.state_text())


if __name__ == "__main__":
    unittest.main()
