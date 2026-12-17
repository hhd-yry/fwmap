"""M2 第四批：简洁版接入测试（真实窗口隐藏运行；采样/任务启动均用假对象）。"""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk import desktop, workspace_ui  # noqa: E402
from desk.desktop import app as fwapp  # noqa: E402
from desk.m2flow import M2FlowController  # noqa: E402
from desk.m2panel import M2Panel  # noqa: E402
from desk.test_m2flow import FakeClock, make_sample  # noqa: E402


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


class SlowSampler(FakeSampler):
    """第一次预检立即返回，后续检查慢返回，用于验证在途检查可被取消/暂停。"""

    def __init__(self, samples, *, delay=0.25):
        super().__init__(samples)
        self.delay = delay

    def sample(self):
        if self.calls >= 1:
            time.sleep(self.delay)
        return super().sample()


class HeldSampler:
    """让测试精确控制旧读数返回的时间，不依赖机器速度。"""

    def __init__(self, sample):
        self.value = sample
        self.entered = threading.Event()
        self.allow = threading.Event()
        self.done = threading.Event()
        self.calls = 0

    def sample(self):
        self.calls += 1
        self.entered.set()
        if not self.allow.wait(3):
            raise TimeoutError("测试未放行")
        self.done.set()
        return self.value


class M2UITests(unittest.TestCase):
    """只测界面接线；不读本机 GPU、不启动真实任务。"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name).resolve()
        self.errors = []
        confirm = patch.object(desktop.messagebox, "askokcancel", return_value=False)
        self.confirm = confirm.start()
        self.addCleanup(confirm.stop)
        for item in (
            patch.object(desktop, "PREFS", self.out / "preferences.json"),
            patch.object(desktop, "KNOWN_GOOD", self.out / "preferences.known-good.json"),
            patch.object(workspace_ui, "PREFS_FILE", self.out / "preferences.json"),
            patch.object(workspace_ui, "KNOWN_GOOD_FILE", self.out / "preferences.known-good.json"),
            patch.object(fwapp, "OUT_DIR", self.out / "runs"),
            patch.object(fwapp, "save_config", side_effect=AssertionError("写入原版配置")),
            patch.object(fwapp.App, "_tidy_out"),
            patch.object(fwapp.App, "_prefill_model"),
            patch.object(fwapp, "load_config", return_value={}),
            patch.object(Path, "home", return_value=self.out),
            patch.object(fwapp.subprocess, "Popen",
                         side_effect=AssertionError("意外启动子进程")),
            patch("desk.m2flow.model_weight_gb", return_value=0.0),
        ):
            item.start()
            self.addCleanup(item.stop)
        try:
            self.a = a = desktop.SimpleApp()
        except Exception as exc:  # tk.TclError when headless
            if "display" in str(exc).lower() or "tcl" in type(exc).__name__.lower():
                self.skipTest(str(exc))
            raise
        a.withdraw()
        a.report_callback_exception = self._unexpected
        self.addCleanup(self._cleanup)
        a.update_idletasks()
        self.a.target.set(str(self.out / "demo.bin"))
        (self.out / "demo.bin").write_bytes(b"demo")
        model = self.out / "model"
        model.mkdir()
        (model / "config.json").write_text("{}", encoding="utf-8")
        (model / "model.safetensors").write_bytes(b"0" * 4096)
        self.model = model
        a.model.set(str(model))

    def _unexpected(self, exc, value, tb):
        self.errors.append(value)

    def _cleanup(self):
        a = getattr(self, "a", None)
        if a is None:
            return
        try:
            a._m2_stop_timer()
        except Exception:  # noqa: BLE001
            pass
        if getattr(a, "m2_panel", None) is not None:
            try:
                a.m2_panel.destroy()
            except Exception:  # noqa: BLE001
                pass
        try:
            a.destroy()
        except Exception:  # noqa: BLE001
            pass
        self.assertEqual(self.errors, [])

    def _fake(self, samples, *, clock=100.0):
        clock = FakeClock(clock)
        self.a.m2.sampler = FakeSampler(samples)
        self.a.m2.clock = clock
        return clock, self.a.m2.sampler

    def _enable(self):
        self.a.m2_enabled.set(True)
        self.a._m2_toggle()
        self.assertTrue(self.a.m2.enabled)

    def _patch_base_start(self):
        calls = []

        def fake_start(app_self, mode):
            calls.append(mode)

        patcher = patch.object(fwapp.App, "_start", fake_start)
        patcher.start()
        self.addCleanup(patcher.stop)
        return calls

    def _pump_check(self, timeout=2.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.a.update()
            if self.a._m2_check_thread is None:
                self.a.update()
                return
            time.sleep(0.01)
        self.fail("异步资源检查未在时限内完成")

    def hold_read(self):
        sampler = HeldSampler(make_sample())
        self.addCleanup(sampler.allow.set)
        self.a.m2.sampler = sampler
        return sampler

    def test_refresh_is_responsive_single_and_cannot_replace_newer_reading(self):
        a = self.a
        held = self.hold_read()
        a._m2_open_panel()
        self.assertTrue(held.entered.wait(1))
        panel = a.m2_panel
        self.assertTrue(panel.buttons["refresh"].instate(["disabled"]))
        panel.refresh_sample()
        self.assertEqual(held.calls, 1)
        a.after(0, panel.buttons["hide"].invoke)
        a.update()
        self.assertFalse(panel.winfo_ismapped())
        self.assertFalse(held.done.is_set())
        self.assertEqual(held.calls, 1)
        self._fake([make_sample(used=7900, free=288)])
        a._m2_drill()
        a._m2_stop_timer()
        a._m2_refresh_sample()
        self._pump_check()
        self.assertFalse(a.m2.last_eval.sufficient)
        held.allow.set()
        self.assertTrue(held.done.wait(1))
        a.update()
        self.assertFalse(a.m2.last_eval.sufficient)
        a._m2_cancel_wait()

    def test_preflight_can_be_cancelled_from_another_page_before_read_returns(self):
        a = self.a
        self._enable()
        held = self.hold_read()
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self.assertTrue(held.entered.wait(1))
            a._start("auto")
            self.assertEqual(held.calls, 1)
            self.assertTrue(a._m2_prechecking)
            a.workspace.show("history")
            a.update()
            self.assertEqual(a.workspace.wait_bar.winfo_manager(), "pack")
            self.assertEqual(a.workspace.cancel_wait.cget("text"), "取消预检")
            a.workspace.cancel_wait.invoke()
            self.assertEqual(a._m2_form_states, {})
            self.assertFalse(a.workspace.wait_bar.winfo_manager())
            held.allow.set()
            self.assertTrue(held.done.wait(1))
            a.update()
            self.assertEqual(calls, [])
            self.assertIsNone(a.m2.last_sample)
            self.assertIn("已取消预检", a.status.get())

    def test_short_busy_period_invalidates_preflight_even_before_read_returns(self):
        a = self.a
        self._enable()
        calls = self._patch_base_start()
        held = self.hold_read()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self.assertTrue(held.entered.wait(1))
            a._busy(True)
            self.assertTrue(a.workspace.running)
            a._busy(False)
            held.allow.set()
            self.assertTrue(held.done.wait(1))
            self._pump_check()
        self.assertEqual(calls, [])
        self.assertFalse(a._m2_prechecking)
        self.assertIsNone(a.m2.last_sample)
        self.assertFalse(a._m2_form_states)
        self.assertFalse(a.workspace.wait_bar.winfo_manager())

    def test_short_busy_period_cancels_pending_wait_and_ignores_late_result(self):
        a = self.a
        self._enable()
        calls = self._patch_base_start()
        clock, _ = self._fake([make_sample(used=7900, free=288)])
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
            a._m2_stop_timer()
            held = self.hold_read()
            clock.advance(5)
            a._m2_tick()
            self.assertTrue(held.entered.wait(1))
            a._busy(True)
            a._busy(False)
            held.allow.set()
            self.assertTrue(held.done.wait(1))
            self._pump_check()
        self.assertEqual(calls, [])
        self.assertFalse(a.m2.in_wait)
        self.assertIsNone(a._m2_timer)
        self.assertFalse(a._m2_config_snapshot)
        self.assertFalse(a._m2_form_states)
        self.assertTrue(a.m2.session.cancelled)

    def test_busy_keeps_form_locked_when_user_cancels_old_preflight(self):
        a = self.a
        self._enable()
        held = self.hold_read()
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self.assertTrue(held.entered.wait(1))
            a.workspace.busy(True)
            a._m2_cancel_wait()
            held.allow.set()
            self.assertTrue(held.done.wait(1))
            self._pump_check()
        self.assertTrue(a.workspace.running)
        self.assertTrue(all(str(w.cget("state")) == "disabled" for w in a.workspace.inputs))
        self.assertFalse(a._m2_form_states)
        self.assertFalse(a._m2_prechecking)
        self.assertFalse(calls)

    def test_invalid_spinbox_stops_preflight_or_invalidates_pending_result(self):
        a = self.a
        self._enable()
        calls = self._patch_base_start()
        held = self.hold_read()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            for invalid in ("", "bad", "80.5", "0", "65536"):
                a.port.set(invalid)
                a._start("auto")
                self.assertIn("端口", a.status.get())
                self.assertFalse(a._m2_prechecking)
                self.assertFalse(a._m2_form_states)
                self.assertEqual(held.calls, 0)
            a.port.set(80)
            a._start("auto")
            self.assertTrue(held.entered.wait(1))
            a.port.set("")
            held.allow.set()
            self._pump_check()
        self.assertFalse(calls)
        self.assertFalse(a._m2_prechecking)
        self.assertFalse(a._m2_form_states)
        self.assertFalse(self.errors)

    def _previous_result(self):
        out = self.out / "example"
        out.mkdir()
        (out / "run.json").write_text('{"run_id":"A"}', encoding="utf-8")
        report = out / "report.html"
        report.write_text("A", encoding="utf-8")
        self.a.last_outdir, self.a.last_run_id = str(out), "A"
        return report

    def test_body_changed_after_completion_disables_button_and_keeps_wait(self):
        a = self.a
        report = self._previous_result()
        self._fake([make_sample()])
        a.m2.record_finished_task(task_label="demo", task_id="A", exit_code=0,
                                  outdir=a.last_outdir, report=str(report))
        a._m2_drill()
        a._m2_stop_timer()
        a._m2_open_panel()
        checks = a.m2.session.checks_left
        report.write_bytes(b"B")
        with patch.object(a, "_open_path") as opened:
            a.m2_panel.buttons["view"].invoke()
            opened.assert_not_called()
        self.assertTrue(a.m2_panel.buttons["view"].instate(["disabled"]))
        self.assertTrue(a.m2.in_wait)
        self.assertEqual(a.m2.session.checks_left, checks)

    def test_preflight_cannot_adopt_rewritten_report_of_displayed_archive(self):
        a = self.a
        report = self._previous_result()
        self.assertTrue(a._use_archive(str(report.parent)))
        self._enable()
        held = self.hold_read()
        held.value = make_sample(used=7900, free=288)
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self.assertTrue(held.entered.wait(1))
            report.write_bytes(b"B")
            held.allow.set()
            self._pump_check()
        a._m2_stop_timer()
        self.assertTrue(a.m2.in_wait)
        self.assertFalse(a.m2.view_available)
        self.assertFalse(calls)

    def test_preflight_cancel_keeps_prior_result_but_rechecks_on_click(self):
        a = self.a
        self._enable()
        held = self.hold_read()
        calls = self._patch_base_start()
        report = self._previous_result()
        a.m2.record_finished_task(task_label="demo", task_id="A", exit_code=0,
                                  outdir=a.last_outdir, report=str(report))
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self.assertTrue(held.entered.wait(1))
            a._m2_open_panel()
            a._m2_cancel_wait()
            self.assertEqual(a.m2.view_path(), str(report))
            self.assertIn("上次", a.m2_panel.vars["release_status"].get())
        with patch.object(a, "_open_path") as opened:
            a._m2_open_result()
            opened.assert_called_once_with(str(report))
            report.unlink()
            a._m2_open_result()
            self.assertEqual(opened.call_count, 1)
        self.assertFalse(a.m2.view_available)
        self.assertFalse(calls)

    def test_wait_rechecks_older_archive_without_release_tracker(self):
        a = self.a
        self._enable()
        calls = self._patch_base_start()
        self._fake([make_sample(used=7900, free=288)])
        report = self._previous_result()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")), \
                patch.object(a, "_find_report", return_value=str(report)):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
        a._m2_stop_timer()
        self.assertTrue(a.m2.in_wait)
        self.assertTrue(a.m2.view_available)
        with patch.object(a, "_open_path") as opened:
            a.m2_panel.buttons["view"].invoke()
            opened.assert_called_once_with(str(report))
            (report.parent / "run.json").write_text('{"run_id":"B"}', encoding="utf-8")
            report.write_text("B", encoding="utf-8")
            a.m2_panel.buttons["view"].invoke()
            self.assertEqual(opened.call_count, 1)
        self.assertFalse(a.m2.view_available)
        self.assertTrue(a.m2_panel.buttons["view"].instate(["disabled"]))
        self.assertTrue(a.m2.in_wait)
        self.assertEqual(a.m2.session.checks_left, 12)
        self.assertFalse(calls)
        a._m2_cancel_wait()

    def test_preflight_change_and_toggle_off_both_stop(self):
        a = self.a
        self._enable()
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            for source in ("config", "toggle"):
                held = self.hold_read()
                a._start("auto")
                self.assertTrue(held.entered.wait(1))
                if source == "config":
                    a.host_only.set(not a.host_only.get())
                else:
                    a.m2_enabled.set(False)
                    a._m2_toggle()
                held.allow.set()
                self.assertTrue(held.done.wait(1))
                self._pump_check()
                self.assertFalse(a._m2_prechecking)
                self.assertEqual(a._m2_form_states, {})
                self.assertEqual(calls, [])

    def test_hidden_panel_retains_wait_and_global_cancel_across_tabs(self):
        a = self.a
        self._enable()
        _, sampler = self._fake([make_sample(used=7900, free=288), make_sample()])
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
        a._m2_stop_timer()
        panel = a.m2_panel
        before = a.m2.session.checks_left
        panel.buttons["hide"].invoke()
        self.assertTrue(a.m2.in_wait)
        self.assertIn("自动开始", a.workspace.wait_message.get())
        a._m2_open_panel()
        self.assertEqual(sampler.calls, 1)
        need = a.m2.need_vram_gb
        panel.vars["need"].set("16")
        panel._apply_need()
        a._m2_set_need(16)
        with patch.object(a.m2, "estimate_need", side_effect=AssertionError("等待中重估")):
            a._m2_refresh_sample()
            self._pump_check()
        self.assertEqual(a.m2.need_vram_gb, need)
        self.assertEqual(a.m2.session.checks_left, before)
        self.assertTrue(a.m2.in_wait)
        self.assertEqual(calls, [])
        a._m2_pause()
        panel.close()
        self.assertIn("暂停", a.workspace.wait_message.get())
        for key in ("log", "history", "settings", "files", "new"):
            a.workspace.show(key)
            self.assertEqual(a.workspace.wait_bar.winfo_manager(), "pack")
            self.assertTrue(a.workspace.cancel_wait.instate(["!disabled"]))
        a.workspace.cancel_wait.invoke()
        self.assertFalse(a.m2.in_wait)
        self.assertFalse(a.workspace.wait_bar.winfo_manager())
        self.assertEqual(a._m2_form_states, {})
        self.assertEqual(calls, [])

    def test_drill_limit_and_hide_reopen_keep_cancel_accessible(self):
        a = self.a
        clock, sampler = self._fake([])
        a._m2_drill()
        a._m2_stop_timer()
        self.assertIn("不会启动", a.workspace.wait_message.get())
        a.m2_panel.close()
        clock.advance(65)
        a._m2_tick()
        self.assertIn("已到上限", a.workspace.wait_message.get())
        a._m2_open_panel()
        self.assertEqual(sampler.calls, 0)
        self.assertIn("已到上限", a.m2_panel.vars["hide_note"].get())
        a.m2_panel.close()
        a.workspace.cancel_wait.invoke()
        self.assertFalse(a.m2.in_wait)
        self.assertFalse(a.workspace.wait_bar.winfo_manager())

    def test_late_read_only_refresh_does_not_consume_or_replace_due_check(self):
        a = self.a
        clock, _ = self._fake([])
        a._m2_drill()
        a._m2_stop_timer()
        before = a.m2.session.checks_left
        held = self.hold_read()
        a._m2_refresh_sample()
        self.assertTrue(held.entered.wait(1))
        a.m2.sampler = FakeSampler([make_sample(used=7900, free=288)])
        clock.advance(5)
        a._m2_tick()
        self._pump_check()
        a._m2_stop_timer()
        held.allow.set()
        self.assertTrue(held.done.wait(1))
        a.update()
        self.assertEqual(a.m2.session.checks_left, before - 1)
        self.assertTrue(a.m2.in_wait)
        self.assertFalse(a.m2.last_eval.sufficient)
        a._m2_cancel_wait()

    def test_close_main_window_during_preflight_discards_pending_read(self):
        a = self.a
        self._enable()
        held = self.hold_read()
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self.assertTrue(held.entered.wait(1))
            worker = a._m2_check_thread
            a._on_close()
            held.allow.set()
            worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(calls, [])
        self.assertIsNone(a.m2.last_sample)
        self.assertIsNone(a._m2_poll_id)
        self.assertFalse(a._m2_prechecking)

    def test_background_refresh_timeout_is_display_only(self):
        a = self.a
        held = self.hold_read()
        a._m2_open_panel()
        self.assertTrue(held.entered.wait(1))
        a._m2_deadline = 0
        self._pump_check()
        self.assertIn("超时", a.m2.last_error)
        self.assertIsNone(a.m2.last_sample)
        self.assertTrue(a.m2_panel.buttons["refresh"].instate(["!disabled"]))
        self.confirm.assert_not_called()
        held.allow.set()
        self.assertTrue(held.done.wait(1))
        a.update()
        self.assertIsNone(a.m2.last_sample)

    def test_unchanged_need_does_not_convert_automatic_estimate(self):
        a = self.a
        self._fake([make_sample()])
        a._m2_open_panel()
        self._pump_check()
        panel = a.m2_panel
        before = a.m2.need_source
        panel.need_spin.event_generate("<FocusOut>")
        a.update()
        panel._apply_need()
        self.assertIsNone(a.m2.need_override)
        self.assertEqual(a.m2.need_source, before)
        panel.vars["need"].set("6.5")
        panel._apply_need()
        self.assertEqual(a.m2.need_override, 6.5)
        self.assertEqual(panel.vars["need"].get(), "6.5")
        a._m2_recalc_need()
        self.assertIsNone(a.m2.need_override)

    def test_unedited_estimate_above_manual_limit_does_not_warn(self):
        a = self.a
        self._fake([make_sample()])
        with patch("desk.m2flow.model_weight_gb", return_value=80.0):
            a._m2_open_panel()
            self._pump_check()
        panel = a.m2_panel
        self.assertEqual(panel.vars["need"].get(), "21.0")
        before = a.m2.need_source
        a.status.set("保持自动估算")
        panel.need_spin.event_generate("<FocusOut>")
        a.update()
        self.assertEqual(a.status.get(), "保持自动估算")
        self.assertIsNone(a.m2.need_override)
        self.assertEqual(a.m2.need_source, before)
        self.assertEqual(a.m2.need_vram_gb, 21.0)
        self.assertFalse(a.m2.last_eval.sufficient)
        panel.vars["need"].set("20.0")
        panel._apply_need()
        self.assertIn("0 到 16 GB", a.status.get())
        self.assertEqual(panel.vars["need"].get(), "21.0")
        self.assertIsNone(a.m2.need_override)
        panel.vars["need"].set("16.0")
        panel._apply_need()
        self.assertEqual(a.m2.need_override, 16.0)

    def test_reserved_warning_keeps_verified_free_memory_for_preflight(self):
        from desk.test_resourcesample import FakeRunner, sampler, smi_csv
        a = self.a
        self._enable()
        result = sampler(FakeRunner(smi_out=smi_csv(reserved=4999))).sample()
        self._fake([result, result])
        calls = self._patch_base_start()
        a._m2_open_panel()
        self._pump_check()
        panel = a.m2_panel
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
        self.assertEqual(calls, ["auto"])
        self.assertFalse(a.m2.in_wait)
        self.confirm.assert_not_called()
        self.assertIn("保留量无法核对", panel.vars["reading"].get())
        self.assertIn("满足试用门槛", a.m2_compact.get())
        self.assertIn("≥ 门槛", panel.vars["eval"].get())
        self.assertIn("按空闲量判断，保留量不参与", panel.vars["source"].get())
        self.assertNotIn("专用显存部分缺失", panel.vars["source"].get())
        a._m2_set_need(8.0)
        self.assertIn("未达试用门槛", a.m2_compact.get())
        self.assertIn("< 门槛", panel.vars["eval"].get())

    def test_broken_source_takes_precedence_over_optional_reserved_warning(self):
        from desk.test_resourcesample import FakeRunner, sampler, smi_csv
        a = self.a
        self._enable()
        broken = smi_csv(reserved=4999, extra_rows="broken,row")
        result = sampler(FakeRunner(smi_out=broken)).sample()
        self._fake([result, result])
        calls = self._patch_base_start()
        a._m2_open_panel()
        self._pump_check()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
        self.assertEqual(calls, [])
        self.confirm.assert_called_once()
        self.assertIn("未知", a.m2_compact.get())
        self.assertIn("未知", a.m2_panel.vars["eval"].get())
        sources = a.m2_panel.vars["source"].get()
        self.assertIn("部分缺失，无法判断门槛", sources)
        self.assertNotIn("按空闲量判断", sources)

    def test_invalid_need_restores_visible_estimate_even_when_focused(self):
        a = self.a
        self._fake([make_sample()])
        a._m2_open_panel()
        self._pump_check()
        panel = a.m2_panel
        with patch.object(panel, "focus_get", return_value=panel.need_spin):
            for value in ("", "-1", "nan", "4.04", "inf", "16.1", "abc"):
                panel.vars["need"].set(value)
                panel._apply_need()
                self.assertIsNone(a.m2.need_override)
                self.assertEqual(panel.vars["need"].get(), "4.0")
                self.assertIn("门槛", a.status.get())

    def test_compact_and_detail_agree_at_threshold_and_partial_reading(self):
        from desk.test_resourcesample import FakeRunner, sampler, smi_csv
        a = self.a
        partial = sampler(FakeRunner(smi_out=smi_csv(extra_rows="broken,row"))).sample()
        self._fake([make_sample(free=4095), partial])
        a._m2_open_panel()
        self._pump_check()
        panel = a.m2_panel
        self.assertIn("4095 MiB", a.m2_compact.get())
        self.assertIn("4096 MiB", panel.vars["eval"].get())
        panel.refresh_sample()
        self._pump_check()
        self.assertIn("未知", a.m2_compact.get())
        self.assertIn("部分", panel.vars["source"].get())
        self.assertNotIn("专用显存正常", panel.vars["source"].get())

    def test_new_page_has_trial_controls_off_by_default(self):
        a = self.a
        self.assertFalse(a.m2_enabled.get())
        self.assertFalse(a.m2.enabled)
        self.assertIn("未检查", a.m2_compact.get())
        self.assertIn("关闭", a.m2_compact.get())
        self.assertIsNotNone(a.m2_button)
        self.assertEqual(str(a.m2_button.cget("text")), "资源状态与等待…")
        self.assertFalse(a.m2.in_wait)

    def test_disabled_trial_does_not_sample_or_wait(self):
        a = self.a
        clock, sampler = self._fake([make_sample()])
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
        self.assertEqual(calls, ["auto"])
        self.assertEqual(sampler.calls, 0)
        self.assertFalse(a.m2.in_wait)
        self.assertIsNone(a.m2_panel)
        self.assertFalse(a._m2_track_next)

    def test_unknown_reading_starts_manual_path_only_after_confirmation(self):
        self.confirm.return_value = True
        a = self.a
        self._enable()
        clock, sampler = self._fake([make_sample(smi_rc=1)])
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
        self.assertEqual(calls, ["auto"])
        self.assertEqual(sampler.calls, 1)
        self.assertFalse(a.m2.in_wait)
        self.confirm.assert_called_once()
        self.assertEqual(self.confirm.call_args.kwargs["default"], "cancel")
        self.assertIn("未知", a.m2_compact.get())
        self.assertTrue(a._m2_track_next)
        a._m2_stop_timer()

    def test_unknown_or_failed_reading_cancel_never_starts(self):
        a = self.a
        self._enable()
        self._fake([make_sample(smi_rc=1), RuntimeError("unavailable")])
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            for _ in range(2):
                a._start("auto")
                self._pump_check()
                self.assertFalse(a._m2_prechecking)
                self.assertEqual(a._m2_form_states, {})
                self.assertFalse(a._m2_track_next)
                self.assertFalse(a.m2.in_wait)
                self.assertFalse(a.workspace.wait_bar.winfo_manager())
        self.assertEqual(self.confirm.call_count, 2)
        self.assertEqual(calls, [])

    def test_cancel_while_confirming_unknown_reading_invalidates_confirmation(self):
        a = self.a
        self._enable()
        self._fake([make_sample(smi_rc=1)])
        calls = self._patch_base_start()
        self.confirm.side_effect = lambda *args, **kw: a._m2_cancel_wait() or True
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
        self.assertEqual(calls, [])
        self.assertFalse(a._m2_prechecking)
        self.assertFalse(a._m2_track_next)

    def test_sufficient_reading_starts_without_waiting(self):
        a = self.a
        self._enable()
        clock, sampler = self._fake([make_sample()])
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
        self.assertEqual(calls, ["auto"])
        self.assertEqual(sampler.calls, 1)
        self.assertFalse(a.m2.in_wait)
        self.assertIn("满足试用门槛", a.m2_compact.get())
        self.assertTrue(a._m2_track_next)
        a._m2_stop_timer()

    def test_insufficient_reading_waits_then_starts_once_with_controls(self):
        a = self.a
        self._enable()
        clock, sampler = self._fake([
            make_sample(used=7900, free=288),   # 预检不足
            make_sample(used=7900, free=288),   # 第 1 次检查仍不足
            make_sample(used=551, free=7406),   # 第 2 次检查满足
        ])
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
            self.assertEqual(calls, [])
            self.assertTrue(a.m2.in_wait)
            self.assertIsNotNone(a.m2_panel)
            self.assertIsInstance(a.m2_panel, M2Panel)
            self.assertIn("资源等待", a.m2_compact.get())
            self.assertEqual(sampler.calls, 1)   # 面板打开不再额外采样
            panel = a.m2_panel
            self.assertEqual(str(panel.buttons["pause"].cget("state")), "normal")
            self.assertEqual(str(panel.buttons["cancel"].cget("state")), "normal")
            self.assertEqual(str(panel.buttons["direct"].cget("state")), "normal")
            self.assertEqual(str(panel.buttons["manual"].cget("state")), "disabled")
            self.assertTrue(a.m2_enabled.get())
            # 暂停/继续
            a._m2_stop_timer()
            a._m2_pause()
            self.assertEqual(a.m2.session.action.value, "已暂停")
            a.update_idletasks()
            self.assertEqual(str(panel.buttons["resume"].cget("state")), "normal")
            a._m2_resume()
            self.assertTrue(a.m2.needs_timer)
            a._m2_stop_timer()
            # 第 1 次自动检查仍不足
            clock.advance(5)
            a._m2_tick()
            self._pump_check()
            self.assertEqual(sampler.calls, 2)
            self.assertTrue(a.m2.in_wait)
            self.assertEqual(calls, [])
            self.assertTrue(a.m2.needs_timer)
            a._m2_stop_timer()
            # 第 2 次自动检查满足 -> 自动启动一次
            clock.advance(5)
            a._m2_tick()
            self._pump_check()
            self.assertEqual(sampler.calls, 3)
            self.assertEqual(calls, ["auto"])
            self.assertFalse(a.m2.needs_timer)
            self.assertTrue(a.m2.session.started_once)
            self.assertFalse(a.m2.in_wait)
            self.assertIsNone(a._m2_timer)
            self.assertTrue(a._m2_track_next)
            panel.refresh()
            self.assertIn("任务已启动", panel.vars["wait_state"].get())
            self.assertIn("尚无本次任务释放记录", panel.vars["release_status"].get())

    def test_direct_start_from_wait_starts_once_and_cancels(self):
        a = self.a
        self._enable()
        clock, sampler = self._fake([make_sample(used=7900, free=288)])
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("report")
            self._pump_check()
            self.assertTrue(a.m2.in_wait)
            a._m2_stop_timer()
            a._m2_direct_start()
            self.assertEqual(calls, ["report"])
            self.assertEqual(sampler.calls, 1)
            self.assertFalse(a.m2.in_wait)
            self.assertEqual(a.m2.session.action.value, "已取消等待")
            self.assertIsNone(a._m2_timer)
            self.assertEqual(calls, ["report"])

    def test_panel_readings_need_controls_and_release_display(self):
        a = self.a
        _, sampler = self._fake([make_sample()])
        calls = self._patch_base_start()
        a._m2_open_panel()
        self._pump_check()
        self.assertEqual(sampler.calls, 1)
        panel = a.m2_panel
        a.update_idletasks()
        self.assertIn("实机只读", panel.title())
        self.assertIn("专用显存", panel.vars["reading"].get())
        self.assertIn("归属", panel.vars["reading"].get())
        self.assertIn("≥ 门槛", panel.vars["eval"].get())
        self.assertIn("系统可用内存正常", panel.vars["source"].get())
        self.assertIn("满足试用门槛", a.m2_compact.get())
        self.assertFalse(a.m2_enabled.get())
        self.assertEqual(str(panel.buttons["view"].cget("state")), "disabled")
        self.assertEqual(str(panel.buttons["drill"].cget("state")), "normal")
        # 开启试用 + 门槛调到 8 GB（空闲 7.2 GB -> 不足）
        a.m2_enabled.set(True)
        a._m2_toggle()
        a._m2_set_need(8.0)
        self.assertEqual(a.m2.need_vram_gb, 8.0)
        self.assertIn("未达试用门槛", a.m2_compact.get())
        self.assertIn("手动设置", panel.vars["need_source"].get())
        self.assertEqual(panel.vars["need"].get(), "8.0")
        a._m2_recalc_need()
        self.assertEqual(a.m2.need_vram_gb, 4.0)
        self.assertIn("默认试用值", panel.vars["need_source"].get())
        # 真实任务释放证据：有报告可读 + 退出，但归属/回收缺 -> 回收未核实
        out = self.out / "runs" / "demo-run"
        out.mkdir(parents=True)
        (out / "run.json").write_text(json.dumps({"status": "completed", "run_id": "run-1"}),
                                      encoding="utf-8")
        report = out / "体检报告.html"
        report.write_text("<html>ok</html>", encoding="utf-8")
        a.m2.record_finished_task(
            task_label="demo.bin（auto）", task_id="run-1", pid=4321,
            exit_code=0, started_at="14:20:00", outdir=str(out),
            report=str(report), exit_confirmed=True)
        a.update_idletasks()
        self.assertIn("回收未核实", panel.vars["release_status"].get())
        self.assertIn("归属 缺", panel.vars["release_evidence"].get())
        self.assertIn("回收 缺", panel.vars["release_evidence"].get())
        self.assertIn("保存 有", panel.vars["release_evidence"].get())
        self.assertIn("退出 有", panel.vars["release_evidence"].get())
        self.assertEqual(str(panel.buttons["view"].cget("state")), "normal")
        opened = []
        with patch.object(a, "_open_path", side_effect=opened.append):
            a._m2_open_result()
        self.assertEqual(opened, [str(report)])
        self.assertEqual(sampler.calls, 1)          # 查看结果不触发采样
        # 关闭窗口不取消/不改变状态
        panel.close()
        self.assertTrue(panel.winfo_exists())
        self.assertFalse(panel.winfo_ismapped())
        a.m2_panel.deiconify()
        panel.refresh()
        self.assertIn("回收未核实", panel.vars["release_status"].get())

    def test_drill_does_not_launch_task_or_claim_release(self):
        a = self.a
        clock, sampler = self._fake([
            make_sample(used=7900, free=288),
            make_sample(),
        ])
        calls = self._patch_base_start()
        a._m2_drill()
        self.assertTrue(a.m2.in_wait)
        self.assertIsNotNone(a.m2_panel)
        self.assertEqual(sampler.calls, 0)
        a._m2_stop_timer()
        clock.advance(5)
        a._m2_tick()
        self._pump_check()
        self.assertEqual(sampler.calls, 1)
        self.assertTrue(a.m2.in_wait)
        a._m2_stop_timer()
        clock.advance(5)
        a._m2_tick()
        self._pump_check()
        self.assertEqual(sampler.calls, 2)
        self.assertTrue(a.m2.drill_done)
        self.assertFalse(a.m2.in_wait)
        self.assertEqual(calls, [])
        self.assertIsNone(a.m2.release)
        self.assertIn("演练", a.m2_compact.get())
        self.assertIn("未启动任务", a.m2_panel.vars["progress"].get())
        self.assertIn("尚无本次任务释放记录", a.m2_panel.vars["release_status"].get())

    def test_quick_start_after_drill_clears_compact_panel_and_view(self):
        a = self.a
        self._enable()
        clock, sampler = self._fake([make_sample(), make_sample()])
        calls = self._patch_base_start()
        a._m2_drill()
        a._m2_stop_timer()
        clock.advance(5)
        a._m2_tick()
        self._pump_check()
        self.assertTrue(a.m2.drill_done)
        a.llm.set(True)
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a._start("auto")
            self._pump_check()
        self.assertEqual(calls, ["auto"])
        self.assertEqual(sampler.calls, 2)
        self.assertFalse(a.m2.drill_done)
        self.assertIsNone(a.m2.session)
        a.proc = SimpleNamespace(pid=123)
        a._m2_changed()
        self.assertIn("任务运行中", a.m2_compact.get())
        self.assertNotIn("演练", a.m2_panel.vars["progress"].get())
        self.assertTrue(a.m2_panel.buttons["view"].instate(["disabled"]))
        with patch.object(fwapp.App, "_finish", lambda app_self, code: None):
            a._finish(0)
        a.proc = None
        self.assertIn("回收未核实", a.m2_compact.get())
        self.assertIn("回收未核实", a.m2_panel.vars["release_status"].get())

    def test_cancel_then_untracked_start_does_not_inherit_drill(self):
        a = self.a
        self._fake([])
        calls = self._patch_base_start()
        a._m2_drill()
        a._m2_cancel_wait()
        self.assertTrue(a.m2.session.cancelled)
        a._start("report")
        self.assertEqual(calls, ["report"])
        self.assertIsNone(a.m2.session)
        self.assertFalse(a.m2.drill_done)
        self.assertFalse(a.m2.view_available)
        self.assertNotIn("已取消等待", a.m2_panel.vars["progress"].get())

    def test_view_rechecks_identity_and_never_redirects_old_click(self):
        a = self.a
        folder = self.out / "sample"
        folder.mkdir()
        manifest = folder / "run.json"
        manifest.write_text('{"run_id": "A"}', encoding="utf-8")
        report = folder / "report.html"
        report.write_text("sample", encoding="utf-8")
        a.m2.record_finished_task(task_label="demo", task_id="A", exit_code=0,
                                  outdir=str(folder), report=str(report))
        self.assertTrue(a.m2.view_available)
        manifest.write_text('{"run_id": "B"}', encoding="utf-8")
        with patch.object(a, "_open_path") as opened:
            a._m2_open_result()
            opened.assert_not_called()
        self.assertFalse(a.m2.view_available)
        self.assertIn("未确认", a.m2.release.result_text())

    def test_new_output_is_bound_at_busy_and_confirmed_only_after_finish(self):
        a = self.a
        folder = self.out / "fresh"
        folder.mkdir()
        a._m2_track_next = True
        a.last_run_id = "previous"
        a.last_outdir = str(folder)
        a._busy(True)
        self.addCleanup(a.pb.stop)
        self.assertEqual(a._m2_output_at_start, (str(folder), None))
        (folder / "run.json").write_text('{"run_id":"fresh"}', encoding="utf-8")
        (folder / "report.html").write_text("sample", encoding="utf-8")
        a.proc = SimpleNamespace(pid=111)
        with patch.object(fwapp.App, "_finish",
                          lambda app_self, code: setattr(app_self, "last_run_id", "fresh")):
            a._finish(0)
        a.proc = None
        self.assertTrue(a.m2.view_available)
        self.assertEqual(a.m2.release.task_id, "fresh")
        self.assertIsNone(a._m2_output_at_start)

    def test_finish_rejects_reloaded_id_and_reused_manifest(self):
        a = self.a
        folder = self.out / "finished"
        folder.mkdir()
        (folder / "run.json").write_text('{"run_id":"B"}', encoding="utf-8")
        (folder / "report.html").write_text("sample", encoding="utf-8")
        for initial, binding in [("A", None), ("", (str(folder), "B")),
                                 ("", (str(self.out), None))]:
            a._m2_track_next = True
            a.last_run_id = initial
            a.last_outdir = str(folder)
            a._m2_output_at_start = binding
            a.proc = SimpleNamespace(pid=111)
            with patch.object(fwapp.App, "_finish",
                              lambda app_self, code: setattr(app_self, "last_run_id", "B")):
                a._finish(0)
            self.assertFalse(a.m2.view_available)
            self.assertIn("保存未确认", a.m2.release.result_text())
        a.proc = None

    def test_toggle_off_during_wait_cancels_trial_wait(self):
        a = self.a
        self._enable()
        clock, sampler = self._fake([make_sample(used=7900, free=288)])
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
            self.assertTrue(a.m2.in_wait)
            a.m2_enabled.set(False)
            a._m2_toggle()
            self.assertFalse(a.m2.enabled)
            self.assertFalse(a.m2.in_wait)
            self.assertEqual(calls, [])
            self.assertEqual(a.m2.session.action.value, "已取消等待")
            self.assertIsNone(a._m2_timer)

    def _slow_wait_started(self, delay=0.25):
        self._enable()
        a = self.a
        sampler = SlowSampler([make_sample(used=7900, free=288),
                               make_sample(used=551, free=7406)], delay=delay)
        clock = FakeClock(100)
        a.m2.sampler = sampler
        a.m2.clock = clock
        calls = self._patch_base_start()
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
        self.assertTrue(a.m2.in_wait)
        a._m2_stop_timer()
        clock.advance(5)
        a._m2_tick()                             # 启动慢采样
        self.assertIsNotNone(a._m2_check_thread)
        return clock, sampler, calls

    def test_cancel_during_slow_check_prevents_auto_start(self):
        clock, sampler, calls = self._slow_wait_started()
        worker = self.a._m2_check_thread
        self.a._m2_cancel_wait()
        worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(sampler.calls, 2)
        self.assertEqual(calls, [])
        self.assertFalse(self.a.m2.in_wait)
        self.assertEqual(self.a.m2.session.action.value, "已取消等待")
        self._pump_check()
        self.assertEqual(calls, [])
        self.assertIsNone(self.a.m2.release)
        self.assertEqual(self.a._m2_form_states, {})

    def test_pause_during_slow_check_prevents_auto_start_until_resume(self):
        clock, sampler, calls = self._slow_wait_started()
        time.sleep(0.02)
        self.a._m2_pause()
        self.assertEqual(calls, [])
        self.assertEqual(self.a.m2.session.action.value, "已暂停")
        self._pump_check()
        self.assertEqual(calls, [])
        self.assertTrue(self.a.m2.in_wait)
        self.assertEqual(self.a.m2.session.action.value, "已暂停")
        self.assertIsNone(self.a._m2_timer)
        self.assertEqual(sampler.calls, 2)
        self.assertEqual(calls, [])

    def test_config_change_during_wait_prevents_auto_start(self):
        a = self.a
        self._enable()
        clock, sampler = self._fake([
            make_sample(used=7900, free=288),
            make_sample(used=551, free=7406),
        ])
        calls = self._patch_base_start()
        other = self.out / "other.bin"
        other.write_bytes(b"other")
        with patch.object(fwapp, "looks_like_model", return_value=(True, "测试模型")):
            a.llm.set(True)
            a._start("auto")
            self._pump_check()
            self.assertTrue(a.m2.in_wait)
            a.target.set(str(other))
            a.llm.set(False)
            a._m2_stop_timer()
            clock.advance(5)
            a._m2_tick()
            self._pump_check()
        self.assertEqual(calls, [])
        self.assertFalse(a.m2.in_wait)
        self.assertIn("配置已变化", a.status.get())
        self.assertIsNone(a.m2.release)

    def test_new_untracked_task_clears_previous_release_text(self):
        a = self.a
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "old"
            out.mkdir()
            (out / "run.json").write_text("{}", encoding="utf-8")
            (out / "体检报告.html").write_text("<html>ok</html>", encoding="utf-8")
            a.m2.record_finished_task(
                task_label="old", pid=4321, exit_code=0, outdir=str(out),
                report=str(out / "体检报告.html"), exit_confirmed=True)
        self.assertIsNotNone(a.m2.release)
        a.m2_enabled.set(False)
        a._m2_toggle()
        calls = self._patch_base_start()
        a._start("vm")
        self.assertEqual(calls, ["vm"])
        self.assertIsNone(a.m2.release)
        self.assertNotIn("回收未核实", a.m2_compact.get())
        a._m2_stop_timer()

    def test_finish_hook_records_unverified_real_release(self):
        a = self.a
        self._enable()
        out = self.out / "runs" / "auto-run"
        out.mkdir(parents=True)
        (out / "run.json").write_text(json.dumps({"status": "completed", "run_id": "run-9"}),
                                      encoding="utf-8")
        report = out / "体检报告.html"
        report.write_text("<html>ok</html>", encoding="utf-8")
        a.target.set(str(out / "demo.bin"))
        a.proc = SimpleNamespace(pid=1234)
        a.last_outdir = str(out)
        a.last_mode = "auto"
        a.last_run_id = "run-9"
        a.started_at = time.time() - 2
        a._m2_track_next = True
        a._m2_track_started_at = time.time() - 2
        with patch.object(fwapp.App, "_finish", lambda app_self, code: None):
            a._finish(0)
        tracker = a.m2.release
        self.assertIsNotNone(tracker)
        self.assertEqual(tracker.exit_code, 0)
        self.assertEqual(tracker.save_state.value, "已保存，可查看")
        self.assertIn("回收未核实", tracker.state_text())
        self.assertEqual(tracker.missing_evidence(),
                         ["本次资源归属", "退出后资源回收确认"])
        self.assertIn("回收未核实", a.m2_compact.get())
        self.assertIn("释放证据", a.log.get("1.0", "end"))


if __name__ == "__main__":
    unittest.main()
