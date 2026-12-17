"""临时报告的窗口响应与关闭测试。通过事件控制慢读，不按机器速度断言。"""
import os
from pathlib import Path
import threading
import time
import unittest
from unittest.mock import patch

from desk import projectrecord, reportreader, test_projectpanel
from desk.m2panel import M2Panel


class ReportReaderTests(unittest.TestCase):
    def setUp(self):
        # 复用隔离的配置、记录目录和禁止启动子进程的窗口。
        self.env = test_projectpanel.ProjectPanelTests()
        self.addCleanup(self.env.doCleanups)
        self.env.setUp()
        self.a = self.env.a
        self.opened = []
        self.a._open_path = self.opened.append
        self.folder = self.env.make_run("large")
        self.path = Path(self.env.add_report(self.folder))
        self.path.write_bytes(b"x" * (2 * reportreader.ASYNC_BYTES))
        self.other = self.env.make_run("small", started_at="2026-12-16 13:00:00")
        self.small = self.env.add_report(self.other)
        self.a.update()
        self.addCleanup(self.assertEqual, self.env.errors, [])

    def until(self, ready):
        end = time.monotonic() + 5
        while not ready():
            self.assertLess(time.monotonic(), end, "未收到后台读取结果")
            self.a.update()
            time.sleep(.002)

    def select(self):
        self.assertTrue(self.a._use_archive(str(self.folder)))
        self.until(lambda: not self.a.workspace.report_reader.pending)
        self.assertEqual(self.a.workspace.selected_report.path, str(self.path))

    def hold(self):
        """在读完后闸住一次结果。即便取消已来不及，窗口也不得执行旧请求。"""
        self.ready = threading.Event()
        self.resume = threading.Event()
        self.workers = []

        def slow(*args, **kwargs):
            self.workers.append(threading.current_thread())
            value = projectrecord.report_snapshot(*args, **kwargs)
            self.ready.set()
            self.resume.wait(5)
            return value

        self.enterContext(patch.object(reportreader, "report_snapshot", slow))
        self.addCleanup(self.release)

    def release(self):
        self.resume.set()
        for worker in self.workers:
            self.assertIsNot(worker, threading.main_thread())
            worker.join(2)
            self.assertFalse(worker.is_alive())

    def test_slow_selection_allows_events_and_switch_to_small(self):
        self.hold()
        self.a._use_archive(str(self.folder))
        self.until(self.ready.is_set)
        self.assertTrue(self.a.b_report_open.instate(["disabled"]))
        self.assertIn("核对", self.a.b_report_open.cget("text"))
        self.a.after(1, self.a._use_archive, str(self.other))
        self.until(lambda: self.a.last_outdir == str(self.other))
        self.release()
        self.a.update()
        self.assertEqual(self.a.workspace.selected_report.path, self.small)
        self.assertEqual(self.opened, [])

    def test_click_twice_only_opens_once(self):
        self.select()
        self.hold()
        self.a._open_report()
        self.until(self.ready.is_set)
        self.a._open_report()
        self.release()
        self.until(lambda: not self.a.workspace.report_reader.pending)
        self.assertEqual(self.opened, [str(self.path)])
        self.assertEqual(len(self.workers), 1)

    def test_switch_drops_queued_open(self):
        self.select()
        self.hold()
        self.a._open_report()
        self.until(self.ready.is_set)
        self.a._use_archive(str(self.other))
        self.release()
        self.a.update()
        self.assertEqual(self.opened, [])
        self.assertEqual(self.a.workspace.selected_report.path, self.small)

    def test_same_length_write_with_restored_mtime_after_read(self):
        self.select()
        self.hold()
        self.a._open_report()
        self.until(self.ready.is_set)
        original = self.path.stat()
        time.sleep(.025)
        with self.path.open("r+b") as f:
            f.seek(-1, 2)
            f.write(b"y")
        os.utime(self.path, ns=(original.st_atime_ns, original.st_mtime_ns))
        self.release()
        self.until(lambda: not self.a.workspace.report_reader.pending)
        self.assertEqual(self.opened, [])
        self.assertIsNone(self.a.workspace.selected_report)

    def test_missing_manifest_after_read(self):
        self.select()
        self.hold()
        self.a._open_report()
        self.until(self.ready.is_set)
        (self.folder / "run.json").write_text("[]", encoding="utf8")
        self.release()
        self.until(lambda: not self.a.workspace.report_reader.pending)
        self.assertEqual(self.opened, [])
        self.assertTrue(self.a.b_report_open.instate(["disabled"]))

    def test_read_error_can_retry(self):
        with patch.object(reportreader, "report_snapshot", side_effect=OSError("slow drive")):
            self.a._use_archive(str(self.folder))
            self.until(lambda: not self.a.workspace.report_reader.pending)
            self.assertTrue(self.a.b_report_open.instate(["disabled"]))
        self.select()
        self.assertTrue(self.a.b_report_open.instate(["!disabled"]))

    def test_main_close_never_dispatches_late_open(self):
        self.select()
        self.hold()
        self.a._open_report()
        self.until(self.ready.is_set)
        self.a._on_close()
        self.assertFalse(self.a.workspace.report_reader.pending)
        self.release()
        self.assertEqual(self.opened, [])

    def project(self):
        panel = self.env.open_panel()
        self.env.select_run(panel, "run-large")
        self.until(lambda: panel._report_snapshot is not None)
        return panel

    def test_project_change_selection(self):
        panel = self.project()
        self.hold()
        panel._open_report()
        self.until(self.ready.is_set)
        self.env.select_run(panel, "run-small")
        self.release()
        self.a.update()
        self.assertEqual(panel._report_snapshot.path, self.small)
        self.assertEqual(self.opened, [])

    def test_project_close(self):
        panel = self.project()
        self.hold()
        panel._open_report()
        self.until(self.ready.is_set)
        panel.destroy()
        self.release()
        self.a.update()
        self.assertFalse(panel._report_reader.pending)
        self.assertEqual(self.opened, [])

    def result(self):
        self.select()
        self.a._m2_probe_report = self.a.workspace.selected_report
        self.a._m2_prepare_result()
        self.until(lambda: not self.a._m2_result_reader.pending)
        self.assertEqual(self.a.m2.view_path(), str(self.path))

    def test_resource_hide_cancels_open_only(self):
        self.result()
        self.a.m2_panel = panel = M2Panel(self.a)
        self.hold()
        self.a._m2_open_result()
        self.until(self.ready.is_set)
        self.assertTrue(panel.buttons["view"].instate(["disabled"]))
        panel.close()
        self.release()
        self.a.update()
        self.assertEqual(self.opened, [])
        self.assertEqual(self.a.m2.view_path(), str(self.path))
        panel.refresh()
        self.assertTrue(panel.buttons["view"].instate(["!disabled"]))

    def test_resource_result_changed_while_opening(self):
        self.result()
        self.hold()
        self.a._m2_open_result()
        self.until(self.ready.is_set)
        self.a.m2.bind_existing_result(str(self.other), "run-small", self.small)
        self.release()
        self.until(lambda: not self.a._m2_view_reader.pending)
        self.assertEqual(self.opened, [])
        self.assertEqual(self.a.m2.view_path(), self.small)

    def test_resource_finish_and_view_without_second_synchronous_read(self):
        self.select()
        self.hold()
        with patch("desk.m2flow.report_snapshot", side_effect=AssertionError("界面重复读取")):
            self.a._m2_finish_task(0, None, True, task_id="run-large")
            self.until(self.ready.is_set)
            self.assertFalse(self.a.m2.view_available)
            self.release()
            self.until(lambda: not self.a._m2_result_reader.pending)
            self.assertEqual(self.a.m2.view_path(), str(self.path))
            self.a._m2_open_result()
            self.until(lambda: not self.a._m2_view_reader.pending)
        self.assertEqual(self.opened, [str(self.path)])
