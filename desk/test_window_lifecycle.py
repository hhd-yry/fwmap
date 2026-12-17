"""主窗口生命周期。只用临时文本、隐藏窗口与进程替身。"""
import time
import unittest
from unittest.mock import Mock, patch

from desk import desktop, test_workspace


class WindowLifecycle(unittest.TestCase):
    def setUp(self):
        self.env = fixture = test_workspace.WorkspaceTests()
        self.addCleanup(fixture.doCleanups)
        self.stop = self.enterContext(patch.object(desktop.app.App, "_stop"))
        fixture.setUp()
        self.addCleanup(self.assertEqual, fixture.errors, [])
        self.a = fixture.a
        self.a.last_outdir = str(fixture.folder)
        self.a.last_mode = "archive"
        self.a.started_at = time.time()
        self.a._busy(True)
        self.ask = self.enterContext(patch.object(desktop.messagebox, "askyesno", return_value=False))
        self.destroy = self.enterContext(patch.object(self.a, "destroy"))
        self.enterContext(patch.object(desktop.app.App, "_poll"))

    def tearDown(self):
        # 测试替身拦下了 destroy，销毁 Tk 前先结束进度动画和待刷新的记录。
        self.a.pb.stop()
        self.a.update_idletasks()

    def test_close_defaults_to_keep_window_while_starting(self):
        self.a._on_close()
        self.ask.assert_called_once()
        self.assertEqual(self.ask.call_args.kwargs["default"], "no")
        self.assertFalse(self.a._m2_closing)
        self.destroy.assert_not_called()
        self.stop.assert_not_called()

    def test_close_confirmed_is_not_stop(self):
        self.ask.return_value = True
        self.a.proc = Mock()
        self.a._on_close()
        self.ask.assert_called_once()
        self.destroy.assert_called_once()
        self.stop.assert_not_called()

    def test_idle_close_needs_no_dialog(self):
        self.a._busy(False)
        self.a._on_close()
        self.ask.assert_not_called()
        self.destroy.assert_called_once()

    def test_immediate_stop_applies_once_when_process_arrives(self):
        self.a.b_stop.invoke()
        self.a._poll()
        self.stop.assert_not_called()
        self.assertIn("停止", self.a.status.get())
        self.a.proc = Mock()
        self.a.proc.poll.return_value = None
        self.a._poll()
        self.a._poll()
        self.stop.assert_called_once()

    def test_failed_start_does_not_stop_next_job(self):
        self.a.b_stop.invoke()
        self.a._busy(False)
        self.a._busy(True)
        self.a.proc = Mock()
        self.a.proc.poll.return_value = None
        self.a._poll()
        self.stop.assert_not_called()
        self.a.b_stop.invoke()
        self.stop.assert_called_once()

    def test_finished_handle_not_stopped(self):
        self.a.proc = Mock()
        self.a.proc.poll.return_value = 0
        self.a.b_stop.invoke()
        self.stop.assert_not_called()

    def partial(self):
        self.a.offline_label = "恢复测试"
        self.a.pack_context = dict(kind="resume", new=str(self.env.folder), old=str(self.env.out))
        with patch.object(desktop.messagebox, "showwarning") as warning:
            self.a._finish_offline(55)
        warning.assert_called_once()
        self.assertIsNone(self.a.pack_context)
        self.assertFalse(self.a.workspace.running)
        self.assertEqual(self.a.last_outdir, str(self.env.folder))
        return warning.call_args.args[1]

    def test_partial_missing_report_does_not_invite_open(self):
        (self.env.folder / "体检报告.html").unlink()
        notice = self.partial()
        for message in (self.a.status.get(), notice):
            self.assertIn("报告", message)
            self.assertNotIn("打开报告", message)
        self.assertEqual(str(self.a.b_report_open["state"]), "disabled")

    def test_partial_empty_report_is_not_readable(self):
        (self.env.folder / "体检报告.html").write_bytes(b"")
        self.assertNotIn("打开报告", self.partial())
        self.assertEqual(str(self.a.b_report_open["state"]), "disabled")

    def test_partial_with_readable_report_preserves_access(self):
        self.assertIn("报告", self.partial())
        self.assertEqual(str(self.a.b_report_open["state"]), "normal")
