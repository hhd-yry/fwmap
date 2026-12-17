"""M3 项目记录窗口与导入提示测试（临时归档，不启动任务/模型/VM）。"""
from __future__ import annotations

from types import SimpleNamespace
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk import desktop, workspace_ui  # noqa: E402
from desk.desktop import app as fwapp  # noqa: E402
from desk.projectpanel import ProjectPanel  # noqa: E402


class ProjectPanelTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name).resolve()
        self.runs = self.out / "runs"
        self.runs.mkdir()
        self.errors = []
        for item in (
            patch.object(desktop, "PREFS", self.out / "preferences.json"),
            patch.object(desktop, "KNOWN_GOOD", self.out / "preferences.known-good.json"),
            patch.object(workspace_ui, "PREFS_FILE", self.out / "preferences.json"),
            patch.object(workspace_ui, "KNOWN_GOOD_FILE", self.out / "preferences.known-good.json"),
            patch.object(fwapp, "OUT_DIR", self.runs),
            patch.object(fwapp, "save_config", side_effect=AssertionError("写入原版配置")),
            patch.object(fwapp.App, "_tidy_out"),
            patch.object(fwapp.App, "_prefill_model"),
            patch.object(fwapp, "load_config", return_value={}),
            patch.object(Path, "home", return_value=self.out),
            patch.object(fwapp.subprocess, "Popen",
                         side_effect=AssertionError("意外启动子进程")),
        ):
            item.start()
            self.addCleanup(item.stop)
        try:
            self.a = a = desktop.SimpleApp()
        except Exception as exc:  # headless Tk
            if "display" in str(exc).lower() or "tcl" in type(exc).__name__.lower():
                self.skipTest(str(exc))
            raise
        a.withdraw()
        a.report_callback_exception = self._unexpected
        self.addCleanup(self._cleanup)
        self.input = self.out / "demo.bin"
        self.input.write_bytes(b"demo-firmware")

    def _unexpected(self, exc, value, tb):
        self.errors.append(value)

    def _cleanup(self):
        a = getattr(self, "a", None)
        if a is None:
            return
        try:
            if getattr(a, "project_panel", None) is not None:
                a.project_panel.destroy()
        except Exception:  # noqa: BLE001
            pass
        try:
            a.destroy()
        except Exception:  # noqa: BLE001
            pass
        self.assertEqual(self.errors, [])

    def make_run(self, name, *, status="completed", stages=None, **extra):
        folder = self.runs / name
        folder.mkdir()
        run = {
            "run_id": f"run-{name}", "input": str(self.input),
            "input_kind": "image", "status": status,
            "started_at": extra.pop("started_at", "2026-12-16 14:00:00"),
            "stages": stages if stages is not None else [
                {"name": "unpack", "ok": True},
                {"name": "static", "ok": True},
                {"name": "summary", "ok": True},
            ],
            "files": {},
        }
        run.update(extra)
        (folder / "run.json").write_text(json.dumps(run, ensure_ascii=False),
                                         encoding="utf-8")
        return folder

    def add_report(self, folder):
        path = folder / "体检报告.html"
        path.write_text("<html>ok</html>", encoding="utf-8")
        return str(path)

    def open_panel(self):
        self.a._show_projects()
        self.a.update_idletasks()
        panel = self.a.project_panel
        self.assertIsInstance(panel, ProjectPanel)
        return panel

    def select_run(self, panel, run_id):
        for iid, run in panel.run_by_iid.items():
            if run.run_id == run_id:
                panel.run_tree.selection_set(iid)
                panel.run_tree.focus(iid)
                panel._run_selected()
                panel.update_idletasks()
                return run
        self.fail(f"找不到运行 {run_id}")

    def test_refresh_preserves_exact_folder_with_duplicate_or_missing_ids(self):
        pair = [self.make_run(f"same-{i}", run_id="dup",
                              started_at=f"2026-12-16 14:0{i}:00") for i in (1, 2)]
        blank = [self.make_run(f"blank-{i}", run_id="") for i in (1, 2)]
        panel = self.open_panel()
        for folder in pair + blank:
            iid = next(i for i, row in panel.run_by_iid.items() if row.folder == folder)
            panel.run_tree.selection_set(iid)
            self.a.update()
            panel.refresh()
            self.a.update()
            self.assertEqual(panel._selected_run().folder, folder)
            self.assertIn(folder.name, panel.detail.get("1.0", "end"))

    def assert_stopped(self, panel):
        self.a.update()
        self.assertIsNone(panel._selected_run())
        self.assertFalse(panel.detail.get("1.0", "end").strip())
        self.assertTrue(all(b.instate(["disabled"]) for b in panel.buttons.values()))
        self.assertIn("重新选择", panel.vars["sub"].get())

    def test_refresh_gap_never_selects_an_unrelated_project(self):
        selected = self.make_run("first")
        panel = self.open_panel()
        self.assertEqual(panel._selected_run().folder, selected)
        (selected / "run.json").write_text("[]", encoding="utf-8")
        panel.refresh()
        self.a.update()
        self.assertIsNone(panel._selected_run())
        self.make_run("next", input="other")
        for _ in range(2):
            panel.refresh()
            self.assert_stopped(panel)
            self.assertIsNone(panel._selected_project())
        panel.project_tree.selection_set(panel.project_tree.get_children()[0])
        self.a.update()
        self.assertEqual(panel._selected_run().run_id, "run-next")

    def test_scan_failure_then_reappearance_requires_explicit_run_selection(self):
        self.make_run("first")
        panel = self.open_panel()
        with patch("desk.projectpanel.scan_project_window", side_effect=OSError("模拟")):
            panel.refresh()
        self.a.update()
        self.assertIsNone(panel._selected_run())
        self.make_run("next", started_at="2026-12-17 00:00:00")
        panel.refresh()
        self.assert_stopped(panel)
        self.select_run(panel, "run-first")
        panel.refresh()
        self.a.update()
        self.assertEqual(panel._selected_run().run_id, "run-first")

    def test_deleted_selection_never_falls_through_to_other_run_or_project(self):
        self.make_run("other", input="other")
        self.make_run("same", run_id="dup")
        victim = self.make_run("top", run_id="dup", started_at="2026-12-17 01:00:00")
        panel = self.open_panel()
        self.assertEqual(panel._selected_run().folder, victim)
        (victim / "run.json").unlink()
        panel.refresh()
        self.assert_stopped(panel)
        self.select_run(panel, "dup")
        (self.runs / "same" / "run.json").unlink()
        panel.refresh()
        self.assert_stopped(panel)
        self.assertIsNone(panel._selected_project())

    def test_change_or_invalid_manifest_stops_all_actions_until_reselection(self):
        folder = self.make_run("demo", offline_export={"bundle_id": "demo"},
                               unpack={"ok": False, "candidates": [{"id": "1", "relpath": "a"}]})
        (folder / "a").mkdir()
        path = folder / "run.json"
        original = json.loads(path.read_text(encoding="utf-8"))
        report = Path(self.add_report(folder))
        panel = self.open_panel()
        before = self.a.target.get()
        with patch.object(self.a, "_use_archive") as use, patch.object(
                self.a, "_import_observation") as attach, patch.object(
                self.a, "_recover") as recover, patch.object(self.a, "_open_path") as opened:
            for action, changed in [
                    ("view_record", dict(original, run_id="other")),
                    ("open_report", dict(original, status="failed")),
                    ("recover", dict(original, unpack={})),
                    ("new_run", dict(original, run_id="next")),
                    ("import_external", []),
                    ("import_external", dict(original, run_id="new"))]:
                with self.subTest(action=action):
                    path.write_text(json.dumps(original), encoding="utf-8")
                    panel.refresh()
                    self.select_run(panel, "run-demo")
                    self.assertTrue(panel.buttons[action].instate(["!disabled"]))
                    path.write_text(json.dumps(changed), encoding="utf-8")
                    getattr(panel, "_" + action)()
                    self.assert_stopped(panel)
            path.write_text(json.dumps(original), encoding="utf-8")
            panel.refresh()
            self.select_run(panel, "run-demo")
            report.unlink()
            panel._open_report()
            self.assert_stopped(panel)
            for mock in (use, attach, recover, opened):
                mock.assert_not_called()
            self.assertEqual(self.a.target.get(), before)
            self.select_run(panel, "run-demo")
            use.return_value = True
            panel._import_external()
            attach.assert_called_once_with()

    def test_stop_if_open_fails_or_record_changes_during_open(self):
        folder = self.make_run("demo", offline_export={"bundle_id": "demo"})
        panel = self.open_panel()

        def replace_manifest(_):
            (folder / "run.json").write_text("[]", encoding="utf-8")
            return True

        with patch.object(self.a, "_import_observation") as attach:
            for result in (lambda _: False, replace_manifest):
                self.select_run(panel, "run-demo")
                with patch.object(self.a, "_use_archive", side_effect=result):
                    panel._import_external()
                self.assert_stopped(panel)
            attach.assert_not_called()
        self.assertFalse(self.a._use_archive(str(folder)))

    def test_groups_runs_and_shows_details_without_writes(self):
        first = self.make_run("completed", started_at="2026-12-16 14:00:00")
        self.add_report(first)
        partial = self.make_run(
            "partial", status="partial", started_at="2026-12-16 14:10:00",
            stages=[{"name": "unpack", "ok": False, "detail": "候选"}])
        (partial / "unpack-attempts" / "a").mkdir(parents=True)
        (partial / "unpack.json").write_text(json.dumps({
            "ok": False, "candidates": [
                {"id": "1", "relpath": "unpack-attempts/a"}]}), encoding="utf-8")
        waiting = self.make_run(
            "waiting", started_at="2026-12-16 14:20:00",
            offline_export={"bundle_id": "obs-demo",
                            "exported_at": "2026-12-16T14:21:00"})
        hashes_before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in list(first.glob("*")) + list(partial.glob("*"))
                         + list(waiting.glob("*")) if p.is_file()}
        panel = self.open_panel()
        self.assertEqual(len(panel.project_tree.get_children()), 1)
        self.assertEqual(len(panel.run_tree.get_children()), 3)
        self.assertIn("P-", panel.vars["head"].get())
        self.assertIn("3 次运行", panel.vars["head"].get())
        detail = panel.detail.get("1.0", "end")
        self.assertIn("最后确认完成", detail)
        self.assertIn("已保存材料", detail)
        self.assertIn("未完成项", detail)
        self.assertIn("外部材料", detail)
        self.assertIn("可选下一步", detail)
        hashes_after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in list(first.glob("*")) + list(partial.glob("*"))
                        + list(waiting.glob("*")) if p.is_file()}
        self.assertEqual(hashes_before, hashes_after)

    def test_new_page_also_has_project_record_entry(self):
        self.assertIsNotNone(self.a.b_projects_new)
        self.assertEqual(str(self.a.b_projects_new.cget("text")), "项目记录…")

    def test_selected_project_report_body_is_bound_once_until_reselection(self):
        folder = self.make_run("body")
        path = Path(self.add_report(folder))
        panel = self.open_panel()
        self.select_run(panel, "run-body")
        path.write_bytes(b"<html>BB</html>")
        panel._run_selected()  # 迟到的同一行选择事件不能重置指纹。
        with patch.object(self.a, "_open_path") as opened:
            panel._open_report()
            opened.assert_not_called()
            self.assert_stopped(panel)
            self.select_run(panel, "run-body")
            panel._open_report()
            opened.assert_called_once_with(str(path))

    def test_footer_and_return_recheck_content_for_legacy_report(self):
        folder = self.make_run("legacy", run_id="")
        path = folder / "report.html"
        path.write_bytes(b"A")
        a = self.a
        with patch.object(a, "_open_path") as opened, patch.object(
                fwapp.os, "startfile", create=True) as external:
            for index, action in enumerate((a.b_report_open.invoke, lambda:
                    a.workspace.double_click(SimpleNamespace(keysym="Return")))):
                with self.subTest(index=index):
                    self.assertTrue(a._use_archive(str(folder)))
                    a.update()
                    self.assertEqual(a.last_run_id, "")
                    path.write_bytes(bytes([66 + index]))
                    action()
                    external.assert_not_called()
                    opened.assert_not_called()
                    self.assertTrue(a.b_report_open.instate(["disabled"]))
                    self.assertIn("刷新", a.status.get())
            a.workspace.refresh()
            a.b_report_open.invoke()
            opened.assert_called_once_with(str(path))

    def test_return_does_not_refresh_and_open_changed_manifest_in_one_step(self):
        folder = self.make_run("manifest")
        self.add_report(folder)
        a = self.a
        self.assertTrue(a._use_archive(str(folder)))
        a.update()
        (folder / "run.json").write_text('{"run_id":"B"}', encoding="utf8")
        with patch.object(a, "_open_path") as opened, patch.object(
                fwapp.os, "startfile", create=True) as external:
            a.workspace.double_click(SimpleNamespace(keysym="Return"))
            external.assert_not_called()
            opened.assert_not_called()
        self.assertEqual(a.last_run_id, "B")

    def test_footer_cannot_substitute_another_top_level_file(self):
        folder = self.make_run("priority")
        fallback = folder / "report.html"
        fallback.write_bytes(b"same")
        a = self.a
        self.assertTrue(a._use_archive(str(folder)))
        (folder / "体检报告.html").write_bytes(b"same")
        with patch.object(a, "_open_path") as opened, patch.object(
                fwapp.os, "startfile", create=True) as external:
            a._open_report()
            opened.assert_not_called()
            external.assert_not_called()
        self.assertTrue(a.b_report_open.instate(["disabled"]))

    def test_footer_rejects_selection_change_before_event_dispatch(self):
        first = self.make_run("old")
        self.add_report(first)
        other = self.make_run("next")
        wanted = self.add_report(other)
        a = self.a
        self.assertTrue(a._use_archive(str(first)))
        a.update()
        case = a.workspace
        iid = next(k for k, v in case.records.items() if Path(v) == other)
        with patch.object(a, "_open_path") as opened:
            case.tree.selection_set(iid)
            a.b_report_open.invoke()
            opened.assert_not_called()
            a.update()
            self.assertEqual(a.last_outdir, str(other))
            a.b_report_open.invoke()
            opened.assert_called_once_with(wanted)

    def test_unusable_optional_file_does_not_block_report_or_allow_recovery(self):
        folder = self.make_run("optional")
        path = self.add_report(folder)
        (folder / "unpack.json").mkdir()
        a = self.a
        self.assertTrue(a._use_archive(str(folder)))
        self.assertTrue(a.b_recover.instate(["disabled"]))
        self.assertIsNone(a.workspace._record_signature)
        with patch.object(a, "_open_path") as opened:
            a.b_report_open.invoke()
            opened.assert_called_once_with(path)
            (folder / "run.json").write_text('{"run_id":"other"}', encoding="utf-8")
            a.b_report_open.invoke()
            self.assertEqual(opened.call_count, 1)
            self.assertTrue(a.b_report_open.instate(["disabled"]))

    def test_empty_home_can_select_valid_report_only_on_fresh_selection(self):
        folder = self.make_run("empty-home")
        home = folder / "体检报告.html"
        home.touch()
        alt = folder / "report.html"
        alt.write_bytes(b"same")
        a = self.a
        self.assertTrue(a._use_archive(str(folder)))
        with patch.object(a, "_open_path") as opened:
            a.b_report_open.invoke()
            opened.assert_called_once_with(str(alt))
            home.write_bytes(b"same")
            a.workspace.refresh()
            home.write_bytes(b"")
            a.b_report_open.invoke()
            self.assertEqual(opened.call_count, 1)
            self.assertTrue(a.b_report_open.instate(["disabled"]))

    def test_project_scan_hashes_only_the_displayed_report(self):
        from desk import projectpanel
        for i in range(5):
            self.add_report(self.make_run(f"item-{i}"))
        with patch.object(projectpanel, "report_snapshot",
                          wraps=projectpanel.report_snapshot) as snapshot:
            panel = self.open_panel()
            self.a.update()
            self.assertEqual(snapshot.call_count, 1)
            self.assertEqual(snapshot.call_args.args[0], panel._selected_run().folder)

    def test_actions_are_separate_and_do_not_overwrite(self):
        folder = self.make_run("completed")
        report = self.add_report(folder)
        before = hashlib.sha256((folder / "run.json").read_bytes()).hexdigest()
        panel = self.open_panel()
        run = self.select_run(panel, "run-completed")
        self.assertEqual(str(panel.buttons["open_report"].cget("state")), "normal")
        self.assertEqual(str(panel.buttons["recover"].cget("state")), "disabled")
        opened = []
        with patch.object(self.a, "_open_path", side_effect=opened.append):
            panel._open_report()
        self.assertEqual(opened, [report])
        # 另开一次只填输入，不启动、不覆盖
        panel._new_run()
        self.assertEqual(self.a.target.get(), str(self.input))
        self.assertEqual(hashlib.sha256((folder / "run.json").read_bytes()).hexdigest(),
                         before)
        self.assertIn("未自动开始", self.a.status.get())

    def test_invalid_directory_list_keeps_record_viewable_and_blocks_actions(self):
        a = self.a
        good = {"id": "1", "relpath": "a"}
        with patch.object(a, "_show_candidate_dialog") as chooser, \
                patch.object(fwapp.messagebox, "showinfo"), \
                patch.object(fwapp.messagebox, "showwarning"):
            for i, entries in enumerate(([None, good], [good, dict(good, relpath="b")],
                                         [dict(good, relpath="missing")],
                                         [dict(good, relpath="../other")],
                                         [dict(good, file_count="bad")])):
                with self.subTest(example=i):
                    folder = self.make_run(f"bad-{i}")
                    (folder / "a").mkdir()
                    (folder / "b").mkdir()
                    source = folder / "unpack.json"
                    source.write_text(json.dumps({"ok": False, "candidates": entries}),
                                      encoding="utf-8")
                    before = source.read_bytes()
                    with patch.object(desktop.filedialog, "askdirectory", return_value=str(folder)):
                        a._open_archive()
                    self.assertEqual(a.last_run_id, f"run-bad-{i}")
                    self.assertIsNone(a.recover_context)
                    self.assertTrue(a.b_recover.instate(["disabled"]))
                    self.assertIn("候选目录", a.workspace.summary.get())
                    a._recover()
                    chooser.assert_not_called()
                    panel = self.open_panel()
                    self.select_run(panel, f"run-bad-{i}")
                    self.assertTrue(panel.buttons["recover"].instate(["disabled"]))
                    panel._view_record()
                    a.update()
                    self.assertFalse(panel.winfo_exists())
                    self.assertIn(f"run-bad-{i}", a.last_run_id)
                    self.assertTrue(a.b_recover.instate(["disabled"]))
                    self.assertEqual(source.read_bytes(), before)

    def test_switch_of_candidate_list_with_same_count_invalidates_selection(self):
        folder = self.make_run("same-count")
        for name in ("a", "b"):
            (folder / name).mkdir()
        source = folder / "unpack.json"

        def write(name):
            source.write_text(json.dumps({"ok": False, "candidates": [
                {"id": "1", "relpath": name}]}), encoding="utf-8")

        write("a")
        panel = self.open_panel()
        self.assertTrue(panel.buttons["recover"].instate(["!disabled"]))
        write("b")
        with patch.object(self.a, "_use_archive") as used, patch.object(self.a, "_recover") as invoked:
            panel._recover()
            used.assert_not_called()
            invoked.assert_not_called()
        self.assert_stopped(panel)

    def test_sidecar_damage_after_view_cannot_open_dialog(self):
        a = self.a
        folder = self.make_run("archive", unpack={"ok": False, "candidates": [
            {"id": "1", "relpath": "a"}]})
        (folder / "a").mkdir()
        self.assertTrue(a._use_archive(str(folder)))
        self.assertTrue(a.b_recover.instate(["!disabled"]))
        (folder / "unpack.json").write_text("[]", encoding="utf-8")
        with patch.object(a, "_show_candidate_dialog") as chooser, \
                patch.object(fwapp.messagebox, "showinfo"):
            a._recover()
            chooser.assert_not_called()
        self.assertIsNone(a.recover_context)
        self.assertTrue(a.b_recover.instate(["disabled"]))
        self.assertTrue(a._use_archive(str(folder)))
        self.assertTrue(a.b_recover.instate(["disabled"]))

    def test_recover_and_view_record_actions(self):
        folder = self.make_run(
            "partial", status="partial", stages=[
                {"name": "unpack", "ok": False}])
        (folder / "unpack.json").write_text(json.dumps({
            "ok": False, "candidates": [{"id": "1", "relpath": "a"}]}),
            encoding="utf-8")
        (folder / "a").mkdir()
        panel = self.open_panel()
        run = self.select_run(panel, "run-partial")
        self.assertEqual(str(panel.buttons["recover"].cget("state")), "normal")
        calls = []
        with patch.object(self.a, "_use_archive",
                          side_effect=lambda path: calls.append(("use", path)) or True), \
                patch.object(self.a, "_recover",
                             side_effect=lambda: calls.append(("recover", ""))):
            panel._recover()
        self.assertEqual(calls[0][0], "use")
        self.assertEqual(calls[1][0], "recover")
        # 另一个面板测“查看本次记录”
        panel2 = ProjectPanel(self.a, self.a.workspace.roots)
        self.addCleanup(panel2.destroy)
        for iid, r in panel2.run_by_iid.items():
            if r.run_id == "run-partial":
                panel2.run_tree.selection_set(iid)
                panel2._run_selected()
                break
        viewed = []
        with patch.object(self.a, "_use_archive",
                          side_effect=lambda path: viewed.append(path) or True):
            panel2._view_record()
        self.assertEqual(viewed, [str(folder)])

    def test_waiting_external_import_action(self):
        folder = self.make_run("waiting", offline_export={
            "bundle_id": "obs-demo", "exported_at": "2026-12-16T14:21:00"})
        panel = self.open_panel()
        self.select_run(panel, "run-waiting")
        self.assertEqual(str(panel.buttons["import_external"].cget("state")),
                         "normal")
        calls = []
        with patch.object(self.a, "_use_archive",
                          side_effect=lambda path: calls.append(("use", path)) or True), \
                patch.object(self.a, "_import_observation",
                             side_effect=lambda: calls.append(("import", ""))):
            panel._import_external()
        self.assertEqual(calls[0][0], "use")
        self.assertEqual(calls[1][0], "import")

    def test_import_message_classification_in_simple_app(self):
        a = self.a
        with patch.object(fwapp.App, "_finish_offline", lambda self, code: None), \
                patch("desk.desktop.messagebox.showinfo") as showinfo:
            a.offline_label = "导入观察结果"
            a._log_clear()
            a._log("[i] 这次结果已经导入过（执行编号 exec-1），未重复写入\n", "info")
            a._finish_offline(0)
            self.assertIn("未重复", a.status.get())
            self.assertTrue(showinfo.called)
            a._log_clear()
            a._log("导出清单属于另一次运行；请对当前报告重新 observation pack\n", "err")
            a._finish_offline(1)
            self.assertIn("归属不符", a.status.get())
            self.assertIn("当前结果未变", a.status.get())
            # 上一次导入的“重复”日志不能把本次归属失败误判成重复。
            showinfo.reset_mock()
            a._log_clear()
            a._log("[i] 这次结果已经导入过，未重复写入\n", "info")
            with patch.object(fwapp.App, "_import_observation", lambda self: None):
                a._import_observation()      # 真实记录 mark，覆盖 index 解析问题
            a._log("导出清单属于另一次运行；当前结果未变\n", "err")
            a._finish_offline(1)
            self.assertIn("归属不符", a.status.get())
            self.assertFalse(showinfo.called)

    def test_scope_changes_at_201_and_clears_when_older_row_is_gone(self):
        for n in range(200):
            self.make_run(f"row-{n:03d}")
        panel = self.open_panel()
        self.assertIn("1 个项目、200 条", panel.vars["scope"].get())
        self.assertNotIn("更早", panel.vars["scope"].get())
        older = self.make_run("old", input="old", started_at="2026-01-01T10:00:00")
        selected = panel._selected_run().folder
        panel.refresh()
        self.a.update()
        self.assertEqual(len(panel.run_by_iid), 200)
        self.assertEqual(panel._selected_run().folder, selected)
        self.assertIn("更早记录", panel.vars["scope"].get())
        self.assertIn("打开已有归档", panel.vars["scope"].get())
        (older / "run.json").write_text("[]", encoding="utf-8")
        panel.refresh()
        self.assertNotIn("更早", panel.vars["scope"].get())

    def test_scope_distinguishes_skipped_row_and_refresh_failure(self):
        self.make_run("gone")
        with patch("desk.projectrecord.read_run_record", return_value=None):
            panel = self.open_panel()
        self.assertIn("跳过 1 条", panel.vars["scope"].get())
        with patch("desk.projectpanel.scan_project_window", side_effect=OSError()):
            panel.refresh()
        self.assertIn("无法核对", panel.vars["scope"].get())
        self.assertNotIn("跳过", panel.vars["scope"].get())

    def test_refresh_failure_is_not_overwritten_by_empty_state(self):
        with patch("desk.projectpanel.scan_project_window", side_effect=RuntimeError("boom")):
            panel = self.open_panel()
        self.assertIn("读取失败", panel.vars["head"].get())
        self.assertIn("boom", panel.vars["sub"].get())
        panel.destroy()

    def test_publish_failed_run_offers_retry_not_received(self):
        folder = self.make_run(
            "publish-failed", offline_export={"bundle_id": "obs-demo"},
            offline_import={"execution_id": "exec-1", "bundle_id": "obs-demo"},
            observation_status="publish_failed")
        panel = self.open_panel()
        run = self.select_run(panel, "run-publish-failed")
        self.assertEqual(run.external.status, "publish_failed")
        values = panel.run_tree.item("r0", "values")
        self.assertIn("发布失败", values[4])
        self.assertEqual(str(panel.buttons["import_external"].cget("text")),
                         "重试导入…")
        self.assertEqual(str(panel.buttons["import_external"].cget("state")),
                         "normal")


if __name__ == "__main__":
    unittest.main()
