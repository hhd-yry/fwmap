"""工作台的只读归档索引测试，不启动分析进程。"""

import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk.workspace_ui import (classify_failure, one_record,  # noqa: E402
                                recent_records, record_counts, record_lines)


class HistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name).resolve()

    def put(self, name, **data):
        folder = self.out / name
        folder.mkdir(parents=True)
        (folder / "run.json").write_text(json.dumps(data), encoding="utf-8-sig")
        return folder

    def test_same_input_different_runs(self):
        a = self.put("first", mode="vm-only", started_at="2026-12-13 16:29:41",
                     status="completed", input=r"C:\fw\demo.bin")
        b = self.put("second", input="C:/fw/demo.bin", started_at="2026-12-13T18:19:07",
                     host_only=False, status="partial", offline_import={"execution_id": "foo"},
                     offline_export={"bundle_id": "bar"},
                     llm={"configured": r"C:\models\Qwen-7B", "loaded": "/m/Qwen-1.5B"})
        rows = recent_records([self.out, self.out])
        self.assertEqual([x["path"] for x in rows], [str(b), str(a)])
        self.assertEqual(rows[0], {
            "path": str(b), "label": "demo.bin", "kind": "分析报告",
            "when": "2026-12-13 18:19", "status": "部分完成",
            "model": "1.5B（配置 7B）", "exchange": "已导入结果",
        })
        self.assertEqual(rows[1]["kind"], "运行检查")
        self.assertEqual(rows[1]["model"], "未记录")
        self.assertEqual(recent_records([self.out], limit=1), rows[:1])
        self.assertEqual(recent_records([self.out], limit=0), [])

    def test_missing_fields_not_inferred(self):
        folder = self.put("old", run_id="old", input="C:/fw/demo\n\u202e.bin",
                          llm={"configured": "Qwen-7B"}, host_only=True,
                          offline_export={"bundle_id": "foo"})
        original = (folder / "run.json").read_bytes()
        row = one_record(folder)
        self.assertEqual(row["kind"], "主机报告")
        self.assertEqual(row["label"], "demo.bin")
        self.assertEqual(row["model"], "配置 7B，加载未记录")
        self.assertEqual(row["exchange"], "已导出观察包")
        self.assertEqual(row["when"], "未记录")
        self.assertEqual(row["status"], "未记录")
        self.assertEqual(original, (folder / "run.json").read_bytes())

    def test_known_layout_only(self):
        self.put("outer/rootfs/7z", status="completed")
        self.put("rv64-assets/ignored", status="completed")
        self.put("rv64-assets/rv64-ref-1", mode="rv64-reference", status="pending")
        rows = recent_records([self.out, self.out / "absent"])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["label"], "RV64 参考板")
        self.assertEqual(rows[0]["status"], "待处理")

    def test_malformed_or_oversized(self):
        for i, text in enumerate(("[", "[]", "{}", '{"status":"completed"}' + " " * 2100000)):
            folder = self.put(f"bad{i}")
            (folder / "run.json").write_text(text, encoding="utf-8")
            self.assertIsNone(one_record(folder))
        self.put("ok", input="abc", status=[], llm=4, offline_import=[1])
        rows = recent_records([self.out])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "未记录")

    def test_record_counts_keep_scope_separate(self):
        folder = self.put("counts", input="demo.bin", status="completed")
        (folder / "report.json").write_text(json.dumps({
            "stats": {"chains": 30, "kept": 12}}), encoding="utf-8")
        (folder / "verdicts.json").write_text(json.dumps({
            "items": [
                {"id": "V1", "status": "vulnerable", "_material": "m1"},
                {"id": "V2", "status": "suspected", "_material": "m1"},
                {"id": "V3", "status": "suspected", "_material": "m1"},
                {"id": "V4", "status": "unfinished", "_material": "m1"},
                {"id": "I1", "status": "vulnerable", "_independent": True},
            ]}), encoding="utf-8")
        counts = record_counts(folder)
        self.assertEqual(counts["candidates"], 30)
        self.assertEqual(counts["kept"], 12)
        self.assertEqual(counts["verdicts"], 4)
        self.assertEqual(counts["status"],
                         {"vulnerable": 1, "suspected": 2,
                          "refuted": 0, "unfinished": 1})
        self.assertEqual(counts["unreviewed"], 8)
        self.assertEqual(counts["independent"], 1)
        self.assertEqual(counts["missing"], [])

    def test_record_counts_missing_is_not_zero(self):
        folder = self.put("nocounts", input="demo.bin", status="completed")
        counts = record_counts(folder)
        self.assertIsNone(counts["candidates"])
        self.assertIsNone(counts["kept"])
        self.assertIsNone(counts["verdicts"])
        self.assertIsNone(counts["unreviewed"])
        self.assertTrue(any("报告 JSON" in m for m in counts["missing"]))
        self.assertTrue(any("判词文件" in m for m in counts["missing"]))
        lines = record_lines(folder)
        self.assertTrue(any("无法核对" in line for line in lines), lines)
        self.assertFalse(any("未复核 0" in line for line in lines), lines)

    def test_record_counts_duplicate_ids_cannot_be_exact(self):
        folder = self.put("dup", input="demo.bin", status="completed")
        (folder / "report.json").write_text(json.dumps({
            "stats": {"chains": 5, "kept": 2}}), encoding="utf-8")
        (folder / "verdicts.json").write_text(json.dumps({
            "items": [{"id": "V1", "status": "suspected"},
                      {"id": "V1", "status": "vulnerable"}]}), encoding="utf-8")
        counts = record_counts(folder)
        self.assertIsNone(counts["verdicts"])
        self.assertIsNone(counts["unreviewed"])
        self.assertTrue(any("重复" in m for m in counts["missing"]), counts["missing"])
        lines = record_lines(folder)
        self.assertTrue(any("无法核对" in line for line in lines), lines)

    def test_record_counts_invalid_report_json_is_not_object(self):
        folder = self.put("badreport", input="demo.bin", status="completed")
        (folder / "report.json").write_text("[]", encoding="utf-8")
        (folder / "verdicts.json").write_text(json.dumps({
            "items": [{"id": "V1", "status": "suspected"}]}), encoding="utf-8")
        counts = record_counts(folder)
        self.assertIsNone(counts["candidates"])
        self.assertIsNone(counts["kept"])
        self.assertTrue(any("报告 JSON" in m for m in counts["missing"]))

    def test_failure_classification_is_actionable(self):
        self.assertEqual(classify_failure(
            "error: unrecognized arguments: --x", 2)[0], "参数不兼容")
        self.assertEqual(classify_failure(
            "VMware createDirectoryInGuest 失败", 0)[0], "环境未就绪")
        self.assertEqual(classify_failure(
            "CUDA out of memory: 显存不足", 1)[0], "模型资源不足")
        self.assertEqual(classify_failure("普通失败", 1)[0], "任务未完成")
        self.assertEqual(classify_failure("完成", 0), ("", ""))

    def test_no_link_traversal(self):
        folder = self.put("hidden/tree", status="completed")
        alias = self.out / "alias"
        try:
            alias.symlink_to(folder, target_is_directory=True)
        except OSError:
            # Windows 未启用开发者模式时模拟目录联接的 lstat 返回值。
            self.put("alias", status="completed")
            original = Path.lstat

            def lstat(p):
                if p == alias:
                    return SimpleNamespace(st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
                                           st_mode=stat.S_IFDIR)
                return original(p)

            with patch.object(Path, "lstat", lstat):
                self.assertEqual(recent_records([self.out]), [])
                self.assertIsNone(one_record(alias))
            return
        self.assertEqual(recent_records([self.out]), [])
        self.assertIsNone(one_record(alias))


import tkinter as tk
from unittest.mock import Mock

from desk import desktop  # noqa: E402
from desk.desktop import app  # noqa: E402


class WorkspaceTests(unittest.TestCase):
    """只测界面和记录归属。无桌面的 CI 不启动图形测试。"""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name).resolve()
        for item in (patch.object(desktop, "PREFS", self.out / "prefs.json"),
                     patch.object(app, "OUT_DIR", self.out),
                     patch.object(app.App, "_tidy_out"),
                     patch.object(app.App, "_prefill_model"),
                     patch.object(app, "load_config", return_value={}),
                     patch.object(Path, "home", return_value=self.out),
                     patch.object(app.subprocess, "Popen", side_effect=AssertionError("意外启动子进程"))):
            item.start()
            self.addCleanup(item.stop)
        try:
            self.a = a = desktop.SimpleApp()
        except tk.TclError as exc:
            if "display" in str(exc).lower():
                self.skipTest(str(exc))
            raise
        a.withdraw()
        a.report_callback_exception = self.unexpected
        self.errors = []
        self.addCleanup(a.destroy)
        self.w = a.workspace
        self.folder = self.out / "test-archive"
        self.folder.mkdir()
        (self.folder / "run.json").write_text(json.dumps({
            "input": "sample.img", "mode": "vm-only", "status": "completed",
            "run_id": "archive-1", "started_at": "2026-01-01 19:03:45"}), encoding="utf8")
        (self.folder / "体检报告.html").write_text("local test", encoding="utf8")
        self.w.refresh()
        self.a.update()

    def unexpected(self, exc, value, tb):
        self.errors.append(value)

    def tearDown(self):
        self.a.update()
        self.assertEqual(self.errors, [])

    def select_history(self):
        self.w.show("history")
        self.w.tree.selection_set(self.w.tree.get_children()[0])
        self.a.update()
        self.assertEqual(self.a.last_outdir, str(self.folder))
        self.assertEqual(self.a.last_run_id, "archive-1")

    def test_new_task_and_history_stay_separate(self):
        self.assertEqual(self.w.page, "new")
        self.assertEqual(self.w.recent_rows[0][1].cget("text"), "sample.img")
        self.select_history()
        self.assertIn("运行检查", self.w.current.get())
        self.assertIn("未记录", self.w.detail.get())
        self.w.show("files")
        self.assertEqual(self.a._find_report(), str(self.folder / "体检报告.html"))
        self.w.show("new")
        image = self.out / "another.img"
        image.touch()
        self.a.target.set(str(image))
        self.assertFalse(self.a.b_report.winfo_manager())
        self.assertEqual(self.a.log.get("1.0", "end-1c"), "")
        self.assertEqual(self.a.last_outdir, "")
        self.assertEqual(str(self.a.b_report_open["state"]), "disabled")
        self.assertTrue((self.folder / "run.json").exists())
        self.a.target.set(str(self.out))
        self.assertEqual(self.a.b_report.winfo_manager(), "pack")

    def test_check_does_not_forget_archive(self):
        self.select_history()
        a = self.a
        with patch.object(app.threading, "Thread"), patch.object(a, "after"):
            a._start("doctor")
        self.assertTrue(self.w.running)
        self.assertEqual(self.w.page, "log")
        self.assertEqual(a.last_outdir, "")
        self.assertEqual(str(a.b_archive["state"]), "disabled")
        a._finish(1)
        a.update()
        self.assertFalse(self.w.running)
        self.assertEqual(a.last_run_id, "archive-1")
        self.assertEqual(a.last_outdir, str(self.folder))
        self.assertEqual(str(a.b_report_open["state"]), "normal")
        self.assertIn("环境有缺项", a.status.get())
        self.assertIn("检查环境", self.w.log_title.get())

    def test_directory_and_actual_models_are_distinct(self):
        a = self.a
        with patch.object(app, "looks_like_model", return_value=(True, "qwen-7B")):
            a.model.set("C:/models/qwen-7B")
            a.special_base.set("C:/models/qwen-7B")
        a.special_adapter.set("C:/models/R5")
        a.llm.set(True)
        self.assertIn("共用基座", self.w.base_note.cget("text"))
        self.assertIn("拟用", self.w.plan.cget("text"))
        self.select_history()
        self.assertNotIn("7B", self.w.detail.get())
        self.assertIn("R5", a.special_hint.cget("text"))

    def test_global_open_button_always_refers_to_selected_record(self):
        self.select_history()
        self.a._open_report = Mock()
        self.w.double_click(SimpleNamespace(keysym="Return"))
        self.a._open_report.assert_called_once()
        self.w.refresh()
        self.a.update()
        self.assertEqual(len(self.w.tree.selection()), 1)
        self.assertEqual(self.a.last_outdir, str(self.folder))

    def test_friendly_argument_error(self):
        self.a._log("error: unrecognized arguments: --example")
        self.a._finish(2)
        self.assertIn("参数不兼容", self.a.status.get())

    def test_extra_controls_wait_for_context(self):
        self.assertEqual(str(self.a.b_attach["state"]), "disabled")
        self.w.recent_rows[0][3].invoke()
        self.a.update()
        self.assertEqual(self.w.page, "history")
        self.assertEqual(str(self.a.b_special["state"]), "disabled")
        self.assertIn("缺少专项材料", self.a.special_hint.cget("text"))
        self.assertEqual(str(self.a.b_attach["state"]), "normal")
        self.assertEqual(str(self.a.b_report_open["state"]), "normal")

    def test_local_preferences_do_not_write_legacy_config(self):
        self.a.model.set("models/primary")
        self.a.special_base.set("models/base")
        self.a.special_adapter.set("models/R5")
        with patch.object(app, "save_config", side_effect=AssertionError("写入原版配置")):
            self.a._save_cfg()
        saved = json.loads(desktop.PREFS.read_text(encoding="utf8"))
        self.assertEqual(saved["special_adapter"], "models/R5")
        self.assertEqual(saved["model"], "models/primary")

    def test_changing_records_refreshes_every_page(self):
        self.select_history()
        second = self.out / "second"
        second.mkdir()
        (second / "run.json").write_text(json.dumps(dict(input_kind="dir", input="dir/rootfs/7z",
              run_id="archive-2", started_at="2026-01-02 19:00:00", status="partial")), encoding="utf8")
        self.w.refresh()
        self.w.tree.selection_set(self.w.tree.get_children()[0])
        self.a.update()
        self.assertIn("解包目录", self.w.current.get())
        self.assertIn("second", self.w.current.get())
        self.assertEqual(self.a.last_run_id, "archive-2")
        self.assertEqual(str(self.a.b_report_open["state"]), "disabled")
        self.assertEqual(self.a._find_report(), "")

    def test_same_name_records_switch_summary(self):
        # 同名输入、不同时间的两份记录：切换后摘要必须跟随当前选择。
        for name, when, loaded in (("same-a", "2026-01-01 10:00:00", "C:/models/Qwen-7B"),
                                   ("same-b", "2026-01-02 10:00:00", "C:/models/Qwen-1.5B")):
            folder = self.out / name
            folder.mkdir()
            (folder / "run.json").write_text(json.dumps({
                "input": "C:/fw/same.bin", "mode": "auto", "status": "completed",
                "run_id": name, "started_at": when,
                "llm": {"configured": "C:/models/Qwen-7B", "loaded": loaded},
            }), encoding="utf8")
        self.w.refresh()
        self.w.show("history")
        self.a.update()
        rows = {path: key for key, path in self.w.records.items()}
        for folder, when, model in (
                (self.out / "same-b", "2026-01-02 10:00", "1.5B（配置 7B）"),
                (self.out / "same-a", "2026-01-01 10:00", "7B")):
            self.w.tree.selection_set(rows[str(folder)])
            self.a.update()
            self.assertEqual(self.a.last_outdir, str(folder))
            self.assertEqual(self.a.last_run_id, folder.name)
            self.assertIn(folder.name, self.w.detail.get())
            self.assertIn(when, self.w.current.get())
            self.assertIn(model, self.w.detail.get())

    def test_stale_display_uses_current_selection(self):
        # 异步回调晚到时只能按当前选择重绘，不能把旧记录摘要盖回来。
        for name in ("stale-a", "stale-b"):
            folder = self.out / name
            folder.mkdir()
            (folder / "run.json").write_text(json.dumps({
                "input": "C:/fw/same.bin", "mode": "auto", "status": "completed",
                "run_id": name, "started_at": "2026-02-01 10:00:00"}), encoding="utf8")
        self.w.refresh()
        self.w.show("history")
        self.a.update()
        rows = {path: key for key, path in self.w.records.items()}
        self.w.tree.selection_set(rows[str(self.out / "stale-a")])
        self.a.update()
        self.w.tree.selection_set(rows[str(self.out / "stale-b")])
        self.a.update()
        self.w.display_record()
        self.a.update()
        self.assertEqual(self.a.last_outdir, str(self.out / "stale-b"))
        self.assertIn("stale-b", self.w.detail.get())

    def test_damaged_record_clears_previous_summary(self):
        valid = self.out / "valid-a"
        valid.mkdir()
        (valid / "run.json").write_text(json.dumps({
            "input": "C:/fw/a.bin", "mode": "auto", "status": "completed",
            "run_id": "valid-a", "started_at": "2026-03-01 10:00:00",
            "finished_at": "2026-03-01 10:01:00"}), encoding="utf8")
        (valid / "report.json").write_text(json.dumps({
            "stats": {"chains": 7, "kept": 3}}), encoding="utf8")
        (valid / "verdicts.json").write_text(json.dumps({
            "items": [{"id": "V1", "status": "suspected"}]}), encoding="utf8")
        (valid / "体检报告.html").write_text("ok", encoding="utf8")
        damaged = self.out / "damaged-b"
        damaged.mkdir()
        (damaged / "run.json").write_text(json.dumps({
            "input": "C:/fw/b.bin", "mode": "auto", "status": "completed",
            "run_id": "damaged-b", "started_at": "2026-03-02 10:00:00"}),
            encoding="utf8")
        (damaged / "report.json").write_text("[]", encoding="utf8")
        (damaged / "verdicts.json").write_text("[]", encoding="utf8")
        self.w.refresh()
        self.w.show("history")
        self.a.update()
        rows = {path: key for key, path in self.w.records.items()}
        self.w.tree.selection_set(rows[str(valid)])
        self.a.update()
        self.assertIn("候选 7", self.w.summary.get())
        self.w.tree.selection_set(rows[str(damaged)])
        self.a.update()
        self.assertNotIn("候选 7", self.w.summary.get())
        self.assertIn("无法核对", self.w.summary.get())
        self.assertEqual(str(self.a.b_report_open["state"]), "disabled")
        self.w.tree.selection_set(rows[str(valid)])
        self.a.update()
        self.assertIn("候选 7", self.w.summary.get())

    def test_stage_tracker_marks_partial_failure(self):
        self.w.start_stages("auto")
        self.w.running = True
        self.w.on_log("正在解包…\n")
        self.w.on_log("[+] 诊断页：unpack.json\n")
        self.w.on_log("四层分析（扫描 → 端点 → 数据流 → 查重）…\n")
        self.w.on_log("[+] 组件清单：2 个\n")
        self.w.on_log("[!] VMware createDirectoryInGuest 失败\n", "err")
        self.w.on_log("[+] 本次首页：体检报告.html\n")
        summary = self.w.finish_stages(0)
        self.assertIn("报告 完成", summary)
        self.assertIn("模型复核 已跳过", summary)
        self.assertIn("解包 完成", summary)
        self.assertIn("静态分析 完成", summary)
        self.assertIn("运行观察 未完成", summary)
        # 没有证据的阶段不能补成“完成”。
        self.assertNotIn("报告 完成 · 模型复核 完成", summary)
        self.assertIn("部分阶段未完成", self.w.failure.get())


if __name__ == "__main__":
    unittest.main()
