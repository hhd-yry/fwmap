"""工作台的只读归档索引测试，不启动分析进程。"""

import json
import stat
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk import prefstore  # noqa: E402
from fwmap import modelidentity  # noqa: E402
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

    def test_record_counts_blank_ids_are_not_reviewed(self):
        # 无编号明细不能算“已复核”，也不能拿它减少未复核数。
        for blank_count in (1, 2):
            with self.subTest(blank_count=blank_count):
                folder = self.put(f"blank{blank_count}", input="demo.bin",
                                  status="completed")
                (folder / "report.json").write_text(json.dumps({
                    "stats": {"chains": 3, "kept": 2}}), encoding="utf-8")
                items = [{"id": "V1", "status": "suspected"}]
                items += [{"id": ("", "  ")[i % 2], "status": "suspected"}
                          for i in range(blank_count)]
                (folder / "verdicts.json").write_text(json.dumps({
                    "items": items}), encoding="utf-8")
                counts = record_counts(folder)
                self.assertEqual(counts["candidates"], 3)
                self.assertEqual(counts["kept"], 2)
                self.assertIsNone(counts["verdicts"])
                self.assertIsNone(counts["unreviewed"])
                self.assertTrue(any("缺少编号" in m for m in counts["missing"]),
                                counts["missing"])
                text = "\n".join(record_lines(folder))
                self.assertIn("候选 3", text)
                self.assertIn("保留 2", text)
                self.assertIn("无法核对", text)
                self.assertNotIn("未复核 1", text)
                self.assertNotIn("未复核 0", text)

    def test_record_counts_whitespace_id_is_blank(self):
        # 纯空格编号不能被算成一条已复核判词。
        folder = self.put("spaceid", input="demo.bin", status="completed")
        (folder / "report.json").write_text(json.dumps({
            "stats": {"chains": 3, "kept": 2}}), encoding="utf-8")
        (folder / "verdicts.json").write_text(json.dumps({
            "items": [{"id": "V1", "status": "suspected"},
                      {"id": "  ", "status": "suspected"}]}), encoding="utf-8")
        counts = record_counts(folder)
        self.assertIsNone(counts["verdicts"])
        self.assertIsNone(counts["unreviewed"])
        self.assertTrue(any("缺少编号" in m for m in counts["missing"]),
                        counts["missing"])

    def test_record_counts_trimmed_duplicate_ids(self):
        # 首尾空格不应把同一个编号变成两条独立判词。
        folder = self.put("spacedup", input="demo.bin", status="completed")
        (folder / "report.json").write_text(json.dumps({
            "stats": {"chains": 3, "kept": 2}}), encoding="utf-8")
        (folder / "verdicts.json").write_text(json.dumps({
            "items": [{"id": "V1", "status": "suspected"},
                      {"id": " V1 ", "status": "vulnerable"}]}),
            encoding="utf-8")
        counts = record_counts(folder)
        self.assertIsNone(counts["verdicts"])
        self.assertIsNone(counts["unreviewed"])
        self.assertTrue(any("重复" in m for m in counts["missing"]),
                        counts["missing"])

        # 对照组：两个真实编号仍可精确计数。
        control = self.put("tworealids", input="demo.bin", status="completed")
        (control / "report.json").write_text(json.dumps({
            "stats": {"chains": 3, "kept": 2}}), encoding="utf-8")
        (control / "verdicts.json").write_text(json.dumps({
            "items": [{"id": "V1", "status": "suspected"},
                      {"id": "V2", "status": "vulnerable"}]}),
            encoding="utf-8")
        counts = record_counts(control)
        self.assertEqual(counts["verdicts"], 2)
        self.assertEqual(counts["unreviewed"], 0)

    def test_record_counts_malformed_items_are_not_empty_list(self):
        # 缺字段、null、类型错误都不能当成合法空列表；合法空列表才是 0。
        for name, payload in (
                ("noitems", {"note": "旧格式"}),
                ("nullitems", {"items": None}),
                ("numberitems", {"items": 3}),
                ("nonobjectitems", {"items": [1]})):
            with self.subTest(name=name):
                folder = self.put(name, input="demo.bin", status="completed")
                (folder / "report.json").write_text(json.dumps({
                    "stats": {"chains": 3, "kept": 2}}), encoding="utf-8")
                (folder / "verdicts.json").write_text(json.dumps(payload),
                                                     encoding="utf-8")
                counts = record_counts(folder)
                self.assertEqual(counts["candidates"], 3)
                self.assertEqual(counts["kept"], 2)
                self.assertIsNone(counts["verdicts"])
                self.assertIsNone(counts["unreviewed"])
                text = "\n".join(record_lines(folder))
                self.assertIn("无法核对", text)
                self.assertNotIn("未复核 0", text)
                self.assertNotIn("未复核 2", text)

    def test_record_counts_valid_empty_list_is_zero(self):
        folder = self.put("emptyitems", input="demo.bin", status="completed")
        (folder / "report.json").write_text(json.dumps({
            "stats": {"chains": 3, "kept": 2}}), encoding="utf-8")
        (folder / "verdicts.json").write_text(json.dumps({"items": []}),
                                             encoding="utf-8")
        counts = record_counts(folder)
        self.assertEqual(counts["verdicts"], 0)
        self.assertEqual(counts["status"], {"vulnerable": 0, "suspected": 0,
                                            "refuted": 0, "unfinished": 0})
        self.assertEqual(counts["unreviewed"], 2)
        self.assertIn("未复核 2", "\n".join(record_lines(folder)))

    def test_record_counts_over_kept_explains_reason(self):
        folder = self.put("overkept", input="demo.bin", status="completed")
        (folder / "report.json").write_text(json.dumps({
            "stats": {"chains": 5, "kept": 2}}), encoding="utf-8")
        (folder / "verdicts.json").write_text(json.dumps({
            "items": [{"id": f"V{i}", "status": "suspected"} for i in range(3)]
        }), encoding="utf-8")
        counts = record_counts(folder)
        self.assertIsNone(counts["verdicts"])
        self.assertIsNone(counts["unreviewed"])
        self.assertTrue(any("超过保留数" in m for m in counts["missing"]),
                        counts["missing"])
        self.assertIn("超过保留数", "\n".join(record_lines(folder)))

    def test_record_lines_do_not_show_negative_phase_or_review_seconds(self):
        folder = self.put("negtiming", input="demo.bin", status="completed",
                          started_at="2026-02-01 10:00:00",
                          finished_at="2026-02-01 10:10:00")
        (folder / "report.json").write_text(json.dumps({
            "stats": {"elapsed": -3}}), encoding="utf-8")
        review_dir = folder / "reviews" / "r1"
        review_dir.mkdir(parents=True)
        (review_dir / "review.json").write_text(json.dumps({
            "review_id": "R1", "status": "submitted",
            "timings": {"total_s": -4}}), encoding="utf-8")
        text = "\n".join(record_lines(folder))
        self.assertIn("分析阶段耗时 无法核对", text)
        self.assertIn("原值为负（-3 秒）", text)
        self.assertIn("R1 无法核对", text)
        self.assertIn("原值为负（-4 秒）", text)
        self.assertNotIn("分析阶段耗时 -3", text)
        self.assertNotIn("R1 -4", text)

    def test_record_lines_incomplete_related_zero_is_not_measured(self):
        # 复现 F03 另填占位 related_events=0：记录摘要必须写未记录。
        folder = self.put(
            "placeholderzero", input="demo.bin", status="completed",
            started_at="2026-02-02 10:00:00",
            finished_at="2026-02-02 10:01:00",
            observation={"observation_ok": False,
                         "log": {"collected": True, "app_lines": 0},
                         "result": {"kind": "incomplete"},
                         "related_events": 0})
        text = "\n".join(record_lines(folder))
        self.assertIn("应用行数：未记录", text)
        self.assertIn("关联事件：未记录", text)
        self.assertNotIn("关联事件：0 条", text)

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

from desk import desktop, workspace_ui  # noqa: E402
from desk.desktop import app  # noqa: E402


class WorkspaceTests(unittest.TestCase):
    """只测界面和记录归属。无桌面的 CI 不启动图形测试。"""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name).resolve()
        for item in (patch.object(desktop, "PREFS", self.out / "preferences.json"),
                     patch.object(desktop, "KNOWN_GOOD",
                                  self.out / "preferences.known-good.json"),
                     patch.object(workspace_ui, "PREFS_FILE", self.out / "preferences.json"),
                     patch.object(workspace_ui, "KNOWN_GOOD_FILE",
                                  self.out / "preferences.known-good.json"),
                     patch.object(app, "OUT_DIR", self.out),
                     patch.object(app, "save_config",
                                  side_effect=AssertionError("写入原版配置")),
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

    def _check_models(self, valid_paths):
        valid = {str(p) for p in valid_paths}

        def check(path):
            return (str(path) in valid,
                    "目录可用" if str(path) in valid else "这个目录不存在")
        return check

    def _set_inputs(self, model="", base="", adapter=""):
        self.a.model.set(model)
        self.a.special_base.set(base)
        self.a.special_adapter.set(adapter)
        self.w.preferences()

    def _make_adapter(self, name, base, weight=b"adapter"):
        folder = self.out / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "adapter_config.json").write_text(json.dumps({
            "base_model_name_or_path": str(base)}), encoding="utf8")
        (folder / "adapter_model.safetensors").write_bytes(weight)
        return folder

    def _reopen_app(self):
        second = desktop.SimpleApp()
        self.addCleanup(second.destroy)
        second.withdraw()
        second.update()
        return second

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
        ok = {"ok": True, "errors": [], "warnings": [], "config": {}}
        with patch.object(app, "save_config", side_effect=AssertionError("写入原版配置")), \
                patch.object(desktop.prefstore, "validate_config", return_value=ok):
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

    def test_lost_selection_does_not_open_previous_report(self):
        # 目标 C 在选中后、事件处理前损坏：此次操作停止，不得刷新后打开 A。
        def lost_record(name):
            folder = self.out / name
            folder.mkdir()
            (folder / "run.json").write_text(json.dumps({
                "input": "C:/fw/lost.bin", "mode": "auto", "status": "completed",
                "run_id": name, "started_at": "2026-03-05 10:00:00"}),
                encoding="utf8")
            return folder

        def exercise(event, keysym):
            suffix = "enter" if keysym == "Return" else "double"
            lost = lost_record("lost-" + suffix)
            self.w.refresh()
            self.w.show("history")
            self.a.update()
            rows = {path: key for key, path in self.w.records.items()}
            self.w.tree.selection_set(rows[str(self.folder)])
            self.a.update()
            self.assertEqual(self.a.last_outdir, str(self.folder))
            # 选中 C 后先不跑事件回调，随后让 C 的运行清单损坏。
            self.w.tree.selection_set(rows[str(lost)])
            (lost / "run.json").write_text("[]", encoding="utf8")
            self.a._open_report = Mock()
            if keysym == "Return":
                self.w.double_click(event)
            else:
                with patch.object(self.w.tree, "identify_row", return_value="row"):
                    self.w.double_click(event)
            self.assertEqual(self.a._open_report.call_count, 0)
            self.assertEqual(self.a.last_outdir, "")
            self.assertEqual(self.w.tree.selection(), ())
            self.assertEqual(str(self.a.b_report_open["state"]), "disabled")
            self.assertIn("无法读取", self.w.current.get())
            self.assertIn("未打开其它记录", self.w.detail.get())
            # 恢复后必须明确选择 A 才能打开 A。
            self.w.refresh()
            self.a.update()
            rows = {path: key for key, path in self.w.records.items()}
            self.w.tree.selection_set(rows[str(self.folder)])
            self.a.update()
            self.assertEqual(self.a.last_outdir, str(self.folder))
            self.w.double_click(SimpleNamespace(keysym="Return"))
            self.assertEqual(self.a._open_report.call_count, 1)

        exercise(SimpleNamespace(keysym="Return"), "Return")
        exercise(SimpleNamespace(keysym="", x=1, y=1), "DoubleClick")

    def test_manual_open_damaged_archive_clears_selection_and_log(self):
        a, w = self.a, self.w
        self.select_history()
        self.assertIn("已打开记录", w.log_title.get())
        w.show_model_detail()
        a.update()
        self.assertIsNotNone(w.model_detail_window)
        bad = self.out / "bad-manual"
        bad.mkdir()
        (bad / "run.json").write_text("[]", encoding="utf8")
        with patch.object(desktop.filedialog, "askdirectory",
                          return_value=str(bad)):
            a._open_archive()
        a.update()
        self.assertIsNone(w.model_detail_window)
        self.assertEqual(a.last_outdir, "")
        self.assertEqual(w.tree.selection(), ())
        self.assertIn("无法读取", w.log_title.get())
        self.assertNotIn("已打开记录", w.log_title.get())
        self.assertNotEqual(a.status.get(), "记录已打开")
        self.assertEqual(str(a.b_report_open["state"]), "disabled")
        self.assertEqual(str(w.b_model_detail["state"]), "disabled")
        # 未重新选择前，回车不得打开上一份 A。
        a._open_report = Mock()
        w.double_click(SimpleNamespace(keysym="Return"))
        self.assertEqual(a._open_report.call_count, 0)
        # 明确选择 A 后才允许打开 A。
        rows = {path: key for key, path in w.records.items()}
        w.tree.selection_set(rows[str(self.folder)])
        a.update()
        self.assertEqual(a.last_outdir, str(self.folder))
        w.double_click(SimpleNamespace(keysym="Return"))
        self.assertEqual(a._open_report.call_count, 1)

    def test_cancel_open_archive_keeps_selection(self):
        # 取消目录选择不是“选到坏目录”，原有选择和标题必须保留。
        a, w = self.a, self.w
        self.select_history()
        before = (a.last_outdir, w.log_title.get(), a.status.get(),
                  w.tree.selection())
        with patch.object(desktop.filedialog, "askdirectory", return_value=""):
            a._open_archive()
        a.update()
        self.assertEqual(before, (a.last_outdir, w.log_title.get(),
                                  a.status.get(), w.tree.selection()))

    def test_model_detail_expands_and_clears_on_switch(self):
        a, w = self.a, self.w
        self.assertEqual(str(w.b_model_detail["state"]), "disabled")
        own = self.out / "model-a"
        own.mkdir()
        (own / "run.json").write_text(json.dumps({
            "input": "C:/fw/model-a.bin", "mode": "auto", "status": "completed",
            "run_id": "model-a", "started_at": "2026-03-01 10:00:00",
            "llm": {"configured": "Demo-7B", "loaded": "Demo-1.5B"}}),
            encoding="utf8")
        other = self.out / "model-b"
        other.mkdir()
        (other / "run.json").write_text(json.dumps({
            "input": "C:/fw/model-b.bin", "mode": "auto", "status": "completed",
            "run_id": "model-b", "started_at": "2026-03-02 10:00:00"}),
            encoding="utf8")
        w.refresh()
        w.show("history")
        a.update()
        rows = {path: key for key, path in w.records.items()}
        w.tree.selection_set(rows[str(own)])
        a.update()
        self.assertEqual(str(w.b_model_detail["state"]), "normal")
        self.assertIn("历史记录", w.detail.get())
        self.assertIn("当前专项设置（本机）", a.special_hint.cget("text"))
        w.show_model_detail()
        a.update()
        self.assertIsNotNone(w.model_detail_window)
        self.assertEqual(w.model_detail_for, str(own))
        text = w.model_detail_body.get("1.0", "end")
        self.assertIn("Demo-7B", text)
        self.assertIn("Demo-1.5B", text)
        self.assertIn("配置基座：Demo-7B", text)
        self.assertIn("实际基座：Demo-1.5B", text)
        self.assertIn("差异原因：未记录", text)
        self.assertIn("数据来源：历史记录", text)
        rows = {path: key for key, path in w.records.items()}
        # 切到无模型记录：旧详情窗口必须关闭，重新展开不能带上一条。
        w.tree.selection_set(rows[str(other)])
        a.update()
        self.assertIsNone(w.model_detail_window)
        self.assertEqual(str(w.b_model_detail["state"]), "normal")
        w.show_model_detail()
        a.update()
        text = w.model_detail_body.get("1.0", "end")
        self.assertIn("实际基座：未记录", text)
        self.assertNotIn("Demo-1.5B", text)
        self.assertNotIn("Demo-7B", text)
        w._close_window(w.model_detail_window)
        self.assertIsNone(w.model_detail_window)

    def test_same_path_direct_reopen_syncs_record_and_run_id(self):
        a, w = self.a, self.w
        folder = self.out / "same-direct"
        folder.mkdir()
        run_path = folder / "run.json"
        base = {"input": "C:/fw/same-direct.bin", "mode": "auto",
                "status": "completed", "run_id": "run-A",
                "started_at": "2026-03-06 10:00:00"}
        run_path.write_text(json.dumps({**base, "llm": {
            "configured": "First-7B", "loaded": "First-7B"}}), encoding="utf8")
        w.refresh()
        w.show("history")
        a.update()
        rows = {path: key for key, path in w.records.items()}
        w.tree.selection_set(rows[str(folder)])
        a.update()
        self.assertEqual(a.last_run_id, "run-A")
        w.show_model_detail()
        a.update()
        self.assertIn("First-7B", w.model_detail_body.get("1.0", "end"))

        # 同一目录 A 换成 B，不点刷新，直接重新展开：所选行、主面板、详情、编号都应是 B。
        # 旧详情保持打开时再次按展开也在本步覆盖。
        run_path.write_text(json.dumps({
            **base, "run_id": "run-B", "llm": {
                "configured": "Second-1.5B", "loaded": "Second-1.5B"}}),
            encoding="utf8")
        w.show_model_detail()
        a.update()
        self.assertIsNotNone(w.model_detail_window)
        text = w.model_detail_body.get("1.0", "end")
        self.assertIn("Second-1.5B", text)
        self.assertNotIn("First-7B", text)
        self.assertEqual(a.last_run_id, "run-B")
        selected = w.tree.selection()
        self.assertEqual(len(selected), 1)
        self.assertEqual(w.records[selected[0]], str(folder))
        values = w.tree.item(selected[0], "values")
        self.assertEqual(values[4], "1.5B")
        self.assertIn("1.5B", w.detail.get())
        w._close_window(w.model_detail_window)
        a.update()

        # 同目录损坏，不点刷新，直接展开：关闭旧窗、撤下摘要、清空编号并禁用入口。
        run_path.write_text("[]", encoding="utf8")
        w.show_model_detail()
        a.update()
        self.assertIsNone(w.model_detail_window)
        self.assertEqual(a.last_run_id, "")
        self.assertEqual(w.tree.selection(), ())
        self.assertEqual(w.summary.get(), "")
        self.assertIn("没有可读的运行摘要", w.detail.get())
        self.assertEqual(str(w.b_model_detail["state"]), "disabled")
        self.assertIn("无法读取", a.status.get())

    def test_same_path_refresh_closes_old_model_detail(self):
        a, w = self.a, self.w
        folder = self.out / "same-record"
        folder.mkdir()
        run_path = folder / "run.json"
        base = {"input": "C:/fw/same.bin", "mode": "auto", "status": "completed",
                "run_id": "same-1", "started_at": "2026-03-03 10:00:00"}
        run_path.write_text(json.dumps({**base, "llm": {
            "configured": "First-7B", "loaded": "First-7B"}}), encoding="utf8")
        w.refresh()
        w.show("history")
        a.update()
        rows = {path: key for key, path in w.records.items()}
        w.tree.selection_set(rows[str(folder)])
        a.update()
        w.show_model_detail()
        a.update()
        self.assertIn("First-7B", w.model_detail_body.get("1.0", "end"))

        # 同一目录换成另一条记录：刷新后旧窗必须关闭，重开只能看到新值。
        run_path.write_text(json.dumps({
            **base, "run_id": "same-2", "llm": {
                "configured": "Second-1.5B", "loaded": "Second-1.5B"}}),
            encoding="utf8")
        w.refresh()
        a.update()
        self.assertIsNone(w.model_detail_window)
        self.assertEqual(a.last_run_id, "same-2")
        self.assertIn("1.5B", w.detail.get())
        self.assertEqual(w.tree.item(w.tree.selection()[0], "values")[4], "1.5B")
        w.show_model_detail()
        a.update()
        text = w.model_detail_body.get("1.0", "end")
        self.assertIn("Second-1.5B", text)
        self.assertNotIn("First-7B", text)

        # 同一目录内容损坏：刷新后旧窗关闭；重开失败也不能留下旧正文。
        run_path.write_text("[]", encoding="utf8")
        w.refresh()
        a.update()
        self.assertIsNone(w.model_detail_window)
        self.assertEqual(a.last_run_id, "")
        self.assertEqual(w.tree.selection(), ())
        self.assertEqual(w.summary.get(), "")
        self.assertEqual(str(w.b_model_detail["state"]), "disabled")
        w.show_model_detail()
        a.update()
        self.assertIsNone(w.model_detail_window)
        self.assertIn("无法读取", a.status.get())

    def test_same_path_replacement_does_not_keep_recovery_context(self):
        a, w = self.a, self.w

        def write(folder, llm, run_id="run-A", recover=False):
            data = {"input": "test.img", "mode": "report", "status": "completed",
                    "started_at": "2026-12-01 15:00:00",
                    "llm": {"configured": llm, "loaded": llm}}
            if run_id is not None:
                data["run_id"] = run_id
            if recover:
                (folder / "a").mkdir(exist_ok=True)
                data["unpack"] = {"ok": False,
                                  "candidates": [{"id": 1, "file_count": 1, "relpath": "a"}]}
            (folder / "run.json").write_text(json.dumps(data), encoding="utf8")

        def pick(folder):
            w.refresh()
            w.show("history")
            a.update()
            rows = {path: key for key, path in w.records.items()}
            w.tree.selection_set(rows[str(folder)])
            a.update()

        # 1. A 有恢复信息，换成无编号、无恢复信息的 B，直接展开。
        direct = self.out / "recover-direct"
        direct.mkdir()
        write(direct, "First-7B", recover=True)
        pick(direct)
        self.assertEqual(a.last_run_id, "run-A")
        self.assertIsNotNone(a.recover_context)
        self.assertEqual(str(a.b_recover["state"]), "normal")
        w.show_model_detail()
        a.update()
        w._close_window(w.model_detail_window)
        write(direct, "Second-1.5B", run_id=None)
        w.show_model_detail()
        a.update()
        text = w.model_detail_body.get("1.0", "end")
        self.assertIn("Second-1.5B", text)
        self.assertEqual(a.last_run_id, "")
        self.assertIsNone(a.recover_context)
        self.assertEqual(str(a.b_recover["state"]), "disabled")
        self.assertEqual(str(w.b_model_detail["state"]), "normal")
        self.assertIn("1.5B", w.detail.get())
        self.assertEqual(w.tree.item(w.tree.selection()[0], "values")[4], "1.5B")
        w._close_window(w.model_detail_window)
        a.update()

        # 2. 同一场景，先刷新；刷新后、展开前也必须已清空。
        refresh = self.out / "recover-refresh"
        refresh.mkdir()
        write(refresh, "First-7B", recover=True)
        pick(refresh)
        w.show_model_detail()
        a.update()
        write(refresh, "Second-1.5B", run_id=None)
        w.refresh()
        a.update()
        self.assertIsNone(w.model_detail_window)
        self.assertEqual(a.last_run_id, "")
        self.assertIsNone(a.recover_context)
        self.assertEqual(str(a.b_recover["state"]), "disabled")
        self.assertIn("1.5B", w.detail.get())
        self.assertEqual(w.tree.item(w.tree.selection()[0], "values")[4], "1.5B")
        w.show_model_detail()
        a.update()
        self.assertIn("Second-1.5B", w.model_detail_body.get("1.0", "end"))
        self.assertEqual(a.last_run_id, "")
        self.assertIsNone(a.recover_context)
        w._close_window(w.model_detail_window)
        a.update()

        # 3. 不刷新也不展开，取消选中后再点同一行，也应重新对齐当前记录。
        reselect = self.out / "recover-reselect"
        reselect.mkdir()
        write(reselect, "First-7B", recover=True)
        pick(reselect)
        self.assertEqual(a.last_run_id, "run-A")
        write(reselect, "Second-1.5B", run_id=None)
        w.tree.selection_remove(*w.tree.selection())
        a.update()
        rows = {path: key for key, path in w.records.items()}
        w.tree.selection_set(rows[str(reselect)])
        a.update()
        self.assertEqual(a.last_run_id, "")
        self.assertIsNone(a.recover_context)
        self.assertEqual(str(a.b_recover["state"]), "disabled")
        self.assertIn("1.5B", w.detail.get())
        self.assertEqual(w.tree.item(w.tree.selection()[0], "values")[4], "1.5B")

        # 对照：A 无恢复信息时 B 缺编号清空；A 有恢复信息时 B 带 run-B 切换到 run-B。
        for name, a_recover, b_run_id, want_id in (
                ("recover-control-none", False, None, ""),
                ("recover-control-id", True, "run-B", "run-B")):
            folder = self.out / name
            folder.mkdir()
            write(folder, "First-7B", run_id="run-A", recover=a_recover)
            pick(folder)
            write(folder, "Second-1.5B", run_id=b_run_id)
            w.refresh()
            a.update()
            self.assertEqual(a.last_run_id, want_id)
            self.assertIsNone(a.recover_context)
            self.assertEqual(str(a.b_recover["state"]), "disabled")

    def test_malformed_review_does_not_block_detail_with_valid_review(self):
        a, w = self.a, self.w
        from fwmap import modelidentity
        folder = self.out / "mixed-reviews"
        folder.mkdir()
        (folder / "run.json").write_text(json.dumps({
            "input": "C:/fw/mixed.bin", "mode": "auto", "status": "completed",
            "run_id": "mixed", "started_at": "2026-03-04 10:00:00"}),
            encoding="utf8")
        base_sha = modelidentity.LEDGER["base"]["config_sha256"]
        r5_sha = modelidentity.LEDGER["r5"]["weight_sha256"]
        model = {
            "base": "C:/models/Qwen2.5-Coder-7B-Instruct",
            "adapter": "C:/models/adapter-r5",
            "base_identity": {"path": "C:/models/Qwen2.5-Coder-7B-Instruct",
                              "exists": True, "config_sha256": base_sha},
            "adapter_identity": {"path": "C:/models/adapter-r5", "exists": True,
                                 "weight_sha256": r5_sha,
                                 "base_model_name_or_path":
                                     "C:/models/Qwen2.5-Coder-7B-Instruct"},
            "base_identity_ok": True,
            "loaded_base_config_sha256": base_sha,
            "loaded_adapter_sha256": r5_sha,
        }
        for rid, status in (("good-review", "submitted"), ("bad-review", [])):
            d = folder / "reviews" / rid
            d.mkdir(parents=True)
            (d / "review.json").write_text(json.dumps({
                "review_id": rid, "created_at": "2026-03-04T10:00:00+0800",
                "status": status, "model": model,
                "final": {"claim": "采集无效"}}), encoding="utf8")
        w.refresh()
        w.show("history")
        a.update()
        rows = {path: key for key, path in w.records.items()}
        w.tree.selection_set(rows[str(folder)])
        a.update()
        w.show_model_detail()
        a.update()
        self.assertIsNotNone(w.model_detail_window)
        text = w.model_detail_body.get("1.0", "end")
        self.assertIn("good-review", text)
        self.assertIn("bad-review", text)
        self.assertIn("已确认加载", text)
        self.assertIn("无法核对（状态字段类型异常）", text)
        self.assertNotIn("无法读取模型详情", a.status.get())
        w._close_window(w.model_detail_window)

    def test_settings_show_local_preference_source_and_readonly_ledger(self):
        a, w = self.a, self.w
        self.assertIn("本机设置", w.pref_source.cget("text"))
        self.assertIn("不是历史记录", w.pref_source.cget("text"))
        self.assertIn("普通复核", w.pref_plan.cget("text"))
        self.assertIn("日志专项", w.pref_plan.cget("text"))
        self.assertIn("R5", w.pref_tasks.cget("text"))
        self.assertIn("R9", w.pref_tasks.cget("text"))
        self.assertIn("不接日志专项复核", w.pref_tasks.cget("text"))
        self.assertIn("尚无已保存", w.pref_plan.cget("text"))
        self.assertIn("本次普通复核开关：未勾选", w.pref_plan.cget("text"))
        # 已保存值只用于显示；编辑后提示未保存，且不写盘。
        prefs = self.out / "preferences.json"
        values = {key: getattr(a, key).get()
                  for key in ("model", "special_base", "special_adapter")}
        prefs.write_text(json.dumps(values), encoding="utf8")
        before = prefs.read_bytes()
        w.preferences()
        self.assertIn("三项路径与已保存值一致", w.pref_plan.cget("text"))
        a.llm.set(True)
        self.assertIn("三项路径与已保存值一致", w.pref_plan.cget("text"))
        self.assertIn("本次普通复核开关：已勾选", w.pref_plan.cget("text"))
        a.model.set(str(self.out / "demo-model"))
        self.assertIn("三项路径与已保存值不同", w.pref_plan.cget("text"))
        self.assertIn("尚未保存", w.pref_plan.cget("text"))
        self.assertEqual(before, prefs.read_bytes())
        w.show_ledger()
        a.update()
        self.assertIsNotNone(w.ledger_window)
        text = w.ledger_body.get("1.0", "end")
        self.assertIn("基座权重摘要：未登记（未核实）", text)
        self.assertIn("R5", text)
        self.assertIn("R9", text)
        self.assertIn("任务不匹配", text)
        self.assertIn("不能直接互换", text)
        self.assertIn("归档选读", text)
        w._close_window(w.ledger_window)
        self.assertIsNone(w.ledger_window)

    def test_p1_cancel_edit_restores_saved_and_keeps_switch(self):
        a, w = self.a, self.w
        model_a, model_b = self.out / "p1-a", self.out / "p1-b"
        model_a.mkdir()
        model_b.mkdir()
        prefs = self.out / "preferences.json"
        prefstore.save_preferences(prefs, {"model": str(model_a)})
        before = prefs.read_bytes()
        with patch.object(app, "looks_like_model",
                          side_effect=self._check_models([model_a, model_b])):
            self._set_inputs(str(model_a))
            self.assertIn("三项路径与已保存值一致", w.pref_plan.cget("text"))
            a.model.set(str(model_b))
            a.llm.set(True)
            w.preferences()
            self.assertIn("三项路径与已保存值不同", w.pref_plan.cget("text"))
            w.b_cancel.invoke()
            a.update()
            self.assertEqual(a.model.get(), str(model_a))
            self.assertTrue(a.llm.get())
            self.assertEqual(prefs.read_bytes(), before)
            self.assertIn("三项路径与已保存值一致", w.pref_plan.cget("text"))
            self.assertIn("本次普通复核开关：已勾选", w.pref_plan.cget("text"))
            self.assertIn("已取消编辑", a.status.get())

    def test_p2_invalid_model_and_adapter_are_rejected(self):
        a, w = self.a, self.w
        model_a, model_b = self.out / "p2-a", self.out / "p2-b"
        base, other = self.out / "p2-base", self.out / "p2-other"
        for folder in (model_a, model_b, base, other):
            folder.mkdir()
        prefs = self.out / "preferences.json"
        prefstore.save_preferences(prefs, {"model": str(model_a)})
        before = prefs.read_bytes()
        adapter_mismatch = self._make_adapter("p2-mismatch", other)
        adapter_r9 = self._make_adapter("p2-r9", base)
        with patch.object(app, "looks_like_model",
                          side_effect=self._check_models([model_a, model_b, base])):
            self._set_inputs(str(model_a))
            # 缺目录：不替换已保存 A。
            a.model.set(str(self.out / "p2-missing"))
            a.update()
            self.assertFalse(a._save_cfg())
            self.assertIn("普通复核模型", w.pref_error.cget("text"))
            self.assertIn("这个目录不存在", w.pref_error.cget("text"))
            self.assertEqual(prefs.read_bytes(), before)
            self.assertIn("三项路径与已保存值不同", w.pref_plan.cget("text"))
            # 适配器基座不匹配。
            a.model.set(str(model_a))
            a.special_base.set(str(base))
            a.special_adapter.set(str(adapter_mismatch))
            a.update()
            self.assertFalse(a._save_cfg())
            self.assertIn("不匹配", w.pref_error.cget("text"))
            self.assertEqual(prefs.read_bytes(), before)
            # R9 权重任务不匹配。
            a.special_adapter.set(str(adapter_r9))
            a.update()
            with patch.object(prefstore, "sha256_file",
                              return_value=modelidentity.LEDGER["r9"]["weight_sha256"]):
                self.assertFalse(a._save_cfg())
            self.assertIn("任务不匹配", w.pref_error.cget("text"))
            self.assertIn("R9", w.pref_error.cget("text"))
            self.assertEqual(prefs.read_bytes(), before)
        # 历史记录仍可浏览。
        self.select_history()
        self.assertIn("运行检查", w.current.get())

    def test_p3_save_failure_keeps_old_and_reopen_reads_a(self):
        a, w = self.a, self.w
        model_a, model_b = self.out / "p3-a", self.out / "p3-b"
        model_a.mkdir()
        model_b.mkdir()
        prefs = self.out / "preferences.json"
        prefstore.save_preferences(prefs, {"model": str(model_a)})
        before = prefs.read_bytes()
        with patch.object(app, "looks_like_model",
                          side_effect=self._check_models([model_a, model_b])):
            self._set_inputs(str(model_a))
            a.model.set(str(model_b))
            w.preferences()
            with patch.object(Path, "replace", side_effect=OSError("模拟替换失败")):
                ok = a._save_cfg()
            a.update()
            self.assertFalse(ok)
            self.assertIn("保存失败", w.pref_error.cget("text"))
            self.assertIn("模拟替换失败", w.pref_error.cget("text"))
            self.assertEqual(prefs.read_bytes(), before)
            self.assertEqual(list(self.out.glob("*.tmp")), [])
            self.assertIn("三项路径与已保存值不同", w.pref_plan.cget("text"))
            second = self._reopen_app()
            self.assertEqual(second.model.get(), str(model_a))
            self.assertIn("三项路径与已保存值一致",
                          second.workspace.pref_plan.cget("text"))

    def test_p4_mark_verified_save_b_and_rollback_a(self):
        a, w = self.a, self.w
        model_a, model_b = self.out / "p4-a", self.out / "p4-b"
        model_a.mkdir()
        model_b.mkdir()
        prefs = self.out / "preferences.json"
        known = self.out / "preferences.known-good.json"
        prefstore.save_preferences(prefs, {"model": str(model_a)})
        before = prefs.read_bytes()
        with patch.object(app, "looks_like_model",
                          side_effect=self._check_models([model_a, model_b])):
            self._set_inputs(str(model_a))
            self.assertIn("尚未记录", w.pref_verified.cget("text"))
            w.verify_confirm.set(True)
            w.b_mark.invoke()
            a.update()
            snapshot, state = prefstore.load_known_good(known)
            self.assertEqual(state, "")
            self.assertEqual(snapshot["config"]["model"], str(model_a))
            self.assertEqual(snapshot["basis"]["kind"], "user-confirmed")
            self.assertIn("用户确认", w.pref_verified.cget("text"))
            self.assertIn("用户勾选确认", w.pref_verified.cget("text"))
            # 保存 B 后，回退依据仍是 A，不自动把 B 当作可回退版本。
            a.model.set(str(model_b))
            self.assertTrue(a._save_cfg())
            a.update()
            self.assertEqual(prefstore.load_preferences(prefs)[0]["model"], str(model_b))
            self.assertEqual(prefstore.load_known_good(known)[0]["config"]["model"],
                             str(model_a))
            self.assertIn("当前界面与已验证配置不同", w.pref_verified.cget("text"))
            # 回退到 A，原版配置未变，重开读回 A。
            w.b_rollback.invoke()
            a.update()
            self.assertEqual(prefstore.load_preferences(prefs)[0]["model"], str(model_a))
            self.assertEqual(prefs.read_bytes(), before)
            self.assertEqual(a.model.get(), str(model_a))
            self.assertIn("已回退到已验证可用配置", a.status.get())
            self.assertIn("三项路径与已保存值一致", w.pref_plan.cget("text"))
            self.assertIn("回退依据", w.pref_verified.cget("text"))
            second = self._reopen_app()
            self.assertEqual(second.model.get(), str(model_a))

    def test_p5_no_usable_backup_keeps_current(self):
        a, w = self.a, self.w
        model_a, model_b = self.out / "p5-a", self.out / "p5-b"
        model_a.mkdir()
        model_b.mkdir()
        prefs = self.out / "preferences.json"
        known = self.out / "preferences.known-good.json"
        prefstore.save_preferences(prefs, {"model": str(model_b)})
        before = prefs.read_bytes()
        with patch.object(app, "looks_like_model",
                          side_effect=self._check_models([model_a, model_b])):
            self._set_inputs(str(model_b))
            # 1. 尚未记录 Verified 版本。
            w.b_rollback.invoke()
            a.update()
            self.assertIn("尚未记录已验证可用", w.pref_error.cget("text"))
            self.assertIn("回退依据不可用", w.pref_verified.cget("text"))
            self.assertIn("不能回退", w.pref_verified.cget("text"))
            self.assertEqual(prefs.read_bytes(), before)
            self.assertEqual(a.model.get(), str(model_b))
            # 2. 备份不可读。
            known.write_text("[", encoding="utf8")
            w.b_rollback.invoke()
            a.update()
            self.assertIn("无法读取", w.pref_error.cget("text"))
            self.assertIn("不是有效 JSON", w.pref_error.cget("text"))
            self.assertIn("回退依据不可用", w.pref_verified.cget("text"))
            self.assertEqual(prefs.read_bytes(), before)
            self.assertEqual(a.model.get(), str(model_b))
            # 3. 依据存在但目标已不可用：保留当前 B，不自动改选其他版本。
            prefstore.save_known_good(
                known, {"model": str(self.out / "gone-model")},
                basis_kind="simulated", basis_text="模拟依据：A 曾可用")
            w.b_rollback.invoke()
            a.update()
            self.assertIn("已验证配置已不可用", w.pref_error.cget("text"))
            self.assertIn("这个目录不存在", w.pref_error.cget("text"))
            self.assertIn("已有回退记录，回退时检查", w.pref_verified.cget("text"))
            self.assertNotIn("可回退", w.pref_verified.cget("text"))
            self.assertEqual(prefs.read_bytes(), before)
            self.assertEqual(a.model.get(), str(model_b))
            self.assertTrue(known.is_file())

    def test_p4_confirmation_is_bound_to_confirmed_paths(self):
        a, w = self.a, self.w
        model_a, model_b = self.out / "p4fix-a", self.out / "p4fix-b"
        model_a.mkdir()
        model_b.mkdir()
        prefs = self.out / "preferences.json"
        known = self.out / "preferences.known-good.json"
        prefstore.save_preferences(prefs, {"model": str(model_a)})
        with patch.object(app, "looks_like_model",
                          side_effect=self._check_models([model_a, model_b])):
            self._set_inputs(str(model_a))
            w.verify_confirm.set(True)
            self.assertEqual(w._confirmed_config, {
                "model": str(model_a), "special_base": "", "special_adapter": ""})
            w.b_mark.invoke()
            a.update()
            original = known.read_bytes()
            self.assertFalse(w.verify_confirm.get())

            # 只改普通模型：旧勾选立即撤销；未重新确认时 B 不能替换 A 的依据。
            w.verify_confirm.set(True)
            a.model.set(str(model_b))
            a.update()
            self.assertFalse(w.verify_confirm.get())
            self.assertEqual(known.read_bytes(), original)
            w.b_mark.invoke()
            a.update()
            self.assertEqual(known.read_bytes(), original)
            self.assertIn("请先勾选确认", w.pref_error.cget("text"))

            # 记录前再次核对确认时的三项路径；即使状态不一致也不记录。
            w.verify_confirm.set(True)
            w._confirmed_config = {"model": str(model_a), "special_base": "",
                                   "special_adapter": ""}
            w.b_mark.invoke()
            a.update()
            self.assertFalse(w.verify_confirm.get())
            self.assertEqual(known.read_bytes(), original)
            self.assertIn("当前三项路径与勾选确认时不一致", w.pref_error.cget("text"))

            # 专项基座、适配器任一实际路径改动也撤销确认。
            self._set_inputs(str(model_a))
            w.verify_confirm.set(True)
            a.special_base.set(str(self.out / "p4fix-base"))
            a.update()
            self.assertFalse(w.verify_confirm.get())
            a.special_base.set("")
            w.verify_confirm.set(True)
            a.special_adapter.set(str(self.out / "p4fix-adapter"))
            a.update()
            self.assertFalse(w.verify_confirm.get())
            a.special_adapter.set("")
            # 普通复核/主机范围开关与确认相互独立。
            w.verify_confirm.set(True)
            a.llm.set(True)
            a.host_only.set(True)
            a.update()
            self.assertTrue(w.verify_confirm.get())

            # 改到 B 并先保存，旧确认仍不适用于 B；保存后记录仍被拒绝。
            self._set_inputs(str(model_a))
            w.verify_confirm.set(True)
            a.model.set(str(model_b))
            a.update()
            self.assertFalse(w.verify_confirm.get())
            self.assertTrue(a._save_cfg())
            a.update()
            self.assertEqual(prefstore.load_preferences(prefs)[0]["model"], str(model_b))
            w.b_mark.invoke()
            a.update()
            self.assertEqual(known.read_bytes(), original)
            self.assertIn("请先勾选确认", w.pref_error.cget("text"))

            # 针对 B 重新勾选后可以正常记录，并替换旧依据。
            w.verify_confirm.set(True)
            w.b_mark.invoke()
            a.update()
            snapshot, state = prefstore.load_known_good(known)
            self.assertEqual(state, "")
            self.assertEqual(snapshot["config"]["model"], str(model_b))
            self.assertEqual(snapshot["basis"]["kind"], "user-confirmed")
            self.assertNotEqual(known.read_bytes(), original)
            self.assertEqual(prefstore.load_preferences(prefs)[0]["model"], str(model_b))

    def test_p4_mark_failure_keeps_old_evidence(self):
        a, w = self.a, self.w
        model_a, model_b = self.out / "p4fail-a", self.out / "p4fail-b"
        model_a.mkdir()
        model_b.mkdir()
        known = self.out / "preferences.known-good.json"
        ok, error = prefstore.save_known_good(
            known, {"model": str(model_a)}, basis_kind="user-confirmed",
            basis_text="原有依据 A")
        self.assertTrue(ok, error)
        before = known.read_bytes()
        with patch.object(app, "looks_like_model",
                          side_effect=self._check_models([model_a, model_b])):
            self._set_inputs(str(model_b))
            w.verify_confirm.set(True)
            with patch.object(Path, "replace", side_effect=OSError("模拟依据替换失败")):
                w.b_mark.invoke()
                a.update()
            self.assertIn("回退依据保存失败", w.pref_error.cget("text"))
            self.assertIn("模拟依据替换失败", w.pref_error.cget("text"))
            self.assertEqual(known.read_bytes(), before)
            self.assertEqual(list(self.out.glob("*.tmp")), [])
            self.assertEqual(a.model.get(), str(model_b))
            # 路径未变，确认仍有效，可直接重试；旧依据保持不变。
            self.assertTrue(w.verify_confirm.get())
            w.b_mark.invoke()
            a.update()
            self.assertEqual(prefstore.load_known_good(known)[0]["config"]["model"],
                             str(model_b))
            self.assertEqual(w.pref_error.cget("text"), "")

    def test_p5_malformed_known_good_keeps_current_and_explains(self):
        a, w = self.a, self.w
        model_a, model_b = self.out / "p5fix-a", self.out / "p5fix-b"
        model_a.mkdir()
        model_b.mkdir()
        prefs = self.out / "preferences.json"
        known = self.out / "preferences.known-good.json"
        ok, error = prefstore.save_known_good(
            known, {"model": str(model_a)}, basis_kind="user-confirmed",
            basis_text="测试：用户确认 A")
        self.assertTrue(ok, error)
        original = known.read_bytes()
        base = json.loads(original.decode("utf-8"))
        prefstore.save_preferences(prefs, {"model": str(model_b)})
        before = prefs.read_bytes()
        cases = [
            ("no-schema", lambda d: d.pop("schema"), "缺少版本"),
            ("wrong-schema", lambda d: d.update(schema=999), "版本不受支持"),
            ("no-kind", lambda d: d["basis"].pop("kind"), "依据类型异常"),
            ("unknown-kind", lambda d: d["basis"].update(kind="unknown-test"),
             "依据类型异常"),
            ("no-time", lambda d: d["basis"].pop("recorded_at"), "记录时间不完整"),
            ("empty-time", lambda d: d["basis"].update(recorded_at="  "),
             "记录时间不完整"),
            ("missing-pair",
             lambda d: (d["config"].pop("special_base"),
                        d["config"].pop("special_adapter")),
             "缺少字段：专项基座、专项适配器"),
            ("missing-model", lambda d: d["config"].pop("model"), "缺少字段：普通模型"),
            ("non-string", lambda d: d["config"].update(special_base=3),
             "不是字符串"),
            ("blank-text", lambda d: d["basis"].update(text=" "), "说明为空"),
        ]
        with patch.object(app, "looks_like_model",
                          side_effect=self._check_models([model_a, model_b])):
            self._set_inputs(str(model_b))
            for name, change, expected in cases:
                with self.subTest(variant=name):
                    payload = deepcopy(base)
                    change(payload)
                    known.write_text(json.dumps(payload, ensure_ascii=False),
                                     encoding="utf8")
                    shown = known.read_bytes()
                    w.preferences()
                    a.update()
                    self.assertIn("回退依据不可用", w.pref_verified.cget("text"))
                    self.assertIn("不能回退", w.pref_verified.cget("text"))
                    self.assertNotIn("可回退", w.pref_verified.cget("text"))
                    w.b_rollback.invoke()
                    a.update()
                    self.assertIn(expected, w.pref_error.cget("text"))
                    self.assertEqual(a.model.get(), str(model_b))
                    self.assertEqual(prefs.read_bytes(), before)
                    self.assertEqual(known.read_bytes(), shown)
                    self.assertIn("不能回退", w.pref_verified.cget("text"))

            # 拒绝后偏好文件未变，重开仍读回 B。
            second = self._reopen_app()
            self.assertEqual(second.model.get(), str(model_b))
            self.assertIn("三项路径与已保存值一致",
                          second.workspace.pref_plan.cget("text"))

            # 三项都在、专项明确留空的 A 仍能正常回退。
            known.write_bytes(original)
            w.preferences()
            w.b_rollback.invoke()
            a.update()
            self.assertEqual(a.model.get(), str(model_a))
            self.assertEqual(prefstore.load_preferences(prefs)[0]["model"], str(model_a))
            self.assertIn("用户确认", w.pref_verified.cget("text"))
            self.assertEqual(w.pref_error.cget("text"), "")

    def test_p5_rollback_hint_and_simulated_basis(self):
        a, w = self.a, self.w
        model_a, model_b = self.out / "p5hint-a", self.out / "p5hint-b"
        model_a.mkdir()
        model_b.mkdir()
        prefs = self.out / "preferences.json"
        known = self.out / "preferences.known-good.json"
        prefstore.save_preferences(prefs, {"model": str(model_b)})
        prefstore.save_known_good(known, {"model": str(model_a)},
                                  basis_kind="simulated",
                                  basis_text="模拟依据：A 曾可用")
        before = prefs.read_bytes()

        def check(path):
            folder = Path(path)
            valid = str(folder) in {str(model_a), str(model_b)} and folder.is_dir()
            return valid, "目录可用" if valid else "这个目录不存在"

        with patch.object(app, "looks_like_model", side_effect=check):
            self._set_inputs(str(model_b))
            w.preferences()
            self.assertIn("已有回退记录，回退时检查", w.pref_verified.cget("text"))
            self.assertIn("模拟依据", w.pref_verified.cget("text"))
            self.assertNotIn("可回退", w.pref_verified.cget("text"))
            # 目标目录不可用：回退拒绝，具体原因留在错误行。
            model_a.rmdir()
            w.b_rollback.invoke()
            a.update()
            self.assertIn("这个目录不存在", w.pref_error.cget("text"))
            w.preferences()
            a.update()
            self.assertIn("这个目录不存在", w.pref_error.cget("text"))
            self.assertIn("已有回退记录，回退时检查", w.pref_verified.cget("text"))
            self.assertNotIn("可回退", w.pref_verified.cget("text"))
            self.assertEqual(prefs.read_bytes(), before)
            self.assertEqual(a.model.get(), str(model_b))
            # 目标恢复后，模拟依据仍可执行回退，并标明类型。
            model_a.mkdir()
            w.b_rollback.invoke()
            a.update()
            self.assertEqual(a.model.get(), str(model_a))
            self.assertIn("模拟依据", w.pref_verified.cget("text"))
            self.assertIn("已回退到已验证可用配置", a.status.get())
            self.assertIn("模拟依据", a.status.get())

    def test_same_path_dialog_reopen_updates_list_row_both_path_forms(self):
        a, w = self.a, self.w
        for form in ("backslash", "forward"):
            with self.subTest(form=form):
                folder = self.out / ("dialog-" + form)
                folder.mkdir()
                run_path = folder / "run.json"
                base = {"input": "dialog.bin", "mode": "auto", "status": "completed",
                        "started_at": "2026-12-14 10:00:00"}
                run_path.write_text(json.dumps({**base, "run_id": "run-A", "llm": {
                    "configured": "First-7B", "loaded": "First-7B"}}),
                    encoding="utf8")
                w.refresh()
                w.show("history")
                a.update()
                rows = {path: key for key, path in w.records.items()}
                w.tree.selection_set(rows[str(folder)])
                a.update()
                self.assertEqual(w.tree.item(w.tree.selection()[0], "values")[4], "7B")
                run_path.write_text(json.dumps({**base, "run_id": "run-B", "llm": {
                    "configured": "Second-1.5B", "loaded": "Second-1.5B"}}),
                    encoding="utf8")
                returned = str(folder)
                if form == "forward":
                    returned = returned.replace("\\", "/")
                with patch.object(desktop.filedialog, "askdirectory", return_value=returned):
                    a._open_archive()
                a.update()
                self.assertEqual(w.tree.item(w.tree.selection()[0], "values")[4], "1.5B")
                self.assertIn("1.5B", w.detail.get())
                self.assertEqual(a.last_run_id, "run-B")
                self.assertIsNone(a.recover_context)
                self.assertEqual(str(a.b_recover["state"]), "disabled")
                self.assertIsNone(w.model_detail_window)

    def test_observation_stage_requires_explicit_success(self):
        # 同一组上下文分别重放：无适用、未完成、明确完成。
        def run_case(message, prelude=()):
            self.w.start_stages("auto")
            self.w.running = True
            self.w.on_log("正在解包…\n")
            self.w.on_log("[+] 诊断页：unpack.json\n")
            self.w.on_log("四层分析（扫描 → 端点 → 数据流 → 查重）…\n")
            self.w.on_log("[+] 组件清单：2 个\n")
            self.assertEqual(self.w.stage_labels["vm"].cget("text"), "进行中")
            for line in prelude:
                self.w.on_log(line)
            self.w.on_log(message)
            self.w.on_log("[+] 本次首页：体检报告.html\n")
            summary = self.w.finish_stages(0)
            self.w.running = False
            return summary

        # CLI 顺序里 BusyBox 校验成功在前，随后才是“没有适用观察”；
        # 后一条不能把整项改成完成。
        for prelude in ((), ("[+] BusyBox echo 校验通过\n",)):
            with self.subTest(prelude=prelude):
                summary = run_case(
                    "[i] 运行观察：没有适用于这份固件的观察\n", prelude)
                self.assertIn("运行观察 已跳过", summary)
                self.assertNotIn("运行观察 完成", summary)
                self.assertEqual(self.w.failure.get(), "")

        summary = run_case("[i] 运行观察：未完成\n")
        self.assertIn("运行观察 未完成", summary)
        self.assertNotIn("运行观察 完成", summary)
        self.assertIn("部分阶段未完成", self.w.failure.get())

        summary = run_case("[+] 运行观察：BusyBox echo 校验通过\n")
        self.assertIn("运行观察 完成", summary)
        self.assertEqual(self.w.failure.get(), "")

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
