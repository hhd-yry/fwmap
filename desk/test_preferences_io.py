"""简洁版偏好读写测试。只用临时目录，不加载模型或启动任务。"""
import errno
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from desk import desktop, prefstore, test_workspace


def paths(model=""):
    return dict(model=model, special_base="", special_adapter="")


class LocalFilesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pref = self.root / "preferences.json"
        self.good = self.root / "preferences.known-good.json"

    def test_partial_or_invalid_paths_are_never_filled_in(self):
        for data in ({}, {"model": "only"}, paths(["x"]), paths(4), paths(None),
                     paths("a\x00b"), paths("\ud800"), dict(paths(), special_adapter=False)):
            with self.subTest(data=data):
                self.pref.write_text(json.dumps(data), encoding="utf8")
                self.assertEqual(prefstore.load_preferences(self.pref), (None, "invalid"))
        self.pref.write_text(json.dumps(paths()), encoding="utf-8-sig")
        self.assertEqual(prefstore.load_preferences(self.pref), (paths(), ""))

    def test_repeated_key_and_deep_nesting_do_not_become_saved_values(self):
        for body in ('{"model":"one","model":"two","special_base":"","special_adapter":""}',
                     "[" * 2000 + "]" * 2000):
            self.pref.write_text(body, encoding="utf8")
            self.assertIsNone(prefstore.load_preferences(self.pref)[0])

    def test_directory_is_not_a_missing_file(self):
        self.pref.mkdir()
        self.good.mkdir()
        self.assertEqual(prefstore.load_preferences(self.pref)[1], "invalid")
        self.assertIn("目录", prefstore.load_known_good_detailed(self.good)[2])

    def test_read_denied_is_not_bad_json(self):
        self.good.write_text("{}", encoding="utf8")
        with patch.object(Path, "open", side_effect=PermissionError(errno.EACCES, "denied")):
            _, state, reason = prefstore.load_known_good_detailed(self.good)
        self.assertEqual(state, "unreadable")
        self.assertIn("权限", reason)
        self.assertNotIn("JSON", reason)

    def test_oversize_settings_do_not_replace_readable_data(self):
        self.assertTrue(prefstore.save_preferences(self.pref, paths("A"))[0])
        original = self.pref.read_bytes()
        huge = "p" * (1024 * 1024)
        self.assertFalse(prefstore.save_preferences(self.pref, paths(huge))[0])
        self.assertEqual(original, self.pref.read_bytes())
        self.good.write_text(json.dumps({"extra": huge}), encoding="utf8")
        self.assertIn("过大", prefstore.load_known_good_detailed(self.good)[2])

    def test_save_does_not_overwrite_an_interrupted_temp(self):
        old = self.root / f"{self.pref.name}.{os.getpid()}.tmp"
        old.write_bytes(b"left by interrupted save")
        with patch.object(os, "fsync", side_effect=OSError("sync failed")):
            self.assertFalse(prefstore.save_preferences(self.pref, paths("B"))[0])
        self.assertEqual(old.read_bytes(), b"left by interrupted save")
        self.assertEqual(list(self.root.iterdir()), [old])
        self.assertTrue(prefstore.save_preferences(self.pref, paths("C"))[0])
        self.assertEqual(prefstore.load_preferences(self.pref)[0], paths("C"))
        self.assertEqual(old.read_bytes(), b"left by interrupted save")

    def test_exclusive_create_never_truncates_existing_temp(self):
        existing = self.root / (self.pref.name + ".fixed.tmp")
        existing.write_bytes(b"other writer")
        with patch.object(prefstore.uuid, "uuid4") as token:
            token.return_value.hex = "fixed"
            self.assertFalse(prefstore.save_preferences(self.pref, paths("B"))[0])
        self.assertFalse(self.pref.exists())
        self.assertEqual(existing.read_bytes(), b"other writer")

    def test_unsaved_backup_fsync_failure_leaves_previous_pair(self):
        self.assertTrue(prefstore.save_preferences(self.pref, paths("B"))[0])
        self.assertTrue(prefstore.save_known_good(self.good, paths("A"), basis_text="A")[0])
        original = {p: p.read_bytes() for p in self.root.iterdir()}
        with patch.object(os, "fsync", side_effect=OSError(errno.ENOSPC, "no space")):
            ok, why = prefstore.save_known_good(self.good, paths("C"), basis_text="C")
        self.assertFalse(ok)
        self.assertIn("空间", why)
        self.assertEqual(original, {p: p.read_bytes() for p in self.root.iterdir()})

    def test_bad_text_never_reaches_widgets_or_replaces_backup(self):
        self.assertTrue(prefstore.save_known_good(self.good, paths("A"), basis_text="A")[0])
        before = self.good.read_bytes()
        self.assertFalse(prefstore.save_known_good(self.good, paths("B"), basis_text="\ud800")[0])
        self.assertEqual(before, self.good.read_bytes())
        payload = json.loads(before)
        payload["basis"]["text"] = "\ud800"
        self.good.write_text(json.dumps(payload), encoding="utf8")
        self.assertIsNone(prefstore.load_known_good(self.good)[0])


class PreferencesWindowTests(unittest.TestCase):
    def setUp(self):
        self.env = test_workspace.WorkspaceTests()
        self.addCleanup(self.env.doCleanups)
        self.env.setUp()
        self.a, self.w = self.env.a, self.env.w
        self.addCleanup(self.assertEqual, self.env.errors, [])
        self.pref, self.good = desktop.PREFS, desktop.KNOWN_GOOD
        self.A, self.B = (str(self.env.out / x) for x in ("A", "B"))
        for name in (self.A, self.B):
            Path(name).mkdir()
        self.enterContext(patch.object(desktop.app, "looks_like_model",
                                       side_effect=self.env._check_models([self.A, self.B])))
        self.assertTrue(prefstore.save_preferences(self.pref, paths(self.A))[0])
        self.env._set_inputs(self.A)

    def test_browse_then_cancel_does_not_save(self):
        before = self.pref.read_bytes()
        self.a.llm.set(True)
        for field, method in zip(prefstore.CONFIG_KEYS, (self.a._choose_model,
                                                       self.a._choose_special_base,
                                                       self.a._choose_special_adapter)):
            with self.subTest(field=field):
                with patch.object(desktop.filedialog, "askdirectory", return_value=self.B), \
                        patch.object(self.a, "_validate_model", return_value=True), \
                        patch.object(self.a, "_save_cfg", wraps=self.a._save_cfg) as save:
                    method()
                    self.assertEqual(getattr(self.a, field).get(), self.B)
                    save.assert_not_called()
                self.w.cancel_edit()
                self.assertEqual(self.a._current_prefs(), paths(self.A))
                self.assertTrue(self.a.llm.get())
                self.assertEqual(self.pref.read_bytes(), before)

    def test_actual_picker_buttons_clear_confirmation_without_saving(self):
        from tkinter import ttk
        buttons = [b for b in self.w.inputs if isinstance(b, ttk.Button)
                   and b.cget("text") == "选择…" and str(b).startswith(str(self.w.pages["settings"]))]
        self.assertEqual(len(buttons), 3)
        self.w.show("settings")
        before = self.pref.read_bytes()
        with patch.object(desktop.filedialog, "askdirectory", return_value=self.B):
            for field, button in zip(prefstore.CONFIG_KEYS, buttons):
                self.w.verify_confirm.set(True)
                button.invoke()
                self.assertFalse(self.w.verify_confirm.get())
                self.assertEqual(getattr(self.a, field).get(), self.B)
                self.assertIn("尚未保存", self.w.pref_plan.cget("text"))
                self.w.b_cancel.invoke()
                self.assertEqual(self.a._current_prefs(), paths(self.A))
                self.assertEqual(self.pref.read_bytes(), before)

    def test_browse_cancel_and_explicit_save(self):
        with patch.object(desktop.filedialog, "askdirectory", side_effect=["", self.B]), \
                patch.object(self.a, "_validate_model", return_value=True):
            self.a._choose_model()
            self.assertEqual(self.a.model.get(), self.A)
            self.a._choose_model()
        self.assertEqual(prefstore.load_preferences(self.pref)[0], paths(self.A))
        self.w.b_save.invoke()
        self.assertEqual(self.env._reopen_app().model.get(), self.B)

    def test_bom_reopen_matches_cancel(self):
        self.pref.write_text(json.dumps(paths(self.B)), encoding="utf-8-sig")
        other = self.env._reopen_app()
        self.assertEqual(other._current_prefs(), paths(self.B))
        other.model.set(self.A)
        other.workspace.cancel_edit()
        self.assertEqual(other._current_prefs(), paths(self.B))

    def test_damaged_preferences_keep_last_in_memory_until_explicit_rollback(self):
        self.assertTrue(prefstore.save_known_good(self.good, paths(self.A), basis_text="sample")[0])
        original = self.good.read_bytes()
        self.env._set_inputs(self.B)
        self.assertTrue(self.a._save_cfg())
        self.pref.write_text('{"model": 7}', encoding="utf8")
        broken = self.pref.read_bytes()
        self.w.cancel_edit()
        self.assertEqual(self.a._current_prefs(), paths(self.B))
        self.assertIn("内存", self.a.status.get())
        self.assertEqual(self.pref.read_bytes(), broken)
        self.w.b_rollback.invoke()
        self.assertEqual(self.a._current_prefs(), paths(self.A))
        self.assertEqual(self.env._reopen_app().model.get(), self.A)
        self.assertEqual(self.good.read_bytes(), original)

    def test_no_partial_startup_and_no_automatic_backup(self):
        self.pref.write_text(json.dumps({"model": self.B}), encoding="utf8")
        self.assertTrue(prefstore.save_known_good(self.good, paths(self.A), basis_text="sample")[0])
        before = self.pref.read_bytes(), self.good.read_bytes()
        other = self.env._reopen_app()
        self.assertEqual(other._current_prefs(), paths())
        self.assertIn("缺少字段", other.workspace.pref_plan.cget("text"))
        self.assertEqual(before, (self.pref.read_bytes(), self.good.read_bytes()))

    def test_rollback_rechecks_backup_changed_during_edit(self):
        self.assertTrue(prefstore.save_known_good(self.good, paths(self.A), basis_text="valid")[0])
        self.w.show("settings")
        self.assertIn("已有回退记录", self.w.pref_verified.cget("text"))
        self.a.model.set(self.B)
        before = self.pref.read_bytes()
        self.good.write_bytes(b"{")
        self.w.b_rollback.invoke()
        self.assertEqual(self.a._current_prefs(), paths(self.B))
        self.assertEqual(before, self.pref.read_bytes())
        self.assertIn("不能回退", self.w.pref_verified.cget("text"))

    def test_readonly_folder_errors_leave_disk_and_form_alone(self):
        self.assertTrue(prefstore.save_known_good(self.good, paths(self.A), basis_text="sample")[0])
        before = self.pref.read_bytes(), self.good.read_bytes()
        self.env._set_inputs(self.B)
        with patch("builtins.open", side_effect=PermissionError(errno.EACCES, "denied")):
            self.assertFalse(self.a._save_cfg())
            self.assertIn("只读", self.a.status.get())
            self.w.verify_confirm.set(True)
            self.w.b_mark.invoke()
            self.assertIn("只读", self.a.status.get())
            self.w.b_rollback.invoke()
            self.assertIn("只读", self.a.status.get())
        self.assertEqual(self.a._current_prefs(), paths(self.B))
        self.assertEqual(before, (self.pref.read_bytes(), self.good.read_bytes()))
        self.assertFalse(list(self.pref.parent.glob("*.tmp")))

    @unittest.skipUnless(os.name == "nt", "Windows 只读文件属性")
    def test_windows_readonly_target_recovers_after_retry(self):
        self.assertTrue(prefstore.save_known_good(self.good, paths(self.B), basis_text="sample")[0])
        before = self.pref.read_bytes(), self.good.read_bytes()
        self.pref.chmod(stat.S_IREAD)
        try:
            self.w.b_rollback.invoke()
            self.assertIn("只读", self.w.pref_error.cget("text"))
            self.assertEqual(self.a._current_prefs(), paths(self.A))
            self.assertEqual(before, (self.pref.read_bytes(), self.good.read_bytes()))
            self.assertFalse(list(self.pref.parent.glob("*.tmp")))
        finally:
            self.pref.chmod(stat.S_IWRITE | stat.S_IREAD)
        self.w.b_rollback.invoke()
        self.assertEqual(self.env._reopen_app().model.get(), self.B)
        self.assertEqual(self.w.pref_error.cget("text"), "")

    def test_editing_does_not_reread_local_settings_for_every_key(self):
        self.w.show("settings")
        original = Path.open
        reads = []

        def count(path, *args, **kwargs):
            if path in (self.pref, self.good):
                reads.append(path)
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", count):
            for i in range(12):
                self.a.model.set("typing-" + str(i))
                self.a.special_base.set("typing-" + str(i))
            self.assertEqual(reads, [])
            self.w.show("settings")
            self.assertIn(self.pref, reads)
