"""简洁版两窗口配置与目录提示。只用临时目录、隐藏窗口和占位检查函数。"""
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from desk import desktop, prefstore, test_workspace


class SettingsWindows(unittest.TestCase):
    def setUp(self):
        fixture = self.env = test_workspace.WorkspaceTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.A, self.B, self.C, self.D = (str(fixture.out / name) for name in "ABCD")
        for name in (self.A, self.B, self.C, self.D):
            Path(name).mkdir()
        self.enterContext(patch.object(desktop.app, "looks_like_model",
                                       side_effect=fixture._check_models(
                                           [self.A, self.B, self.C, self.D])))
        self.pref, self.good = desktop.PREFS, desktop.KNOWN_GOOD
        self.assertTrue(prefstore.save_preferences(self.pref, {"model": self.A})[0])
        self.assertTrue(prefstore.save_known_good(self.good, {"model": self.B}, basis_text="B")[0])
        self.left = fixture.a
        self.left.workspace.cancel_edit()
        self.right = fixture._reopen_app()
        self.right.report_callback_exception = fixture.unexpected
        self.addCleanup(self.assertEqual, fixture.errors, [])

    def disk(self):
        return (prefstore.load_preferences(self.pref)[0]["model"],
                prefstore.load_known_good(self.good)[0]["config"]["model"])

    def save_other(self):
        self.right.model.set(self.D)
        self.right.workspace.b_save.invoke()
        self.assertEqual(self.disk(), (self.D, self.B))

    def mark_other(self):
        self.right.model.set(self.D)
        self.right.workspace.verify_confirm.set(True)
        self.right.workspace.b_mark.invoke()
        self.assertEqual(self.disk(), (self.A, self.D))

    def test_stale_save_keeps_input_until_cancel_then_retry(self):
        self.left.model.set(self.C)
        self.save_other()
        for _ in range(2):
            self.left.workspace.b_save.invoke()
            self.assertEqual(self.disk(), (self.D, self.B))
            self.assertEqual(self.left.model.get(), self.C)
            self.assertIn("取消编辑", self.left.status.get())
        self.left.workspace.b_cancel.invoke()
        self.assertEqual(self.left.model.get(), self.D)
        self.left.model.set(self.C)
        self.left.workspace.b_save.invoke()
        self.assertEqual(self.disk(), (self.C, self.B))

    def test_tab_switch_does_not_authorize_stale_write(self):
        self.left.model.set(self.C)
        self.save_other()
        self.left.workspace.show("new")
        self.left.workspace.show("settings")
        self.left.workspace.b_save.invoke()
        self.assertEqual(self.disk(), (self.D, self.B))
        self.assertEqual(self.left.model.get(), self.C)

    def test_same_preference_refresh_updates_in_memory_fallback(self):
        self.left.model.set(self.D)
        self.save_other()
        with patch.object(Path, "replace", side_effect=AssertionError("重复写入")):
            self.assertTrue(self.left._save_cfg())
        self.assertIn("未重复写入", self.left.status.get())
        self.pref.write_bytes(b"{")
        self.left.workspace.b_cancel.invoke()
        self.assertEqual(self.left.model.get(), self.D)

    def test_identical_leaf_names_can_be_distinguished_without_rollback(self):
        w = self.left.workspace
        first = str(Path(self.C) / "same")
        second = str(Path(self.D) / "same")
        before = self.pref.read_bytes()
        with patch.object(prefstore.time, "strftime", return_value="2026-12-17T10:00:00"):
            for folder in (first, second):
                self.assertTrue(prefstore.save_known_good(
                    self.good, {"model": folder}, basis_text="sample")[0])
                w.b_backup_paths.invoke()
                self.assertEqual(str(w.backup_body.cget("state")), "disabled")
                self.assertIn(folder, w.backup_body.get("1.0", "end"))
                if folder == second:
                    self.assertNotIn(first, w.backup_body.get("1.0", "end"))
        self.good.write_bytes(b"{}")
        w.show("settings")
        self.assertIsNone(w.backup_window)
        self.assertEqual(self.pref.read_bytes(), before)
        self.assertEqual(self.left.model.get(), self.A)

    def test_changed_after_startup_before_edit(self):
        self.save_other()
        self.left.workspace.show("settings")
        self.left.model.set(self.C)
        self.assertFalse(self.left._save_cfg())
        self.assertEqual(self.disk(), (self.D, self.B))

    def test_mark_requires_new_confirmation_after_backup_change(self):
        self.left.model.set(self.C)
        w = self.left.workspace
        w.verify_confirm.set(True)
        self.mark_other()
        w.show("settings")
        w.b_mark.invoke()
        self.assertEqual(self.disk(), (self.A, self.D))
        self.assertFalse(w.verify_confirm.get())
        self.assertIn("勾选", self.left.status.get())
        w.verify_confirm.set(True)
        w.b_mark.invoke()
        self.assertEqual(self.disk(), (self.A, self.C))

    def test_new_preference_blocks_stale_rollback(self):
        self.save_other()
        self.left.workspace.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.D, self.B))
        self.assertEqual(self.left.model.get(), self.A)
        self.left.workspace.b_cancel.invoke()
        self.left.workspace.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.B, self.B))

    def test_bom_replacement_and_repeated_rollback_require_review(self):
        self.mark_other()
        self.good.write_bytes(b"\xef\xbb\xbf" + self.good.read_bytes())
        w = self.left.workspace
        self.left.model.set(self.C)
        before = self.pref.read_bytes(), self.good.read_bytes()
        for _ in range(2):
            w.b_rollback.invoke()
            self.assertEqual((self.pref.read_bytes(), self.good.read_bytes()), before)
            self.assertEqual(self.left.model.get(), self.C)
            self.assertIn("核对", self.left.status.get())
        w.b_backup_paths.invoke()
        self.assertIn(self.D, w.backup_body.get("1.0", "end"))
        w.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.D, self.D))

    def test_matching_leaf_needs_full_paths_even_after_tab_switch(self):
        w = self.left.workspace
        one, two = (str(Path(folder) / "same") for folder in (self.B, self.D))
        with patch.object(desktop.app, "looks_like_model", self.env._check_models([one, two])):
            for path in (one, two):
                self.assertTrue(prefstore.save_known_good(
                    self.good, {"model": path}, basis_text="sample")[0])
                w.show("settings")
            for _ in range(2):
                w.b_rollback.invoke()
                self.assertEqual(self.disk(), (self.A, two))
                self.assertIn("核对回退路径", self.left.status.get())
                w.show("new")
                w.show("settings")
            w.b_backup_paths.invoke()
            self.assertIn(two, w.backup_body.get("1.0", "end"))
            w.b_rollback.invoke()
            self.assertEqual(self.disk(), (two, two))

    def test_own_new_confirmation_replaces_conflict(self):
        self.mark_other()
        w = self.left.workspace
        w.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.A, self.D))
        self.left.model.set(self.C)
        w.verify_confirm.set(True)
        w.b_mark.invoke()
        self.assertEqual(self.disk(), (self.A, self.C))
        self.left.model.set(self.A)
        w.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.C, self.C))

    def test_replaced_backup_offline_then_available_still_needs_review(self):
        w = self.left.workspace
        self.mark_other()
        with patch.object(desktop.app, "looks_like_model", return_value=(False, "离线")):
            w.b_rollback.invoke()
            self.assertEqual(self.disk(), (self.A, self.D))
        w.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.A, self.D))
        self.assertIn("核对", self.left.status.get())
        w.b_backup_paths.invoke()
        w.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.D, self.D))

    def test_matching_leaf_across_bad_read_cannot_bypass_review(self):
        w = self.left.workspace
        first, last = (str(Path(d) / "same") for d in (self.B, self.D))
        for path in (first, None, last):
            if path:
                self.assertTrue(prefstore.save_known_good(
                    self.good, {"model": path}, basis_text="sample")[0])
            else:
                self.good.write_bytes(b"{")
            w.show("settings")
        with patch.object(desktop.app, "looks_like_model", self.env._check_models([last])):
            w.b_rollback.invoke()
            self.assertEqual(self.disk(), (self.A, last))
            w.b_backup_paths.invoke()
            w.b_rollback.invoke()
            self.assertEqual(self.disk(), (last, last))

    def test_same_backup_retry_after_offline_is_not_blocked(self):
        w = self.left.workspace
        with patch.object(desktop.app, "looks_like_model", return_value=(False, "离线")):
            w.b_rollback.invoke()
            self.assertEqual(self.disk(), (self.A, self.B))
        w.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.B, self.B))

    def test_backup_replaced_during_flush_never_applies_old_config(self):
        other = self.good.with_name("other.json")
        self.assertTrue(prefstore.save_known_good(other, {"model": self.D}, basis_text="D")[0])
        real_flush = os.fsync

        def replace_after_flush(fd):
            real_flush(fd)
            other.replace(self.good)

        with patch.object(os, "fsync", side_effect=replace_after_flush):
            self.left.workspace.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.A, self.D))
        self.assertEqual(self.left.model.get(), self.A)
        self.assertIn("核对", self.left.status.get())
        self.assertFalse(list(self.pref.parent.glob("*.tmp")))

    def test_refresh_clears_both_old_basis_warnings_without_writing(self):
        w = self.left.workspace
        self.mark_other()
        w.b_rollback.invoke()
        self.assertEqual(w.pref_error.cget("text"), prefstore.BASIS_CHANGED)
        self.assertEqual(self.left.status.get(), prefstore.BASIS_CHANGED)
        w.tabs["settings"].invoke()
        self.assertEqual(w.pref_error.cget("text"), "")
        self.assertIn("已刷新", self.left.status.get())
        self.assertIn("普通 D", w.pref_verified.cget("text"))
        self.assertEqual(self.disk(), (self.A, self.D))
        w.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.D, self.D))

    def test_refresh_keeps_newer_status(self):
        w = self.left.workspace
        self.mark_other()
        w.b_rollback.invoke()
        self.left.status.set("另有状态")
        w.show("settings")
        self.assertEqual(self.left.status.get(), "另有状态")
        self.assertEqual(w.pref_error.cget("text"), "")

    def test_refresh_keeps_unrelated_error(self):
        w = self.left.workspace
        self.mark_other()
        w.b_rollback.invoke()
        w.show_pref_error("另一项检查未通过")
        w.show("settings")
        self.assertEqual(w.pref_error.cget("text"), "另一项检查未通过")
        self.assertNotEqual(self.left.status.get(), prefstore.BASIS_CHANGED)

    def test_unreadable_refresh_cannot_confirm_new_basis(self):
        w = self.left.workspace
        self.mark_other()
        w.b_rollback.invoke()
        latest = self.good.read_bytes()
        self.good.write_bytes(b"{}")
        w.show("settings")
        self.assertNotIn("已刷新", self.left.status.get())
        self.assertEqual(w._rollback_review, "refresh")
        self.good.write_bytes(latest)
        w.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.A, self.D))

    def test_oversized_preference_explains_repair_and_preserves_input(self):
        w = self.left.workspace
        data = b"x" * 1_048_699
        self.pref.write_bytes(data)
        for action in (w.b_save, w.b_rollback):
            self.left.model.set(self.C)
            action.invoke()
            self.assertEqual(self.left.model.get(), self.C)
            for msg in (w.pref_error.cget("text"), self.left.status.get(), w.pref_plan.cget("text")):
                self.assertIn("过大", msg)
                self.assertIn("备份", msg)
                self.assertNotIn("取消编辑", msg)
            w.b_cancel.invoke()
            self.assertIn("重开", self.left.status.get())
            self.assertEqual(self.pref.read_bytes(), data)
        moved = self.pref.rename(self.pref.with_suffix(".bak"))
        reopened = self.env._reopen_app()
        reopened.model.set(self.D)
        reopened.workspace.b_save.invoke()
        self.assertEqual(self.disk(), (self.D, self.B))
        self.assertEqual(moved.read_bytes(), data)

    def test_oversized_basis_blocks_mark_and_rollback_with_repair_hint(self):
        w = self.left.workspace
        self.good.write_bytes(b"x" * 1_048_699)
        before = self.pref.read_bytes(), self.good.read_bytes()
        w.verify_confirm.set(True)
        for action in (w.b_mark, w.b_rollback):
            action.invoke()
            self.assertFalse(w.verify_confirm.get())
            for msg in (w.pref_error.cget("text"), self.left.status.get(), w.pref_verified.cget("text")):
                self.assertIn("过大", msg)
                self.assertIn("重开", msg)
                self.assertIn(self.good.name, msg)
            self.assertEqual((self.pref.read_bytes(), self.good.read_bytes()), before)

    def test_permission_denied_then_recovered(self):
        original = Path.open

        def deny(path, *args, **kwargs):
            if path == self.pref:
                raise PermissionError
            return original(path, *args, **kwargs)

        w = self.left.workspace
        self.left.model.set(self.C)
        with patch.object(Path, "open", deny):
            w.b_save.invoke()
            self.assertIn("读取权限", self.left.status.get())
            self.assertIn("重开", w.pref_error.cget("text"))
        self.assertEqual(self.disk(), (self.A, self.B))
        w.b_cancel.invoke()
        self.left.model.set(self.C)
        w.b_save.invoke()
        self.assertEqual(self.disk(), (self.C, self.B))

    def test_readable_invalid_json_does_not_require_manual_repair(self):
        self.pref.write_bytes(b"{")
        w = self.left.workspace
        w.b_cancel.invoke()
        self.assertIn("JSON", w.pref_error.cget("text"))
        self.assertNotIn("重开", w.pref_error.cget("text"))
        self.left.model.set(self.C)
        w.b_save.invoke()
        self.assertEqual(self.disk(), (self.C, self.B))

    def test_new_backup_not_silently_applied(self):
        self.mark_other()
        self.left.workspace.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.A, self.D))
        self.assertEqual(self.left.model.get(), self.A)
        self.assertIn("核对", self.left.status.get())
        self.left.workspace.show("settings")
        self.left.workspace.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.D, self.D))

    def test_other_backup_does_not_block_preferences(self):
        self.left.model.set(self.C)
        self.mark_other()
        self.assertTrue(self.left._save_cfg())
        self.assertEqual(self.disk(), (self.C, self.D))

    def test_other_preferences_do_not_block_backup(self):
        self.left.model.set(self.C)
        self.left.workspace.verify_confirm.set(True)
        self.save_other()
        self.left.workspace.b_mark.invoke()
        self.assertEqual(self.disk(), (self.D, self.C))

    def test_replaced_backup_during_validation_is_not_applied(self):
        def changed(*args, **kw):
            prefstore.save_known_good(self.good, {"model": self.D}, basis_text="D")
            return {"ok": True}
        with patch.object(prefstore, "validate_config", side_effect=changed):
            self.left.workspace.b_rollback.invoke()
        self.assertEqual(self.disk(), (self.A, self.D))
        self.assertEqual(self.left.model.get(), self.A)


class SettingsWrites(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.root / "preferences.json"

    def test_first_creation_and_delete_are_distinct(self):
        absent = prefstore.revision(self.file)
        self.assertTrue(prefstore.save_preferences(self.file, {"model": "A"}, expected=absent)[0])
        saved = prefstore.revision(self.file)
        self.assertNotEqual(absent, saved)
        self.assertFalse(prefstore.save_preferences(self.file, {"model": "B"}, expected=absent)[0])
        self.file.rename(self.root / "old.json")
        self.assertFalse(prefstore.save_preferences(self.file, {"model": "C"}, expected=saved)[0])
        self.assertFalse(self.file.exists())

    def test_same_length_replacement_and_mtime_only(self):
        prefstore.save_preferences(self.file, {"model": "A"})
        stamp = self.file.stat()
        saved = prefstore.revision(self.file)
        os.utime(self.file, ns=(stamp.st_atime_ns, stamp.st_mtime_ns+1000000000))
        self.assertEqual(prefstore.revision(self.file), saved)
        prefstore.save_preferences(self.file, {"model": "B"})
        os.utime(self.file, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        self.assertEqual(self.file.stat().st_size, stamp.st_size)
        self.assertFalse(prefstore.save_preferences(self.file, {"model": "C"}, expected=saved)[0])

    def test_external_change_during_flush(self):
        prefstore.save_preferences(self.file, {"model": "A"})
        original = prefstore.revision(self.file)
        def replace_externally(fd):
            self.file.write_bytes(b"external")
        with patch.object(os, "fsync", side_effect=replace_externally):
            ok, _ = prefstore.save_preferences(self.file, {"model": "B"}, expected=original)
        self.assertFalse(ok)
        self.assertEqual(self.file.read_bytes(), b"external")
        self.assertFalse(list(self.root.glob("*.tmp")))

    def test_unreadable_is_never_authorization(self):
        prefstore.save_preferences(self.file, {"model": "A"})
        with patch.object(Path, "open", side_effect=PermissionError):
            failed = prefstore.revision(self.file)
        self.assertFalse(prefstore.save_preferences(self.file, {"model": "B"}, expected=failed)[0])
        self.assertEqual(prefstore.load_preferences(self.file)[0]["model"], "A")


class DirectoryHints(unittest.TestCase):
    def setUp(self):
        fixture = test_workspace.WorkspaceTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.a = fixture.a
        self.addCleanup(self.assertEqual, fixture.errors, [])
        self.release, self.entered = threading.Event(), threading.Event()
        self.addCleanup(self.release.set)
        self.calls = []
        release, entered, calls = self.release, self.entered, self.calls

        def check(path):
            calls.append((path, threading.get_ident()))
            if path.startswith("slow"):
                entered.set()
                if not release.wait(4):
                    return False, "等待超时"
                return False, "迟到的提示"
            if path == "error":
                raise OSError("模拟目录暂时离线")
            return True, f"已核对 {path}"

        self.enterContext(patch.object(desktop.app, "looks_like_model", check))

    def until(self, predicate):
        deadline = time.monotonic() + 3
        while not predicate():
            self.assertLess(time.monotonic(), deadline, self.calls)
            self.a.update()
            time.sleep(0.005)

    def hint(self):
        return self.a.model_hint.cget("text")

    def check_after_edit(self, action, current_ok):
        self.a.llm.set(True)
        release, entered = self.release, self.entered

        def check(path):
            if threading.current_thread() is threading.main_thread():
                return current_ok, "本次目录检查"
            entered.set()
            release.wait(4)
            return not current_ok, "过期目录检查"

        with patch.object(desktop.app, "looks_like_model", check):
            self.a.model.set("unchanged")
            self.until(entered.is_set)
            if action == "mark":
                self.a.workspace.verify_confirm.set(True)
                self.a.workspace.b_mark.invoke()
                saved = desktop.KNOWN_GOOD
            else:
                self.a.workspace.b_save.invoke()
                saved = desktop.PREFS
            self.assertEqual(saved.exists(), current_ok)
            self.release.set()
            self.until(lambda: not self.a._path_hint._active)
            self.assertIn("本次目录检查", self.hint())
            self.assertNotIn("过期目录检查", self.hint())
            self.assertEqual("需要检查" in self.a.workspace.plan.cget("text"), not current_ok)

    def test_successful_save_invalidates_older_negative_hint(self):
        self.check_after_edit("save", True)

    def test_rejected_save_invalidates_older_positive_hint(self):
        self.check_after_edit("save", False)

    def test_mark_invalidates_older_hint(self):
        self.check_after_edit("mark", True)

    def test_burst_only_checks_last_path(self):
        for i in range(12):
            self.a.model.set("folder-" + str(i))
        self.until(lambda: "已核对 folder-11" in self.hint())
        self.assertEqual([p for p, _ in self.calls], ["folder-11"])
        self.assertNotEqual(self.calls[0][1], threading.get_ident())

    def test_latest_overtakes_blocked_path(self):
        self.a.model.set("slow")
        self.until(self.entered.is_set)
        self.a.model.set("new")
        self.until(lambda: "已核对 new" in self.hint())
        self.release.set()
        self.until(lambda: not self.a._path_hint._active)
        self.assertIn("已核对 new", self.hint())

    def test_busy_checks_keep_one_newest_path(self):
        self.a.model.set("slow1")
        self.until(self.entered.is_set)
        self.a.model.set("slow2")
        self.until(lambda: len(self.calls) == 2)
        self.a.model.set("wait")
        self.until(lambda: self.a._path_hint._delay is None)
        self.a.model.set("final")
        self.until(lambda: self.a._path_hint._delay is None)
        self.assertEqual(len(self.calls), 2)
        self.release.set()
        self.until(lambda: "已核对 final" in self.hint() and not self.a._path_hint._active)
        self.assertEqual([p for p, _ in self.calls], ["slow1", "slow2", "final"])

    def test_clear_invalidates_slow_hint(self):
        self.a.model.set("slow")
        self.until(self.entered.is_set)
        self.a.model.set("")
        self.release.set()
        self.until(lambda: not self.a._path_hint._active)
        self.assertIn("未填写", self.hint())

    def test_check_error_then_retry(self):
        self.a.llm.set(True)
        self.a.model.set("error")
        self.until(lambda: "暂时无法检查" in self.hint())
        self.assertIn("需要检查", self.a.workspace.plan.cget("text"))
        self.a.model.set("retry")
        self.until(lambda: "已核对 retry" in self.hint())
        self.assertNotIn("需要检查", self.a.workspace.plan.cget("text"))

    def test_explicit_check_not_overwritten_by_late_hint(self):
        self.a.model.set("slow")
        self.until(self.entered.is_set)
        with patch.object(desktop.app.App, "_validate_model", return_value=True):
            self.a.model_hint.configure(text="手动检查结果")
            self.a._validate_model()
        self.release.set()
        self.until(lambda: not self.a._path_hint._active)
        self.assertEqual(self.hint(), "手动检查结果")
