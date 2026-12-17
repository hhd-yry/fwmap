"""M3 项目记录只读聚合测试（临时目录，不启动任务、不写真实归档）。"""
from pathlib import Path
import hashlib
import json
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk.projectrecord import classify_import_text, scan_projects, scan_project_window  # noqa: E402


class ProjectRecordTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.input = self.root / "demo.bin"
        self.input.write_bytes(b"firmware-demo")

    def make_run(self, name, *, input_path=None, status="completed", **extra):
        folder = self.root / name
        folder.mkdir(parents=True)
        run = {
            "run_id": f"run-{name}",
            "input": str(input_path or self.input),
            "input_kind": "image",
            "status": status,
            "started_at": "2026-12-16 14:00:00",
            "stages": extra.pop("stages", [
                {"name": "unpack", "ok": True, "detail": "ok"},
                {"name": "static", "ok": True, "detail": "ok"},
                {"name": "summary", "ok": True, "detail": ""},
            ]),
            "files": {},
        }
        run.update(extra)
        (folder / "run.json").write_text(json.dumps(run, ensure_ascii=False),
                                         encoding="utf-8")
        return folder

    def add_report(self, folder, name="体检报告.html", text="<html>report</html>"):
        path = folder / name
        path.write_text(text, encoding="utf-8")
        run_path = folder / "run.json"
        run = json.loads(run_path.read_text(encoding="utf-8"))
        run.setdefault("files", {})["home_html"] = name
        run_path.write_text(json.dumps(run, ensure_ascii=False), encoding="utf-8")
        return path

    def scan(self, limit=50):
        return scan_projects([self.root], limit=limit)

    def test_stage_requires_boolean_and_candidate_requires_valid_shape(self):
        self.make_run("bad", stages=[{"name": "report", "ok": True},
                                     {"name": "summary", "ok": "false"}],
                      unpack={"ok": False, "candidates": [None, {}, "x", {"id": "1"},
                              {"id": " ", "relpath": "a"}]})
        row = self.scan()[0].latest
        self.assertEqual(row.last_stage, "报告")
        self.assertIn("结论无法核对", row.stage_text())
        self.assertNotIn("recover", row.next_actions)

    def test_missing_counts_are_not_inferred_from_import_id(self):
        folder = self.make_run("meta", offline_import={"execution_id": "registered"})
        meta = self.scan()[0].latest.external
        self.assertIsNone(meta.executions)
        self.assertIsNone(meta.observations)
        self.assertIn("执行收据 无法核对", meta.status_text)
        self.assertIn("观察 未记录", meta.status_text)
        (folder / "offline" / "executions").mkdir(parents=True)
        path = folder / "run.json"
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest["offline_observations"] = []
        path.write_text(json.dumps(manifest), encoding="utf-8")
        meta = self.scan()[0].latest.external
        self.assertEqual((meta.executions, meta.observations), (0, 0))

    def test_window_counts_readable_runs_before_grouping(self):
        self.make_run("newer", started_at="2026-12-15T12:01:00")
        self.make_run("newest", started_at="2026-12-15T12:02:00")
        broken = self.make_run("broken")
        (broken / "run.json").write_text("[]", encoding="utf-8")
        self.assertEqual(self.scan(limit=0), [])
        self.assertFalse(scan_project_window([self.root], limit=2).has_older)
        self.make_run("older", input_path="other", started_at="2026-12-15T12:00:00")
        window = scan_project_window([self.root, self.root], limit=2)
        self.assertTrue(window.has_older)
        self.assertEqual(window.skipped, 0)
        self.assertEqual(window.projects, self.scan(limit=2))
        self.assertEqual(len(window.projects), 1)
        self.assertEqual([r.run_id for r in window.projects[0].runs],
                         ["run-newest", "run-newer"])

    def test_timezone_order_is_preserved_across_and_within_groups(self):
        self.make_run("early", started_at="2026-12-16T17:30:00+08:00")
        self.make_run("late", started_at="2026-12-16T10:30:00+00:00")
        self.make_run("mid", input_path="other.bin", started_at="2026-12-16T18:00:00+08:00")
        first, second = self.scan()
        self.assertEqual([r.run_id for r in first.runs], ["run-late", "run-early"])
        self.assertEqual(second.latest.run_id, "run-mid")

    def test_same_input_groups_runs_without_overwriting(self):
        first = self.make_run("a-first")
        self.add_report(first)
        second = self.make_run("b-second", status="partial",
                               started_at="2026-12-16 14:10:00", stages=[
            {"name": "unpack", "ok": True},
            {"name": "static", "ok": False, "detail": "缺工具"},
        ])
        before = {p.name: hashlib.sha256((p / "run.json").read_bytes()).hexdigest()
                  for p in (first, second)}
        projects = self.scan()
        self.assertEqual(len(projects), 1)
        project = projects[0]
        self.assertEqual(project.run_count, 2)
        self.assertEqual(project.label, "demo.bin")
        self.assertEqual(project.latest.run_id, "run-b-second")
        self.assertEqual([r.run_id for r in project.runs],
                         ["run-b-second", "run-a-first"])
        after = {p.name: hashlib.sha256((p / "run.json").read_bytes()).hexdigest()
                 for p in (first, second)}
        self.assertEqual(before, after)
        self.assertEqual({r.run_id for r in project.runs},
                         {"run-a-first", "run-b-second"})

    def test_different_inputs_are_separate_projects(self):
        other = self.root / "other.img"
        other.write_bytes(b"other")
        self.make_run("a", input_path=self.input)
        self.make_run("b", input_path=other)
        projects = self.scan()
        self.assertEqual(len(projects), 2)
        labels = sorted(p.label for p in projects)
        self.assertEqual(labels, ["demo.bin", "other.img"])

    def test_last_stage_materials_and_next_actions(self):
        folder = self.make_run("completed")
        report = self.add_report(folder)
        (folder / "unpack.json").write_text(json.dumps({"ok": True}), encoding="utf-8")
        record = self.scan()[0].latest
        self.assertEqual(record.status_text, "已完成")
        self.assertEqual(record.last_stage, "结论")
        self.assertEqual(record.unfinished, [])
        self.assertTrue(record.report_readable)
        self.assertEqual(record.report, str(report))
        self.assertIn("运行清单", record.material_text())
        self.assertIn("报告", record.material_text())
        self.assertIn("解包诊断", record.material_text())
        self.assertNotIn("外部结果", record.material_text())
        self.assertIn("view_record", record.next_actions)
        self.assertIn("open_report", record.next_actions)
        self.assertIn("new_run", record.next_actions)
        self.assertNotIn("recover", record.next_actions)

    def test_directory_list_must_be_complete_unique_and_local(self):
        good = {"id": "1", "relpath": "a"}
        (self.root / "outside").mkdir()
        cases = ([good, None], [good, {}], [good, dict(good, relpath="b")],
                 [good, {"id": 1, "relpath": "b"}],
                 [good, dict(good, id="2", relpath="missing")],
                 [dict(good, relpath="../outside")], [dict(good, relpath=".")],
                 [dict(good, relpath="a/../b")], [dict(good, relpath="run.json")],
                 [dict(good, relpath=str(self.root / "outside"))],
                 [dict(good, id="")], [dict(good, id="x\0y")],
                 [dict(good, file_count=[])], [dict(good, file_count=-1)])
        from desk.projectrecord import read_run_record
        for i, entries in enumerate(cases):
            with self.subTest(example=i):
                folder = self.make_run(f"group-{i}", unpack={"ok": False, "candidates": entries})
                (folder / "a").mkdir()
                (folder / "b").mkdir()
                record = read_run_record(folder)
                self.assertEqual(record.recovery_candidates, 0)
                self.assertNotIn("recover", record.next_actions)
                self.assertIn("view_record", record.next_actions)
                self.assertIn("候选目录", " ".join(record.notes))

    def test_partial_recovery_and_external_waiting(self):
        folder = self.make_run("partial", status="partial", stages=[
            {"name": "unpack", "ok": False, "detail": "两个候选"},
        ])
        (folder / "unpack.json").write_text(json.dumps({
            "ok": False, "status": "candidates",
            "candidates": [{"id": "1", "relpath": "unpack-attempts/a"},
                           {"id": "2", "relpath": "unpack-attempts/b"}],
        }), encoding="utf-8")
        for name in ("a", "b"):
            (folder / "unpack-attempts" / name).mkdir(parents=True)
        self.add_report(folder, text="")  # 空报告不可读
        record = self.scan()[0].latest
        self.assertEqual(record.recovery_candidates, 2)
        self.assertIn("recover", record.next_actions)
        self.assertFalse(record.report_readable)
        self.assertFalse(record.external.status == "received")
        self.assertIn("报告（不可读）", record.materials)
        self.assertNotIn("报告", record.missing_materials)
        self.assertTrue(record.notes)
        self.assertEqual(record.external.status, "none")

    def test_waiting_external_materials(self):
        folder = self.make_run("waiting", offline_export={
            "bundle_id": "obs-demo", "exported_at": "2026-12-16T14:10:00"})
        record = self.scan()[0].latest
        self.assertEqual(record.external.status, "waiting")
        self.assertIn("等待外部结果", record.external.status_text)
        self.assertIn("obs-demo", record.external.status_text)
        self.assertIn("import_external", record.next_actions)
        self.assertIn("等待外部材料", " ".join(record.notes))

    def test_received_external_materials_counts_executions(self):
        folder = self.make_run("received", offline_export={
            "bundle_id": "obs-demo", "exported_at": "2026-12-16T14:10:00"})
        (folder / "offline" / "executions").mkdir(parents=True)
        for index in (1, 2):
            (folder / "offline" / "executions" / f"exec-{index}.json").write_text(
                "{}", encoding="utf-8")
        run_path = folder / "run.json"
        run = json.loads(run_path.read_text(encoding="utf-8"))
        run["offline_import"] = {
            "execution_id": "exec-2", "bundle_id": "obs-demo",
            "imported_at": "2026-12-16T14:20:00"}
        run["offline_observations"] = [{"id": "H1"}, {"id": "S1"}]
        run_path.write_text(json.dumps(run, ensure_ascii=False), encoding="utf-8")
        record = self.scan()[0].latest
        self.assertEqual(record.external.status, "received")
        self.assertEqual(record.external.executions, 2)
        self.assertEqual(record.external.observations, 2)
        self.assertIn("已收到外部结果", record.external.status_text)
        self.assertNotIn("import_external", record.next_actions)
        self.assertIn("外部材料已补充", " ".join(record.notes))

    def test_publish_failed_is_not_claimed_as_received(self):
        folder = self.make_run("publish-failed", offline_export={
            "bundle_id": "obs-demo", "exported_at": "2026-12-16T14:10:00"})
        (folder / "offline" / "executions").mkdir(parents=True)
        (folder / "offline" / "executions" / "exec-1.json").write_text(
            "{}", encoding="utf-8")
        run_path = folder / "run.json"
        run = json.loads(run_path.read_text(encoding="utf-8"))
        run["offline_import"] = {
            "execution_id": "exec-1", "bundle_id": "obs-demo",
            "imported_at": "2026-12-16T14:20:00"}
        run["offline_observations"] = [{"id": "H1"}]
        run["observation_status"] = "publish_failed"
        run_path.write_text(json.dumps(run, ensure_ascii=False), encoding="utf-8")
        record = self.scan()[0].latest
        self.assertEqual(record.external.status, "publish_failed")
        self.assertIn("发布失败", record.external.status_text)
        self.assertNotIn("已收到外部结果", record.external.status_text)
        self.assertIn("import_external", record.next_actions)
        self.assertNotIn("外部材料已补充", " ".join(record.notes))
        self.assertIn("重试同一结果包续传", " ".join(record.notes))

    def test_stale_running_run_shows_unfinished(self):
        self.make_run("stale", status="running", stages=[
            {"name": "unpack", "ok": True},
            {"name": "static", "ok": False, "detail": "中断"},
        ])
        record = self.scan()[0].latest
        self.assertEqual(record.status_text, "运行中")
        self.assertIn("未正常收尾", " ".join(record.unfinished))
        self.assertIn("静态分析", record.unfinished)
        self.assertEqual(record.last_stage, "解包")
        self.assertIn("new_run", record.next_actions)

    def test_malformed_or_missing_runner_is_ignored(self):
        bad = self.root / "bad"
        bad.mkdir()
        (bad / "run.json").write_text("{not-json", encoding="utf-8")
        huge = self.root / "huge"
        huge.mkdir()
        (huge / "run.json").write_text(
            json.dumps({"input": str(self.input), "status": "completed"}) + " " * 2100000,
            encoding="utf-8")
        projects = self.scan()
        self.assertEqual(projects, [])

    def test_unpack_ok_candidates_do_not_offer_recover(self):
        folder = self.make_run("unpack-ok", status="partial", stages=[
            {"name": "unpack", "ok": True}, {"name": "static", "ok": False}])
        (folder / "unpack.json").write_text(json.dumps({
            "ok": True, "candidates": [{"id": "1", "relpath": "a"}]}),
            encoding="utf-8")
        record = self.scan()[0].latest
        self.assertEqual(record.recovery_candidates, 0)
        self.assertNotIn("recover", record.next_actions)

    def test_non_list_stages_are_treated_as_missing(self):
        folder = self.make_run("weird-stages")
        run_path = folder / "run.json"
        data = json.loads(run_path.read_text(encoding="utf-8"))
        data["stages"] = "not-a-list"
        run_path.write_text(json.dumps(data), encoding="utf-8")
        record = [r for r in self.scan()[0].runs
                  if r.run_id == "run-weird-stages"][0]
        self.assertEqual(record.stages, [])
        self.assertEqual(record.last_stage, "未记录")
        self.assertEqual(record.unfinished, [])
        # 异常候选形状（非列表/整数）按 0 候选，不抛 TypeError，也不提供恢复。
        run_bad = self.make_run("weird-unpack-run", status="partial", stages=[
            {"name": "unpack", "ok": False}])
        run_path = run_bad / "run.json"
        data = json.loads(run_path.read_text(encoding="utf-8"))
        data["unpack"] = {"ok": False, "candidates": 5}
        run_path.write_text(json.dumps(data), encoding="utf-8")
        record = [r for r in self.scan()[0].runs
                  if r.run_id == "run-weird-unpack-run"][0]
        self.assertEqual(record.recovery_candidates, 0)
        self.assertNotIn("recover", record.next_actions)
        run_bad2 = self.make_run("weird-unpack-json", status="partial", stages=[
            {"name": "unpack", "ok": False}])
        (run_bad2 / "unpack.json").write_text(json.dumps({
            "ok": False, "candidates": 5}), encoding="utf-8")
        record = [r for r in self.scan()[0].runs
                  if r.run_id == "run-weird-unpack-json"][0]
        self.assertEqual(record.recovery_candidates, 0)
        self.assertNotIn("recover", record.next_actions)

    def test_missing_input_disables_new_run_but_keeps_view(self):
        gone = self.root / "gone.bin"
        gone.write_bytes(b"gone")
        self.make_run("gone", input_path=gone)
        gone.unlink()
        record = self.scan()[0].latest
        self.assertFalse(record.input_available)
        self.assertIn("view_record", record.next_actions)
        self.assertNotIn("new_run", record.next_actions)

    def test_project_id_is_stable_and_not_a_path(self):
        self.make_run("one")
        self.make_run("two")
        projects = self.scan()
        self.assertEqual(len(projects), 1)
        first = projects[0].project_id
        self.assertTrue(first.startswith("P-"))
        self.assertEqual(len(first), 10)
        self.assertNotIn(str(self.root), first)
        self.assertEqual(self.scan()[0].project_id, first)


class ImportMessageTests(unittest.TestCase):
    def test_duplicate_ownership_received_and_error(self):
        duplicate = classify_import_text(
            "[i] 这次结果已经导入过（执行编号 exec-1），未重复写入", 0)
        self.assertEqual(duplicate["kind"], "duplicate")
        self.assertIn("未重复", duplicate["text"])
        ownership = classify_import_text(
            "导出清单属于另一次运行；请对当前报告重新 observation pack", 1)
        self.assertEqual(ownership["kind"], "ownership")
        self.assertIn("当前结果未变", ownership["text"])
        self.assertEqual(classify_import_text(
            "已导入离线观察结果：exec-1", 0)["kind"], "received")
        self.assertEqual(classify_import_text("Traceback ...", 1)["kind"],
                         "error")
        self.assertEqual(classify_import_text("普通输出", 0)["kind"], "unknown")
        # 命令回显行里的路径词不算分类依据。
        echo_dup = (
            "$ C:\\Python313\\python.exe -m fwmap observation attach "
            "C:\\out C:\\x\\duplicate-result.tar.gz\n"
            "[+] 已导入离线观察结果：exec-1")
        self.assertEqual(classify_import_text(echo_dup, 0)["kind"], "received")
        echo_own = (
            "$ python -m fwmap observation attach C:\\out\\另一次运行 "
            "C:\\x\\bundle.tar.gz\n"
            "[+] 已导入离线观察结果：exec-2")
        self.assertEqual(classify_import_text(echo_own, 0)["kind"], "received")
        publish_failed = classify_import_text(
            "[!] 结果已接收，但首页发布失败：disk full", 2)
        self.assertEqual(publish_failed["kind"], "publish_failed")
        self.assertIn("续传", publish_failed["text"])
        generic = classify_import_text("Traceback ...", 2)
        self.assertEqual(generic["kind"], "error")
        self.assertNotIn("当前结果未变", generic["text"])
        # 失败退出时即使日志里出现重复/收到字样，也不能报成功类提示。
        self.assertEqual(classify_import_text(
            "[i] 已经导入过；duplicate；未重复写入", 1)["kind"], "error")
        self.assertEqual(classify_import_text(
            "导出清单属于另一次运行；已导入离线观察结果", 1)["kind"],
            "ownership")
        self.assertEqual(classify_import_text(
            "归属不符；未重复写入", 1)["kind"], "ownership")


if __name__ == "__main__":
    unittest.main()
