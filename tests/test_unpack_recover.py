"""解包失败后的诊断、候选保留和 resume-unpack。

这里不依赖本机装没装 7z：用假工具写出真实文件，验证的是「失败后文件还在、
候选可被解析、子归档能生成」这条链路。
"""
import errno
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fwmap import health, recover, unpack as U  # noqa: E402


PLAN = ('{"attempts": [{"tool": "binwalk"}, {"tool": "7z"}, '
        '{"tool": "unsquashfs"}]}')


def _write(path, data=b"x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def _fake_tool(image, outdir, *, mode="files"):
    """假工具：模拟 7z 解出 www/index.html + config/display.txt。"""
    if os.path.exists(outdir):
        shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir, exist_ok=True)
    if mode == "files":
        _write(os.path.join(outdir, "www", "index.html"), b"<html>ok</html>")
        _write(os.path.join(outdir, "config", "display.txt"), b"display=ok\n")
        return {"ok": False, "started": True, "exit_code": 0,
                "error": "Everything is Ok", "error_kind": "not_rootfs",
                "file_count": 2, "candidate_roots": [outdir]}
    if mode == "timeout":
        _write(os.path.join(outdir, "partial.bin"), b"partial")
        return {"ok": False, "started": True, "timeout": True,
                "error": "超时", "error_kind": "timeout",
                "file_count": 1, "candidate_roots": [outdir]}
    return {"ok": False, "started": True, "exit_code": 0,
            "error": "no output", "error_kind": "no_output",
            "file_count": 0, "candidate_roots": []}


class UnpackRecoverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fwmap-recover-test-")
        self.parent = os.path.join(self.tmp, "parent")
        self.image = os.path.join(self.tmp, "sample.zip")
        with open(self.image, "wb") as fh:
            fh.write(b"PK\x03\x04" + b"test" * 20)
        os.makedirs(self.parent)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_parent(self, mode="files", tools=None):
        def fake(tool, image, outdir, timeout=600):
            if tool != "7z":
                return {"ok": False, "started": False, "missing": True,
                        "error": f"没装 {tool}", "file_count": 0,
                        "candidate_roots": []}
            return _fake_tool(image, outdir, mode=mode)

        with patch.object(U, "_run_tool", side_effect=fake):
            res = U.unpack(self.image, os.path.join(self.parent, "rootfs"),
                           chat=lambda *_a, **_k: PLAN,
                           log=lambda *_a: None, archive_root=self.parent)
        run = {"run_id": "p" * 32, "input": self.image, "input_kind": "image",
               "status": "partial" if res.get("candidates") else "failed",
               "outdir": self.parent, "stages": [{"name": "unpack", "ok": False}]}
        recover._write_json_atomic(os.path.join(self.parent, "run.json"), run)
        recover._write_json_atomic(os.path.join(self.parent, "unpack.json"), res)
        return res

    def test_candidate_preserved_and_resume(self):
        res = self._make_parent()
        self.assertEqual(res["status"], "awaiting_selection")
        cand = res["candidates"][0]
        self.assertEqual(cand["file_count"], 2)
        self.assertEqual(cand["relpath"], "rootfs/unpack-attempts/002-7z")
        self.assertTrue(os.path.isfile(os.path.join(
            self.parent, "rootfs", "unpack-attempts", "002-7z",
            "www", "index.html")))
        diag = recover.load_diagnosis(self.parent)
        self.assertEqual(diag["run_id"], "p" * 32)
        page = health.build(self.parent)
        for text in ("解包诊断", "候选目录", "rootfs/unpack-attempts/002-7z",
                     "继续主机分析", "resume-unpack"):
            self.assertIn(text, page)
        self.assertNotIn(self.tmp, page)          # 页面不泄漏本机绝对路径
        _c, path, _d = recover.resolve_candidate(self.parent, "1")
        self.assertTrue(os.path.isdir(path))
        before = Path(self.parent, "run.json").read_bytes()

        child = os.path.join(self.tmp, "child")
        out = recover.resume(self.parent, 1, child, log=lambda *_a: None)
        self.assertEqual(out["code"], 0)
        self.assertTrue(os.path.isfile(os.path.join(child, "体检报告.html")))
        self.assertEqual(Path(self.parent, "run.json").read_bytes(), before)
        run = json.loads(Path(child, "run.json").read_text(encoding="utf-8"))
        self.assertEqual(run["parent_run_id"], "p" * 32)
        self.assertEqual(run["candidate"]["id"], 1)
        self.assertEqual(run["source_image_sha256"], res["image_sha256"])
        self.assertEqual(run["input_kind"], "recovered")
        home = Path(child, "体检报告.html").read_text(encoding="utf-8")
        for text in ("恢复来源", "父归档运行号", "原镜像 SHA-256",
                     "rootfs/unpack-attempts/002-7z", res["image_sha256"]):
            self.assertIn(text, home)
        # 子归档有自己的报告，不再把父归档的候选当成自己的候选。
        self.assertEqual(recover.load_diagnosis(child)["candidates"], [])
        # 候选不是 rootfs：选择成功与识别结果必须分开写。
        self.assertEqual(run["unpack"]["status"], "selected_directory")
        self.assertFalse(run["unpack"]["rootfs_identified"])
        self.assertTrue(run["selection"]["ok"])
        self.assertIn("未识别为根文件系统", home)
        child_unpack = json.loads(Path(child, "unpack.json").read_text(encoding="utf-8"))
        self.assertEqual(child_unpack["status"], "selected_directory")
        self.assertFalse(child_unpack["rootfs_identified"])

    def test_unreadable_staging_after_move_failure(self):
        """真实 7z 解包后：移动失败 + 暂存目录拒绝列举 -> move_failed + 首页原因。"""
        import zipfile
        if U.find_tool("7z") is None:
            print("skip：本机没有 7z")
            return
        image = os.path.join(self.tmp, "real-rootfs.zip")
        with zipfile.ZipFile(image, "w") as archive:
            archive.writestr("bin/sh", b"x")
            archive.writestr("etc/readme", b"y")
        out = os.path.join(self.tmp, "unreadable")
        real_move = U.shutil.move
        real_looks = U.looks_like_rootfs
        real_dir_readable = U._dir_readable
        state = {"deny": False}

        def fake_move(src, dst, *a, **k):
            if os.path.basename(os.fspath(dst)) == "7z":
                state["deny"] = True
                raise PermissionError(errno.EACCES, "forced move failure", src)
            return real_move(src, dst, *a, **k)

        def fake_looks(path):
            if state["deny"] and "unpack-attempts" in os.fspath(path):
                raise PermissionError(errno.EACCES, "denied listing", path)
            return real_looks(path)

        def fake_dir_readable(path):
            if state["deny"] and "unpack-attempts" in os.fspath(path):
                return False
            return real_dir_readable(path)

        with patch.object(U.shutil, "move", side_effect=fake_move), \
                patch.object(U, "looks_like_rootfs", side_effect=fake_looks), \
                patch.object(U, "_dir_readable", side_effect=fake_dir_readable):
            res = U.unpack(image, out, chat=lambda *_a, **_k: PLAN,
                           log=lambda *_a: None)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "move_failed")
        self.assertEqual(res["reason"], "move_failed")
        # 7z 行必须同时保留移动失败和读取失败原因。
        attempt = next(a for a in res["attempts"] if a["tool"] == "7z")
        self.assertIn("forced move failure", attempt.get("cleanup_error") or "")
        self.assertIn("根目录不可读", attempt.get("cleanup_error") or "")

        recover._write_json_atomic(os.path.join(out, "run.json"),
                                   {"run_id": "u" * 32, "input": image,
                                    "input_kind": "image", "status": "failed",
                                    "outdir": out})
        recover._write_json_atomic(os.path.join(out, "unpack.json"), res)
        page = health.build(out)
        self.assertIn("move_failed", page)
        self.assertIn("7z", page)
        self.assertIn("根目录不可读", page)
        row = next(line for line in page.splitlines() if "| `7z` |" in line)
        self.assertIn("forced move failure", row)
        self.assertIn("denied listing", row)
        self.assertIn("<本机路径>", row)
        self.assertNotIn(self.tmp, page)
        self.assertNotIn(repr(self.tmp)[1:-1], page)

    def test_move_failure_keeps_readable_staging_rootfs(self):
        def ok_tool(tool, image, outdir, timeout=600):
            if tool != "7z":
                return {"ok": False, "started": False, "missing": True,
                        "error": "missing", "file_count": 0, "candidate_roots": []}
            for sub in ("bin", "etc", "lib"):
                os.makedirs(os.path.join(outdir, sub), exist_ok=True)
            _write(os.path.join(outdir, "bin", "busybox"), b"\x7fELFxxxx")
            return {"ok": True, "started": True, "exit_code": 0, "dir": outdir,
                    "verdict": {"ok": True, "dirs": ["bin", "etc", "lib"],
                                "elf_hint": 1},
                    "file_count": 1, "candidate_roots": [outdir]}

        with patch.object(U, "_run_tool", side_effect=ok_tool), \
                patch.object(U.shutil, "move", side_effect=OSError("denied")):
            res = U.unpack(self.image, os.path.join(self.tmp, "move"),
                           chat=lambda *_a, **_k: PLAN, log=lambda *_a: None)
        # 转正失败但暂存目录仍可读：可以返回成功，但函数退出后目录必须还在。
        self.assertTrue(res["ok"])
        self.assertTrue(os.path.isdir(res["rootfs"]))
        self.assertTrue(os.path.isfile(os.path.join(res["rootfs"],
                                                    "bin", "busybox")))

    def test_move_failure_without_readable_rootfs_is_not_success(self):
        def broken_tool(tool, image, outdir, timeout=600):
            if tool != "7z":
                return {"ok": False, "started": False, "missing": True,
                        "error": "missing", "file_count": 0, "candidate_roots": []}
            os.makedirs(outdir, exist_ok=True)
            return {"ok": True, "started": True, "exit_code": 0,
                    "dir": os.path.join(outdir, "does-not-exist"),
                    "verdict": {"ok": True, "dirs": []},
                    "file_count": 0, "candidate_roots": []}

        with patch.object(U, "_run_tool", side_effect=broken_tool), \
                patch.object(U.shutil, "move", side_effect=OSError("denied")):
            res = U.unpack(self.image, os.path.join(self.tmp, "move-bad"),
                           chat=lambda *_a, **_k: PLAN, log=lambda *_a: None)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "move_failed")
        self.assertIn("move_failed", recover.diagnosis_markdown(
            os.path.join(self.tmp, "move-bad"), {}, res))

    def test_multi_root_candidates_are_registered_separately(self):
        def multi_tool(tool, image, outdir, timeout=600):
            if tool != "7z":
                return {"ok": False, "started": False, "missing": True,
                        "error": "missing", "file_count": 0, "candidate_roots": []}
            roots = []
            for name in ("system-a", "system-b"):
                root = os.path.join(outdir, name)
                for sub in ("bin", "etc"):
                    os.makedirs(os.path.join(root, sub), exist_ok=True)
                _write(os.path.join(root, "bin", "sh"), b"x")
                _write(os.path.join(root, "etc", "readme"), b"x")
                roots.append(root)
            return {"ok": False, "started": True, "exit_code": 0,
                    "error": "两个根目录", "error_kind": "ambiguous_roots",
                    "file_count": 4, "candidate_roots": roots,
                    "rootfs_candidates": roots}

        with patch.object(U, "_run_tool", side_effect=multi_tool):
            res = U.unpack(self.image, os.path.join(self.tmp, "multi"),
                           chat=lambda *_a, **_k: PLAN, log=lambda *_a: None)
        self.assertEqual(res["status"], "awaiting_selection")
        self.assertEqual(len(res["candidates"]), 2)
        rels = {c["relpath"] for c in res["candidates"]}
        self.assertEqual(rels, {"unpack-attempts/002-7z/system-a",
                                "unpack-attempts/002-7z/system-b"})
        self.assertTrue(all(c["rootfs"] for c in res["candidates"]))

    def test_link_target_is_mapped_into_child(self):
        src = os.path.join(self.tmp, "link-src")
        dst = os.path.join(self.tmp, "link-dst")
        os.makedirs(os.path.join(src, "etc"))
        _write(os.path.join(src, "etc", "readme"), b"hello")
        target = os.path.join(dst, "etc", "alias")
        mapped = recover._link_target_for_child(
            src, dst, target, os.path.join(src, "etc", "readme"))
        self.assertIsNotNone(mapped)
        self.assertEqual(
            os.path.abspath(os.path.join(os.path.dirname(target), mapped)),
            os.path.abspath(os.path.join(dst, "etc", "readme")))
        self.assertIsNone(recover._link_target_for_child(
            src, dst, target, os.path.join(self.tmp, "outside.txt")))

    def test_internal_link_fallback_survives_parent_move(self):
        src = os.path.join(self.tmp, "copysrc")
        dst = os.path.join(self.tmp, "copydst")
        os.makedirs(os.path.join(src, "etc"))
        _write(os.path.join(src, "etc", "readme"), b"hello-link")
        _write(os.path.join(src, "etc", "alias"), b"placeholder")
        real_islink = os.path.islink
        real_realpath = os.path.realpath

        def fake_islink(path):
            return os.path.basename(os.fspath(path)) == "alias" or real_islink(path)

        def fake_realpath(path):
            if os.path.basename(os.fspath(path)) == "alias":
                return os.path.abspath(os.path.join(src, "etc", "readme"))
            return real_realpath(path)

        with patch.object(recover.os.path, "islink", side_effect=fake_islink), \
                patch.object(recover.os.path, "realpath", side_effect=fake_realpath):
            stat = recover._copy_candidate(src, dst)
        # Windows 不能建符号链接时，代码应退到目标文件的独立副本。
        self.assertEqual(stat["links"], 1)
        moved = os.path.join(self.tmp, "copysrc-moved")
        os.rename(src, moved)
        self.assertEqual(Path(dst, "etc", "alias").read_bytes(), b"hello-link")

    def test_validation_rejects_traversal_and_bad_output(self):
        self._make_parent()
        with self.assertRaises(ValueError):
            recover.validate_output(self.parent, self.parent)
        inside = os.path.join(self.parent, "inside")
        with self.assertRaises(ValueError):
            recover.validate_output(self.parent, inside)
        existing = os.path.join(self.tmp, "existing")
        os.makedirs(existing)
        _write(os.path.join(existing, "x.txt"))
        with self.assertRaises(ValueError):
            recover.validate_output(self.parent, existing)

        # 把候选改成越界路径：解析必须拒绝。
        p = os.path.join(self.parent, "unpack.json")
        data = json.loads(Path(p).read_text(encoding="utf-8"))
        data["candidates"][0]["relpath"] = "../outside"
        _write(p, json.dumps(data).encode("utf-8"))
        with self.assertRaises(ValueError):
            recover.resolve_candidate(self.parent, 1)

        # 候选路径指向父归档本身：恢复会把整个归档当 rootfs，必须拒绝。
        self._make_parent()
        data = json.loads(Path(p).read_text(encoding="utf-8"))
        data["candidates"][0]["relpath"] = "."
        _write(p, json.dumps(data).encode("utf-8"))
        with self.assertRaisesRegex(ValueError, "父归档本身"):
            recover.resolve_candidate(self.parent, 1)

        # 文本上不是 "."，但规范化后就是父归档：也要拒绝。
        os.makedirs(os.path.join(self.parent, "sub"), exist_ok=True)
        data["candidates"][0]["relpath"] = "sub/.."
        _write(p, json.dumps(data).encode("utf-8"))
        with self.assertRaisesRegex(ValueError, "父归档本身"):
            recover.resolve_candidate(self.parent, 1)

        # 候选目录被删：提示重新解包，而不是 IndexError。
        self._make_parent()
        cand_dir = os.path.join(self.parent, "rootfs", "unpack-attempts",
                                "002-7z")
        shutil.rmtree(cand_dir)
        with self.assertRaisesRegex(ValueError, "不存在"):
            recover.resolve_candidate(self.parent, 1)

    def test_parent_can_move(self):
        self._make_parent()
        moved = os.path.join(self.tmp, "moved-parent")
        os.rename(self.parent, moved)
        _c, path, diag = recover.resolve_candidate(moved, "1")
        self.assertTrue(os.path.isdir(path))
        self.assertEqual(diag["image_sha256"],
                         json.loads(Path(moved, "unpack.json").read_text(
                             encoding="utf-8"))["image_sha256"])

    def test_old_archive_says_no_candidate_recorded(self):
        old = os.path.join(self.tmp, "old")
        os.makedirs(old)
        recover._write_json_atomic(os.path.join(old, "run.json"),
                                   {"run_id": "o" * 32, "input": "fw.bin",
                                    "input_kind": "image", "status": "failed"})
        page = health.build(old)
        self.assertIn("当时未记录候选目录", page)
        self.assertIn("重新解包", page)

    def test_no_output_and_multi_candidates(self):
        def empty_tool(tool, image, outdir, timeout=600):
            if tool == "7z":
                os.makedirs(outdir, exist_ok=True)
                return {"ok": False, "started": True, "exit_code": 0,
                        "error": "no output", "error_kind": "no_output",
                        "file_count": 0, "candidate_roots": []}
            return {"ok": False, "started": False, "missing": True,
                    "error": "missing", "file_count": 0, "candidate_roots": []}

        with patch.object(U, "_run_tool", side_effect=empty_tool):
            res = U.unpack(self.image, os.path.join(self.tmp, "empty"),
                           chat=lambda *_a, **_k: PLAN, log=lambda *_a: None)
        self.assertEqual(res["status"], "no_output")
        self.assertEqual(res["candidates"], [])
        self.assertTrue(any(a["started"] and a["file_count"] == 0
                            for a in res["attempts"]))

        def multi_tool(tool, image, outdir, timeout=600):
            if tool != "7z":
                return {"ok": False, "started": False, "missing": True,
                        "error": "missing", "file_count": 0, "candidate_roots": []}
            os.makedirs(outdir, exist_ok=True)
            roots = []
            for name in ("parts/a", "parts/b"):
                root = os.path.join(outdir, *name.split("/"))
                _write(os.path.join(root, "www", "index.html"), b"x")
                roots.append(root)
            return {"ok": False, "started": True, "exit_code": 0,
                    "error": "two roots", "error_kind": "ambiguous_roots",
                    "file_count": 2, "candidate_roots": roots}

        with patch.object(U, "_run_tool", side_effect=multi_tool):
            res2 = U.unpack(self.image, os.path.join(self.tmp, "multi"),
                            chat=lambda *_a, **_k: PLAN, log=lambda *_a: None)
        self.assertEqual(res2["status"], "awaiting_selection")
        self.assertEqual(len(res2["candidates"]), 2)
        self.assertEqual([c["id"] for c in res2["candidates"]], [1, 2])
        self.assertTrue(all(c["program_count"] == 0
                            for c in res2["candidates"]))

    def test_nested_rootfs_candidates_are_deduped(self):
        root = os.path.join(self.tmp, "nested")
        inner = os.path.join(root, "wrapper", "squashfs-root")
        for sub in ("bin", "etc", "lib"):
            os.makedirs(os.path.join(inner, sub))
        _write(os.path.join(inner, "bin", "busybox"), b"\x7fELFxxxx")
        hits = U._find_rootfs_candidates(root)
        self.assertEqual(len(hits), 1)
        self.assertEqual(os.path.abspath(hits[0]), os.path.abspath(inner))
        self.assertEqual(os.path.abspath(U._narrow_single_wrapper(root)),
                         os.path.abspath(inner))

    def test_attempt_records_missing_tools_and_timeout(self):
        def all_missing(tool, image, outdir, timeout=600):
            return {"ok": False, "started": False, "missing": True,
                    "error": f"没装 {tool}", "file_count": 0,
                    "candidate_roots": []}

        with patch.object(U, "_run_tool", side_effect=all_missing):
            res = U.unpack(self.image, os.path.join(self.tmp, "missing"),
                           chat=lambda *_a, **_k: PLAN,
                           log=lambda *_a: None)
        self.assertEqual(res["status"], "missing_tools")
        self.assertTrue(all(a["missing"] for a in res["attempts"]))
        self.assertTrue(all(not a["started"] for a in res["attempts"]))
        self.assertIn("缺工具", recover.diagnosis_markdown(
            os.path.join(self.tmp, "missing"), {}, res))

        def timeout_tool(tool, image, outdir, timeout=600):
            if tool == "7z":
                return _fake_tool(image, outdir, mode="timeout")
            return {"ok": False, "started": False, "missing": True,
                    "error": "missing", "file_count": 0, "candidate_roots": []}

        with patch.object(U, "_run_tool", side_effect=timeout_tool):
            res2 = U.unpack(self.image, os.path.join(self.tmp, "timeout"),
                            chat=lambda *_a, **_k: PLAN,
                            log=lambda *_a: None)
        self.assertTrue(any(a["timeout"] for a in res2["attempts"]))
        self.assertIn("超时", recover.diagnosis_markdown(
            os.path.join(self.tmp, "timeout"), {}, res2))


if __name__ == "__main__":
    unittest.main()
