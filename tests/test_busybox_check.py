import contextlib
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import busybox_check, busybox_guest  # noqa: E402


class BusyBoxCheckTest(unittest.TestCase):
    def test_guest_checks_stdout_even_with_diagnostics(self):
        def invoke(argv, *, stdout, stderr, **kwargs):
            if argv[-1] == "--version":
                stdout.write(b"qemu-mips version 6.2\n")
            elif argv[-1] == "--help":
                stderr.write(b"BusyBox v1.01 (test build) multi-call binary\n")
            else:
                stderr.write(b"loader diagnostic\n")
                stdout.write(echo)
            return busybox_guest.subprocess.CompletedProcess(argv, 0)

        for echo, expected in ((b"this-run\n", True), (b"previous-run\n", False)):
            with self.subTest(echo=echo), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp).resolve()
                (folder / "busybox").write_bytes(b"firmware program")
                with tarfile.open(folder / "libraries.tgz", "w:gz"):
                    pass
                with contextlib.chdir(folder), patch.object(busybox_guest.subprocess, "run", invoke):
                    busybox_guest.main(folder, "qemu", "this-run")
                result = json.loads((folder / "result.json").read_text(encoding="utf-8"))
                self.assertEqual(result["ok"], expected)
                self.assertEqual(result["output"], "BusyBox v1.01 (test build)")

    def test_layout_survives_missing_program(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "var").touch()
            result = busybox_check.check(tmp, cfg={})
            self.assertFalse(result["ok"])
            self.assertEqual(result["layout"]["var"], "普通文件")
            self.assertEqual(result["layout"]["var/etc/nvram.conf"], "未找到")

    def test_library_hash_depends_on_bundle_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib").mkdir()
            library = root / "lib/libtest.so"
            library.write_bytes(b"original")
            def bundle(name):
                path = root / name
                busybox_check._library_bundle(root, path)
                return path.read_bytes()
            first = bundle("first.tgz")
            os.utime(library, (1234, 1234))
            self.assertEqual(first, bundle("second.tgz"))
            library.write_bytes(b"changed")
            self.assertNotEqual(first, bundle("third.tgz"))
