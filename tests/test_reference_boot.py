"""RV64 参考板回传与部分完成状态。"""
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fwmap import observation, offline_runner, reference_boot as ref


class ReferenceBootTests(unittest.TestCase):
    def test_ordered_evidence_and_import(self):
        execution = "1" * 32
        kernel = "[    0.243] VFS: Mounted root (ext2 filesystem) on device 254:0."
        body = "FWMAP-RV64-" + execution
        self.assertEqual(ref.select_lines(body + "\n" + kernel + "\nPID1=init\n~ # " + body,
                                          execution), [kernel, "PID1=init"])
        export = {"kind": "rv64-reference", "machine": ref.CONFIG,
                  "run_id": "run1", "bundle_id": "rv64-run1", "manifest_sha256": "a" * 64}
        result = dict(export, kind="rv64-reference-result", schema=1, files=ref.FILES,
                      emulator="TinyEMU 2019-12-21", emulator_sha256="0" * 64,
                      execution_id=execution, lines=[kernel, "PID1=init"], reason="timeout")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "offline").mkdir()
            observation._write_json(root / "offline/export.json", export)
            observation._write_json(root / "run.json", {"mode": "rv64-reference", "run_id": "run1"})
            pkg = root / "result.tar.gz"
            offline_runner._package(result, [], pkg)
            self.assertEqual(observation.attach(tmp, str(pkg))["status"], "imported")
            state = json.loads((root / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(state["status"], "partial")
            home = (root / "体检报告.html").read_text(encoding="utf-8")
            for item in ("2/3", "等待超时", "PID1=init", "未取得该阶段证据", "#L3"):
                self.assertIn(item, home)
            self.assertEqual(observation.attach(tmp, str(pkg))["status"], "duplicate")
            share = root / "share.zip"
            observation.share(tmp, str(share))
            with zipfile.ZipFile(share) as z:
                evidence = json.loads(z.read("manifest.json"))["checks"][0]["evidence"]
                self.assertIn(evidence, z.namelist())
                self.assertIn(evidence + "#L2", z.read("index.html").decode())
            before = (root / "run.json").read_bytes()
            for changed in (dict(result, run_id="wrong"), dict(result, lines=result["lines"] + [body])):
                offline_runner._package(changed, [], pkg)
                with self.assertRaises(ValueError):
                    observation.attach(tmp, str(pkg))
            self.assertEqual(before, (root / "run.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
