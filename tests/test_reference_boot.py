"""RV64 参考板回传、部分完成状态与重导修复。"""
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fwmap import observation, offline_runner, reference_boot as ref


KERNEL = "[    0.198575] VFS: Mounted root (ext2 filesystem) on device 254:0."


def make_export(run_id="run1", target=None):
    export = {
        "schema": 1,
        "kind": "rv64-reference",
        "machine": ref.CONFIG,
        "run_id": run_id,
        "bundle_id": "rv64-" + run_id,
        "target": target or {"model": ref.BOARD, "arch": "riscv64"},
        "files": ref.FILES,
    }
    export["manifest_sha256"] = observation.manifest_digest(export)
    return export


def make_result(export, execution, lines, emulator_sha=ref.KNOWN_EMULATOR_SHA256):
    return dict(export, kind="rv64-reference-result", schema=1, files=ref.FILES,
                emulator=ref.EMULATOR, emulator_sha256=emulator_sha,
                execution_id=execution, lines=lines, reason="probe_finished")


class ReferenceBootTests(unittest.TestCase):
    def _attach(self, tmp, export, result):
        root = Path(tmp)
        (root / "offline").mkdir(exist_ok=True)
        observation._write_json(root / "offline/export.json", export)
        observation._write_json(root / "run.json",
                                {"mode": "rv64-reference", "run_id": export["run_id"]})
        pkg = root / "result.tar.gz"
        offline_runner._package(result, [], pkg)
        return pkg

    def test_partial_status_and_repair(self):
        execution = "1" * 32
        body = "FWMAP-RV64-" + execution
        self.assertEqual(ref.select_lines(
            body + "\n" + KERNEL + "\nPID1=init\n~ # " + body, execution),
            [KERNEL, "PID1=init"])
        export = make_export()
        result = make_result(export, execution, [KERNEL, "PID1=init"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = self._attach(tmp, export, result)
            self.assertEqual(observation.attach(tmp, str(pkg))["status"], "imported")
            state = json.loads((root / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(state["status"], "partial")
            self.assertEqual(state["completion"]["label"], "部分完成（2/3）")
            pkg_sha = observation._sha256_path(pkg)
            home = (root / "体检报告.html").read_text(encoding="utf-8")
            for item in ("TinyEMU 2019-12-21 整机模拟（RISC-V RV64）",
                         "部分完成（2/3）", "PID1=init",
                         "未取得该阶段证据", "构建摘要未核对",
                         "VM 回传结果包 SHA-256", pkg_sha,
                         "模拟器构建", ref.KNOWN_EMULATOR_SHA256,
                         "已登记构建"):
                self.assertIn(item, home)
            self.assertNotIn("log.html#L3", home)
            self.assertNotIn("qemu-user", home)

            # 首页或证据页被删掉后，同一回传包应能补齐，而不是只报 duplicate。
            (root / "体检报告.html").unlink()
            self.assertEqual(observation.attach(tmp, str(pkg))["status"], "repaired")
            self.assertTrue((root / "体检报告.html").is_file())
            (root / "offline/evidence" / execution / "log.html").unlink()
            self.assertEqual(observation.attach(tmp, str(pkg))["status"], "repaired")
            self.assertTrue((root / "offline/evidence" / execution / "log.html").is_file())
            self.assertEqual(observation.attach(tmp, str(pkg))["status"], "duplicate")

            share = root / "share.zip"
            observation.share(tmp, str(share))
            with zipfile.ZipFile(share) as z:
                manifest = json.loads(z.read("manifest.json"))
                page = z.read("index.html").decode()
                self.assertEqual(manifest["status"], "partial")
                self.assertEqual(manifest["method"],
                                 "TinyEMU 2019-12-21 整机模拟（RISC-V RV64）")
                self.assertEqual(manifest["target"]["source"], "未核对")
                self.assertEqual(manifest["result_sha256"], pkg_sha)
                self.assertEqual(manifest["receipt_sha256"], pkg_sha)
                self.assertIn("VM 回传结果包 SHA-256", page)
                self.assertIn(pkg_sha, page)
                self.assertIn("部分完成（2/3）", page)
                self.assertIn("模拟器构建", page)
                self.assertIn(ref.KNOWN_EMULATOR_SHA256, page)
                self.assertIn("已登记构建", page)
                self.assertNotIn("qemu-user", page)
                self.assertNotIn("#L3", page)
                evidence = manifest["checks"][0]["evidence"]
                self.assertIn(evidence, z.namelist())

            before = (root / "run.json").read_bytes()
            for changed in (dict(result, run_id="wrong"),
                            dict(result, lines=result["lines"] + ["FWMAP-RV64-extra"])):
                offline_runner._package(changed, [], pkg)
                with self.assertRaises(ValueError):
                    observation.attach(tmp, str(pkg))
            self.assertEqual(before, (root / "run.json").read_bytes())

    def test_complete_status_and_manifest_guard(self):
        execution = "2" * 32
        target = {"model": ref.BOARD, "arch": "riscv64",
                  "binary": "kernel-riscv64.bin",
                  "binary_sha256": ref.FILES["kernel-riscv64.bin"]}
        export = make_export(target=target)
        result = make_result(export, execution, [
            KERNEL, "PID1=init", "FWMAP-RV64-" + execution])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = self._attach(tmp, export, result)
            self.assertEqual(observation.attach(tmp, str(pkg))["status"], "imported")
            state = json.loads((root / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(state["completion"]["label"], "完成（3/3）")
            home = (root / "体检报告.html").read_text(encoding="utf-8")
            self.assertIn("完成（3/3）", home)
            self.assertIn("log.html#L3", home)
            self.assertTrue(ref.interpret(result, export,
                                          {"mode": "rv64-reference", "run_id": "run1"})
                            ["emulator_verified"])
            self.assertFalse(ref.interpret(
                dict(result, emulator_sha256="1" * 64), export,
                {"mode": "rv64-reference", "run_id": "run1"})["emulator_verified"])
            bad = dict(export, manifest_sha256="a" * 64)
            with self.assertRaises(ValueError):
                ref.interpret(result, bad,
                              {"mode": "rv64-reference", "run_id": "run1"})

    def test_share_and_attach_reject_changed_host_manifest(self):
        target = {"model": ref.BOARD, "arch": "riscv64",
                  "binary": "kernel-riscv64.bin",
                  "binary_sha256": ref.FILES["kernel-riscv64.bin"]}
        export = make_export(target=target)
        execution = "4" * 32
        result = make_result(export, execution, [
            KERNEL, "PID1=init", "FWMAP-RV64-" + execution])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = self._attach(tmp, export, result)
            observation.attach(tmp, str(pkg))
            good = root / "share.zip"
            observation.share(tmp, str(good))
            before_zip = good.read_bytes()
            before_run = (root / "run.json").read_bytes()
            bad = json.loads(json.dumps(export))
            bad["machine"]["memory_size"] = 64
            observation._write_json(root / "offline/export.json", bad)
            with self.assertRaisesRegex(ValueError, "manifest_sha256"):
                observation.attach(tmp, str(pkg))
            with self.assertRaisesRegex(ValueError, "manifest_sha256"):
                observation.share(tmp, str(good))
            self.assertEqual(good.read_bytes(), before_zip)
            self.assertEqual((root / "run.json").read_bytes(), before_run)

    def test_emulator_status_on_home_and_missing_record(self):
        target = {"model": ref.BOARD, "arch": "riscv64",
                  "binary": "kernel-riscv64.bin",
                  "binary_sha256": ref.FILES["kernel-riscv64.bin"]}
        export = make_export(target=target)
        rec = {
            "id": "rv64-boot", "title": "整机冷启动",
            "emulator_sha256": "f" * 64,
            "emulator_source": "未与登记构建核对",
            "checks": [], "result": {"text": "取得 3/3 段证据"},
        }
        page = observation._share_html(
            {"run_id": "run1", "status": "partial",
             "offline_import": {"execution_id": "5" * 32}},
            dict(export, target=export["target"]), [rec], {})
        self.assertIn("模拟器构建", page)
        self.assertIn("f" * 64, page)
        self.assertIn("未与登记构建核对", page)
        # 旧记录没有模拟器摘要：写「当时未记录」，不能写「已登记」。
        old = dict(rec)
        old.pop("emulator_sha256")
        old.pop("emulator_source")
        page = observation._share_html(
            {"run_id": "run1", "status": "partial",
             "offline_import": {"execution_id": "5" * 32}},
            dict(export, target=export["target"]), [old], {})
        self.assertIn("模拟器构建", page)
        self.assertIn("当时未记录", page)

    def test_missing_guest_member_is_conflict(self):
        target = {"model": ref.BOARD, "arch": "riscv64",
                  "binary": "kernel-riscv64.bin",
                  "binary_sha256": ref.FILES["kernel-riscv64.bin"]}
        export = make_export(target=target)
        execution = "9" * 32
        result = make_result(export, execution, [
            KERNEL, "PID1=init", "FWMAP-RV64-" + execution])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = self._attach(tmp, export, result)
            observation.attach(tmp, str(pkg))
            # 原导出包只带 manifest、缺少客体文件：这是冲突，不是「未核对」。
            manifest = dict(export)
            data = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
            import io
            with tarfile.open(root / "bad.tar.gz", "w:gz") as archive:
                info = tarfile.TarInfo("rv64-bad/manifest.json")
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            bad = dict(export, bundle="bad.tar.gz",
                       bundle_sha256=observation._sha256_path(root / "bad.tar.gz"))
            view = ref.target_view(tmp, bad)
            self.assertEqual(view["source"], "冲突")
            self.assertIn("缺少客体文件", view.get("conflict") or "")
            with self.assertRaisesRegex(ValueError, "缺少客体文件"):
                ref.interpret(result, bad,
                              {"mode": "rv64-reference", "run_id": "run1"},
                              outdir=tmp)
            observation._write_json(root / "offline/export.json", bad)
            with self.assertRaisesRegex(ValueError, "缺少客体文件"):
                observation.share(tmp, str(root / "share-bad.zip"))
            context = self.assertRaisesRegex(ValueError, "缺少客体文件")
            with context:
                observation.attach(tmp, str(pkg))

    def test_newer_execution_keeps_current_home(self):
        target = {"model": ref.BOARD, "arch": "riscv64",
                  "binary": "kernel-riscv64.bin",
                  "binary_sha256": ref.FILES["kernel-riscv64.bin"]}
        export = make_export(target=target)
        a, b = "a" * 32, "b" * 32
        result_a = make_result(export, a, [
            KERNEL, "PID1=init", "FWMAP-RV64-" + a])
        result_b = make_result(export, b, [
            KERNEL, "PID1=init", "FWMAP-RV64-" + b])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "offline").mkdir()
            observation._write_json(root / "offline/export.json", export)
            observation._write_json(root / "run.json",
                                    {"mode": "rv64-reference", "run_id": "run1"})
            pkg_a, pkg_b = root / "a.tar.gz", root / "b.tar.gz"
            offline_runner._package(result_a, [], pkg_a)
            offline_runner._package(result_b, [], pkg_b)
            self.assertEqual(observation.attach(tmp, str(pkg_a))["status"], "imported")
            self.assertEqual(observation.attach(tmp, str(pkg_b))["status"], "imported")
            state = json.loads((root / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(state["offline_import"]["execution_id"], b)
            self.assertEqual(set(state["executions"]), {a, b})
            before = (root / "体检报告.html").read_bytes()
            (root / "offline/evidence" / a / "log.html").unlink()
            self.assertEqual(observation.attach(tmp, str(pkg_a))["status"], "repaired")
            self.assertEqual((root / "体检报告.html").read_bytes(), before)
            state = json.loads((root / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(state["offline_import"]["execution_id"], b)
            self.assertEqual(set(state["executions"]), {a, b})

    def test_missing_digest_and_manifest_conflict(self):
        target = {"model": ref.BOARD, "arch": "riscv64",
                  "binary": "kernel-riscv64.bin",
                  "binary_sha256": ref.FILES["kernel-riscv64.bin"]}
        export = make_export(target=target)
        result = make_result(export, "3" * 32, [
            KERNEL, "PID1=init", "FWMAP-RV64-" + "3" * 32])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bundle.tar.gz").write_bytes(b"dummy")
            missing = dict(export, bundle="bundle.tar.gz")
            # 缺少整包登记摘要：不冒充“已核对”，但允许保留观察。
            ref.interpret(result, missing,
                          {"mode": "rv64-reference", "run_id": "run1"},
                          outdir=tmp)
            view = ref.target_view(tmp, missing)
            self.assertEqual(view["source"], "未核对")
            self.assertIn("bundle_sha256", view["note"])
            page = observation._share_html(
                {"run_id": "run1", "status": "partial",
                 "offline_import": {"execution_id": "3" * 32}},
                dict(missing, target=view), [], {})
            self.assertIn("构建摘要未核对", page)
            self.assertIn("bundle_sha256", page)

            # 两份清单各自有效但彼此不同：必须报冲突。
            manifest = dict(export)
            manifest["target"] = {"model": "other", "arch": "riscv64"}
            manifest["manifest_sha256"] = observation.manifest_digest(manifest)
            with tarfile.open(root / "b.tar.gz", "w:gz") as archive:
                data = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
                info = tarfile.TarInfo("rv64-test/manifest.json")
                info.size = len(data)
                import io
                archive.addfile(info, io.BytesIO(data))
            bad = dict(export, bundle="b.tar.gz",
                       bundle_sha256=observation._sha256_path(root / "b.tar.gz"))
            with self.assertRaises(ValueError):
                ref.interpret(result, bad,
                              {"mode": "rv64-reference", "run_id": "run1"},
                              outdir=tmp)
            view = ref.target_view(tmp, bad)
            self.assertEqual(view["source"], "冲突")
            self.assertIn("manifest", view["conflict"])

    def test_old_target_backfill(self):
        with patch.object(ref, "_bundle_manifest",
                          return_value=({"files": ref.FILES}, "")):
            target = ref.target_view(
                "unused", {"kind": "rv64-reference",
                           "target": {"model": ref.BOARD, "arch": "riscv64"}})
        self.assertEqual(target["binary"], "kernel-riscv64.bin")
        self.assertEqual(target["binary_sha256"], ref.FILES["kernel-riscv64.bin"])
        self.assertEqual(target["source"], "原导出包")


if __name__ == "__main__":
    unittest.main()
