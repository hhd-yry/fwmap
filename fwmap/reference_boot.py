"""固定 TinyEMU RV64 参考板的离线包与冷启动记录。"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

BOARD = "TinyEMU RV64（官方 Linux 样例）"
FILES = {
    "bbl64.bin": "293610cea7af6c75e4a8337e16c0d62834becbf31ffd9cca35e0c211602349db",
    "kernel-riscv64.bin": "293aef345c8e996320de4ca7fc87ff48155a183b3dde00d2f269c8e461b067c5",
    "root-riscv64.bin": "04c4e67351934c3b81602698adf56f39961f53fe630f2920ad15bc9c12da971b",
}
CONFIG = {"version": 1, "machine": "riscv64", "memory_size": 128,
          "bios": "bbl64.bin", "kernel": "kernel-riscv64.bin",
          "cmdline": "console=hvc0 root=/dev/vda rw",
          "drive0": {"file": "root-riscv64.bin"}}
IDS = ("kernel", "userspace", "http")
LABELS = ("内核挂载根文件系统", "用户空间 PID 1 就绪", "客体本地 HTTP 读取")
KERNEL = r"\[\s*\d+\.\d+\] VFS: Mounted root \(ext2 filesystem\) on device 254:0\."


def pack(assets, outdir):
    from . import observation as ob

    dest = Path(outdir).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        raise ValueError("请为整机参考板选择新的输出目录")
    run_id = uuid.uuid4().hex
    bundle_id = "rv64-" + run_id
    manifest = {"schema": 1, "kind": "rv64-reference", "run_id": run_id,
                "bundle_id": bundle_id, "target": {"model": BOARD, "arch": "riscv64",
                "binary": "kernel-riscv64.bin", "binary_sha256": FILES["kernel-riscv64.bin"]},
                "files": FILES, "machine": CONFIG}
    manifest["manifest_sha256"] = ob.manifest_digest(manifest)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        stage = Path(tmp, "report")
        (stage / "offline").mkdir(parents=True)
        bundle = Path(tmp, bundle_id)
        bundle.mkdir()
        with tarfile.open(assets, "r:*") as archive:
            for name, digest in FILES.items():
                member = archive.getmember("diskimage-linux-riscv-2018-09-23/" + name)
                if not member.isfile() or member.size > 64 << 20:
                    raise ValueError("参考客体文件无效：" + name)
                data = archive.extractfile(member).read()
                if hashlib.sha256(data).hexdigest() != digest:
                    raise ValueError("参考客体摘要不符：" + name)
                (bundle / name).write_bytes(data)
        shutil.copyfile(__file__, bundle / "reference_boot.py")
        shutil.copyfile(Path(__file__).with_name("offline_runner.py"), bundle / "offline_runner.py")
        ob._write_json(bundle / "manifest.json", manifest)
        (bundle / "run.sh").write_text(
            '#!/bin/sh\ncd "$(dirname "$0")" || exit 1\nexec python3 reference_boot.py "$@"\n',
            encoding="ascii", newline="\n")
        ob._write_checksums(bundle)
        archive_name = bundle_id + ".tar.gz"
        digest = ob._write_tar(bundle, str(stage / archive_name), bundle_id)
        ob._write_json(stage / "offline/export.json",
                       dict(manifest, bundle=archive_name, bundle_sha256=digest))
        ob._write_json(stage / "run.json", {"run_id": run_id, "status": "pending",
                                            "mode": "rv64-reference"})
        stage.rename(dest)
    return dest / archive_name


def select_lines(serial, execution):
    """只保留与三个阶段完全匹配的串口行，顺序必须与启动过程一致。"""
    expected = (KERNEL, "PID1=init", "FWMAP-RV64-" + execution)
    selected = []
    for line in serial.replace("\r", "").splitlines():
        if re.fullmatch(expected[len(selected)], line):
            selected.append(line)
            if len(selected) == len(expected):
                break
    return selected


def observe(emulator, cfg, execution):
    import select

    commands = (
        "stty -echo\n"
        "printf '\\nPID1=%s\\n' \"$(cat /proc/1/comm)\"\n"
        "busybox ifconfig lo 127.0.0.1 up\n"
        "mkdir -p /tmp/fwmap-www\n"
        f"echo FWMAP-RV64-{execution} > /tmp/fwmap-www/health.txt\n"
        "busybox httpd -p 127.0.0.1:8080 -h /tmp/fwmap-www && "
        "body=$(busybox wget -q -O - http://127.0.0.1:8080/health.txt) && "
        "printf '\\n%s\\n' \"$body\"\n"
        "printf '\\nPROBE_FINISHED\\n'\n")
    output = bytearray()
    sent = False
    reason = "timeout"
    p = subprocess.Popen([emulator, str(cfg)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            ready, _, _ = select.select([p.stdout], [], [], 0.25)
            if not ready:
                continue
            block = os.read(p.stdout.fileno(), 8192)
            if not block:
                reason = "exited"
                break
            output.extend(block)
            if len(output) > 1 << 20:
                reason = "output_limit"
                break
            if not sent and b"~ # " in output:
                try:
                    p.stdin.write(commands.encode("ascii"))
                    p.stdin.flush()
                except BrokenPipeError:
                    reason = "exited"
                    break
                sent = True
            if b"\nPROBE_FINISHED\n" in output.replace(b"\r", b""):
                reason = "probe_finished"
                break
    finally:
        p.kill()
        p.wait()
        p.stdin.close()
        p.stdout.close()
    return select_lines(output.decode("utf-8", "replace"), execution), reason


def guest_main():
    import offline_runner as runner

    parser = argparse.ArgumentParser()
    parser.add_argument("--temu", default="temu", help="TinyEMU 2019-12-21 可执行文件")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    runner._verify_checksums(root)
    manifest = json.loads((root / "manifest.json").read_text())
    if (runner._manifest_digest(manifest) != manifest["manifest_sha256"]
            or manifest["machine"] != CONFIG or manifest["files"] != FILES):
        raise ValueError("参考客体档案不匹配")
    for name, digest in FILES.items():
        if runner._sha256(root / name) != digest:
            raise ValueError("客体文件摘要不符：" + name)
    version = subprocess.run([args.temu, "-h"], capture_output=True, timeout=10)
    if b"temu version 2019-12-21," not in version.stdout:
        raise ValueError("需要 TinyEMU 2019-12-21")
    executable = shutil.which(args.temu)
    execution = uuid.uuid4().hex
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp, "board.cfg")
        for name in FILES:
            (cfg.parent / name).symlink_to(root / name)
        cfg.write_text(json.dumps(CONFIG))
        lines, reason = observe(executable, cfg, execution)
    result = {key: manifest[key] for key in ("bundle_id", "run_id", "manifest_sha256")}
    result.update(schema=1, kind="rv64-reference-result", execution_id=execution,
                  files=FILES, emulator="TinyEMU 2019-12-21",
                  emulator_sha256=runner._sha256(Path(executable)), lines=lines, reason=reason)
    runner._package(result, [], args.out.resolve())
    print(f"{len(lines)}/3 stages, {reason}, execution {execution}")



KNOWN_EMULATOR_SHA256 = "0834b0af80937c22f7979920ce7f9c12ad7b68c2f419dfcbbcfde17a9eb93146"
EMULATOR = "TinyEMU 2019-12-21"


def _manifest_view(export: dict) -> dict:
    """export.json 在原始清单之外另带 bundle 字段；重算摘要前先还原。"""
    return {k: v for k, v in export.items()
            if k not in ("bundle", "bundle_sha256", "bundle_bytes", "exported_at")}


def _verify_export(export: dict) -> dict:
    from . import observation as ob
    if not isinstance(export, dict):
        raise ValueError("导出清单不是对象")
    view = _manifest_view(export)
    want = str(export.get("manifest_sha256") or "")
    if not re.fullmatch("[0-9a-f]{64}", want) or ob.manifest_digest(view) != want:
        raise ValueError("导出清单字段 manifest_sha256 不一致"
                         "（主机记录与重算值不同）")
    if view.get("machine") != CONFIG:
        raise ValueError("导出清单字段 machine 与参考板不符")
    if view.get("files") != FILES:
        raise ValueError("导出清单字段 files 与参考板不符")
    return view


CONFLICT_REASONS = (
    "原导出包摘要不符",
    "包内 manifest 与主机清单摘要不一致",
    "原导出包 manifest 摘要不一致",
    "原导出包的板型或 files 不符",
    "原导出包的运行号或 bundle 号不符",
    "原导出包缺少客体文件",
    "原导出包客体文件摘要不符",
    "原导出包成员过多",
    "原导出包里没有唯一的 manifest.json",
    "原导出包里的 manifest.json",
)
UNVERIFIED_REASONS = (
    "导出清单缺少有效的 bundle_sha256",
    "导出清单没有原导出包",
    "找不到原导出包",
    "原导出包不可核对",
)


def _bundle_manifest(outdir: str, export: dict):
    """核对原导出包：摘要、包内 manifest/files 与实际内核文件。"""
    from . import observation as ob
    name = str(export.get("bundle") or "")
    if not name:
        return None, "导出清单没有原导出包"
    path = Path(name)
    if not path.is_absolute():
        path = Path(outdir) / name
    if not path.is_file():
        return None, "找不到原导出包"
    expected = str(export.get("bundle_sha256") or "")
    if not re.fullmatch("[0-9a-f]{64}", expected):
        return None, "导出清单缺少有效的 bundle_sha256"
    actual = ob._sha256_path(path)
    if actual != expected:
        return None, "原导出包摘要不符"
    try:
        with tarfile.open(path, "r:*") as archive:
            members = archive.getmembers()
            if len(members) > 128:
                return None, "原导出包成员过多"
            manifests = [m for m in members if m.isfile()
                         and (m.name == "manifest.json"
                              or m.name.endswith("/manifest.json"))]
            if len(manifests) != 1:
                return None, "原导出包里没有唯一的 manifest.json"
            info = manifests[0]
            if info.size > 1 << 20:
                return None, "原导出包里的 manifest.json 过大"
            stream = archive.extractfile(info)
            raw = stream.read((1 << 20) + 1) if stream else b""
            if len(raw) > 1 << 20:
                return None, "原导出包里的 manifest.json 过大"
            manifest = json.loads(raw)
            if not isinstance(manifest, dict):
                return None, "原导出包里的 manifest.json 不是对象"
            if manifest.get("machine") != CONFIG or manifest.get("files") != FILES:
                return None, "原导出包的板型或 files 不符"
            if (manifest.get("run_id") != export.get("run_id")
                    or manifest.get("bundle_id") != export.get("bundle_id")):
                return None, "原导出包的运行号或 bundle 号不符"
            if ob.manifest_digest(manifest) != manifest.get("manifest_sha256"):
                return None, "原导出包 manifest 摘要不一致"
            if str(manifest.get("manifest_sha256") or "") != str(
                    export.get("manifest_sha256") or ""):
                return None, "包内 manifest 与主机清单摘要不一致"
            found = {}
            for member in members:
                base = member.name.rsplit("/", 1)[-1]
                if base in FILES and member.isfile() and member.size <= 64 << 20:
                    found.setdefault(base, member)
            for fname, digest in FILES.items():
                member = found.get(fname)
                if not member:
                    return None, "原导出包缺少客体文件：" + fname
                data = archive.extractfile(member).read()
                if hashlib.sha256(data).hexdigest() != digest:
                    return None, "原导出包客体文件摘要不符：" + fname
    except (OSError, tarfile.TarError, ValueError, AttributeError) as exc:
        return None, f"原导出包不可核对：{type(exc).__name__}: {exc}"
    return manifest, ""


def target_view(outdir: str, export: dict) -> dict:
    """返回页面使用的 target 副本；旧样例从原导出包补文件名和内核摘要。"""
    target = dict(export.get("target") or {})
    manifest, reason = _bundle_manifest(outdir, export)
    if manifest:
        if target.get("binary") and target.get("binary_sha256"):
            target.setdefault("source", "导出清单")
        else:
            files = manifest.get("files") or {}
            target["binary"] = "kernel-riscv64.bin"
            target["binary_sha256"] = str(files.get("kernel-riscv64.bin") or "")
            target["source"] = "原导出包"
            target["note"] = "由原导出包 manifest/files 与实际内核文件核对"
        return target
    target["source"] = "未核对"
    target["note"] = reason or "原导出包不可核对"
    if reason and (reason.startswith(CONFLICT_REASONS)
                   or not reason.startswith(UNVERIFIED_REASONS)):
        target["source"] = "冲突"
        target["conflict"] = reason
    return target


def interpret(result, export, run, outdir: str | None = None):
    from . import observation as ob
    view = _verify_export(export)
    if (result.get("schema") != 1 or result.get("kind") != "rv64-reference-result"
            or run.get("mode") != "rv64-reference" or run.get("run_id") != view.get("run_id")
            or any(str(result.get(k) or "") != str(view.get(k) or "")
                   for k in ("run_id", "bundle_id", "manifest_sha256"))
            or result.get("files") != FILES
            or result.get("emulator") != EMULATOR):
        raise ValueError("整机结果与本次参考板导出不匹配")
    if outdir and export.get("bundle"):
        view = target_view(outdir, export)
        if view.get("conflict"):
            raise ValueError("原导出包未通过核对：" + str(view.get("note") or "清单不一致"))
    emu_sha = str(result.get("emulator_sha256") or "")
    if not re.fullmatch("[0-9a-f]{64}", emu_sha):
        raise ValueError("模拟器摘要格式无效")
    emulator_verified = emu_sha == KNOWN_EMULATOR_SHA256
    execution = result.get("execution_id")
    if not isinstance(execution, str) or not re.fullmatch("[0-9a-f]{32}", execution):
        raise ValueError("整机执行编号无效")
    lines = result.get("lines")
    reasons = {"probe_finished": "探测结束", "exited": "模拟器退出",
               "timeout": "等待超时", "output_limit": "串口输出达到上限"}
    if (result.get("reason") not in reasons or not isinstance(lines, list)
            or len(lines) > 3 or any(not isinstance(s, str) or len(s) > 160 for s in lines)
            or select_lines("\n".join(lines), execution) != lines):
        raise ValueError("整机阶段记录无效")
    checks = []
    for i, (key, label) in enumerate(zip(IDS, LABELS)):
        fact = lines[i] if i < len(lines) else "未取得该阶段证据"
        checks.append({"id": key, "text": label + " · " + fact, "line": i + 1})
    detail = f"取得 {len(lines)}/3 段证据，{reasons[result['reason']]}"
    return {"id": "rv64-boot", "kind": "machine", "title": BOARD + "整机冷启动",
            "binary": EMULATOR, "operation": {"path": "127.0.0.1:8080/health.txt",
            "basis": "在客体内启动 BusyBox httpd，通过回环地址读取本次执行的标记"},
            "observation_ok": len(lines) == 3, "result": {"text": detail},
            "checks": checks, "evidence": {"path": f"offline/evidence/{execution}/log.html"},
            "emulator_sha256": emu_sha,
            "emulator_verified": emulator_verified,
            "emulator_source": ("已登记构建" if emulator_verified
                                else "未与登记构建核对")}


def _evidence_text(run, rec, execution, result, target) -> str:
    lines = [str(c.get("text") or "") for c in (rec.get("checks") or [])]
    lines.append("")
    lines.append(f"运行号（run_id）：{run.get('run_id') or ''}")
    lines.append(f"离线执行号：{execution}")
    emu = str(result.get("emulator_sha256") or rec.get("emulator_sha256") or "")
    if not emu:
        emu_source = "当时未记录"
    else:
        emu_source = (rec.get("emulator_source")
                      or ("已登记构建" if emu == KNOWN_EMULATOR_SHA256
                          else "未与登记构建核对"))
    lines.append(f"模拟器 {EMULATOR} · SHA-256 {emu or '未记录'} · {emu_source}")
    lines.append("RV64 · 128 MiB · 磁盘快照 · 仅客体回环网络")
    for name, checksum in FILES.items():
        lines.append(f"{name} · SHA-256 {checksum}")
    lines.append(f"构建来源：{target.get('source') or '导出清单'}")
    if target.get("note"):
        lines.append(f"构建说明：{target['note']}")
    done = sum(1 for c in (rec.get("checks") or [])
               if "未取得该阶段证据" not in str(c.get("text") or ""))
    total = len(rec.get("checks") or []) or 3
    refs = [f"L{c.get('line')}" for c in (rec.get("checks") or [])
            if c.get("line") and "未取得该阶段证据" not in str(c.get("text") or "")]
    lines.append(f"证据行号：{'、'.join(refs) if refs else '无'}")
    lines.append(f"证据范围：阶段摘录（{done}/{total}）；完整串口上下文未随旧包保存。")
    return "\n".join(lines) + "\n"


def render_evidence(rec: dict, run: dict, execution: str, result: dict,
                    target: dict, dest_dir: str) -> str:
    """在分享临时目录重建 RV64 证据，不读取或改写原归档。"""
    from . import verdict
    os.makedirs(dest_dir, exist_ok=True)
    txt = os.path.join(dest_dir, "log.txt")
    html = os.path.join(dest_dir, "log.html")
    with open(txt, "w", encoding="utf-8") as fh:
        fh.write(_evidence_text(run, rec, execution, result, target))
    verdict.render_material(txt, html, title=rec.get("title") or "整机冷启动")
    return "log.html"


def _write_evidence(root: Path, rec: dict, run: dict, execution: str,
                    result: dict, target: dict) -> Path:
    from . import observation as ob, verdict
    evidence = root / rec["evidence"]["path"]
    text = evidence.with_suffix(".txt")
    evidence.parent.mkdir(parents=True, exist_ok=True)
    tmp_text = Path(ob._tmp_path(str(text)))
    tmp_html = Path(ob._tmp_path(str(evidence)))
    try:
        tmp_text.write_text(_evidence_text(run, rec, execution, result, target),
                            encoding="utf-8")
        verdict.render_material(str(tmp_text), str(tmp_html), title=rec["title"])
        os.replace(tmp_text, text)
        os.replace(tmp_html, evidence)
    finally:
        tmp_text.unlink(missing_ok=True)
        tmp_html.unlink(missing_ok=True)
    return evidence


def _write_json_atomic(path: Path, data: dict) -> None:
    from . import observation as ob
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(ob._tmp_path(str(path)))
    try:
        ob._write_json(tmp, data)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _reference_files_ok(root: Path, rec: dict, execution: str) -> bool:
    evidence = root / rec["evidence"]["path"]
    return (evidence.is_file() and evidence.with_suffix(".txt").is_file()
            and (root / "体检报告.html").is_file())


def _refresh_home(root: Path, run: dict, export: dict, rec: dict,
                  result_sha: str = "") -> None:
    from . import observation as ob
    target = target_view(str(root), export)
    export_view = dict(export, target=target, result_sha256=result_sha)
    completion = ob._completion(run)
    run["completion"] = completion
    if run.get("status") in ("completed", "partial"):
        run["status"] = completion["status"]
    page_rec = dict(rec, evidence=(rec.get("evidence") or {}).get("path")
                    if isinstance(rec.get("evidence"), dict) else rec.get("evidence"))
    home = root / "体检报告.html"
    tmp = Path(ob._tmp_path(str(home)))
    try:
        tmp.write_text(ob._share_html(run, export_view, [page_rec], {}, {},
                                      completion=completion),
                       encoding="utf-8")
        os.replace(tmp, home)
    finally:
        tmp.unlink(missing_ok=True)
    _write_json_atomic(root / "run.json", run)


def refresh_report(outdir: str) -> dict:
    """重建旧 RV64 首页和证据页；不改 export.json / executions 收据。"""
    from . import observation as ob
    root = Path(outdir)
    run = ob._load_json(str(root / "run.json"))
    export = ob._load_json(str(root / "offline/export.json"))
    _verify_export(export)
    obs = run.get("offline_observations") or []
    if not obs:
        raise ValueError("没有可刷新的整机观察记录")
    rec = obs[0]
    execution = str((run.get("offline_import") or {}).get("execution_id")
                    or rec.get("execution") or "")
    if not execution:
        raise ValueError("缺少离线执行号")
    receipt_path = root / "offline/executions" / (execution + ".json")
    receipt = ob._load_json(str(receipt_path)) if receipt_path.is_file() else {}
    result = receipt.get("result") or {}
    if receipt.get("sha256"):
        history = dict(run.get("executions") or {})
        history.setdefault(execution, receipt["sha256"])
        run["executions"] = history
    target = target_view(str(root), export)
    _write_evidence(root, rec, run, execution, result, target)
    _refresh_home(root, run, export, rec,
                  str(receipt.get("sha256") or receipt.get("result_sha256") or ""))
    return {"path": str(root / "体检报告.html"), "execution_id": execution,
            "status": run.get("status"), "target_source": target.get("source")}


def attach(outdir, result, digest, export, run):
    from . import observation as ob

    root = Path(outdir)
    rec = interpret(result, export, run, outdir=str(root))
    execution = result["execution_id"]
    receipt = root / "offline/executions" / (execution + ".json")
    receipt_data = ob._load_json(str(receipt)) if receipt.is_file() else {}
    if receipt_data and str(receipt_data.get("sha256") or "") != digest:
        raise ValueError("同一执行编号对应不同的回传包")
    history = run.get("executions", {})
    if not isinstance(history, dict):
        raise ValueError("运行记录里的执行历史格式不对")
    if execution in history and str(history[execution]) != digest:
        raise ValueError("执行摘要冲突")
    target = target_view(str(root), export)
    export_view = dict(export, target=target)
    files_ok = _reference_files_ok(root, rec, execution)
    receipt_ok = bool(receipt_data) and str(receipt_data.get("sha256") or "") == digest
    if execution in history and receipt_ok and files_ok:
        return {"status": "duplicate", "execution_id": execution}
    repair = bool(receipt_data) or execution in history
    if not repair and receipt.is_file():
        repair = True
    current = str((run.get("offline_import") or {}).get("execution_id") or "")
    # 新执行号应成为当前页；只有已在历史中的旧执行号才是「恢复旧材料」。
    is_current = execution not in history or not current or current == execution

    _write_evidence(root, rec, run, execution, result, target)
    if is_current:
        run.update(offline_import={"execution_id": execution},
                   offline_observations=[rec],
                   executions={**history, execution: digest},
                   status="completed" if rec["observation_ok"] else "partial")
        _refresh_home(root, run, export, rec, digest)
    receipt_data = {
        "sha256": digest,
        "result": {k: result[k] for k in (
            "execution_id", "lines", "reason", "emulator", "emulator_sha256", "files")},
        "published": True,
        "repaired": bool(repair),
    }
    _write_json_atomic(receipt, receipt_data)
    return {"status": "repaired" if repair else "imported",
            "execution_id": execution}


if __name__ == "__main__":
    guest_main()
