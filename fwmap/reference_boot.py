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



def interpret(result, export, run):
    if (result.get("schema") != 1 or result.get("kind") != "rv64-reference-result"
            or run.get("mode") != "rv64-reference" or run.get("run_id") != export.get("run_id")
            or any(result.get(k) != export.get(k) for k in ("run_id", "bundle_id", "manifest_sha256"))
            or result.get("files") != FILES or export.get("machine") != CONFIG
            or result.get("emulator") != "TinyEMU 2019-12-21"
            or not re.fullmatch("[0-9a-f]{64}", str(result.get("emulator_sha256", "")))):
        raise ValueError("整机结果与本次参考板导出不匹配")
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
            "binary": "TinyEMU 2019-12-21", "operation": {"path": "127.0.0.1:8080/health.txt",
            "basis": "在客体内启动 BusyBox httpd，通过回环地址读取本次执行的标记"},
            "observation_ok": len(lines) == 3, "result": {"text": detail},
            "checks": checks, "evidence": {"path": f"offline/evidence/{execution}/log.html"}}


def attach(outdir, result, digest, export, run):
    from . import observation as ob, verdict

    root = Path(outdir)
    rec = interpret(result, export, run)
    execution = result["execution_id"]
    receipt = root / "offline/executions" / (execution + ".json")
    duplicate = receipt.exists()
    if duplicate and ob._load_json(receipt).get("sha256") != digest:
        raise ValueError("同一执行编号对应不同的回传包")
    history = run.get("executions", {})
    if execution in history:
        if history[execution] != digest:
            raise ValueError("执行摘要冲突")
        return {"status": "duplicate", "execution_id": execution}
    evidence = root / rec["evidence"]["path"]
    evidence.parent.mkdir(parents=True, exist_ok=True)
    receipt.parent.mkdir(parents=True, exist_ok=True)
    def publish_json(path, data):
        tmp = Path(ob._tmp_path(str(path)))
        try:
            ob._write_json(tmp, data)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    receipt_data = {"sha256": digest, "result": {k: result[k] for k in (
        "execution_id", "lines", "reason", "emulator", "emulator_sha256", "files")}}
    publish_json(receipt, receipt_data)
    text = evidence.with_suffix(".txt")
    text.write_text("\n".join(c["text"] for c in rec["checks"]) + "\n", encoding="utf-8")
    with text.open("a", encoding="utf-8") as fh:
        fh.write(f"模拟器 TinyEMU 2019-12-21 · SHA-256 {result['emulator_sha256']}\n")
        fh.write("RV64 · 128 MiB · 磁盘快照 · 仅客体回环网络\n")
        for name, checksum in FILES.items():
            fh.write(f"{name} · SHA-256 {checksum}\n")
    verdict.render_material(str(text), str(evidence), title=rec["title"])
    run.update(offline_import={"execution_id": execution}, offline_observations=[rec],
               executions={**history, execution: digest},
               status="completed" if rec["observation_ok"] else "partial")
    page_rec = dict(rec, evidence=rec["evidence"]["path"])
    home = root / "体检报告.html"
    tmp = Path(ob._tmp_path(str(home)))
    try:
        tmp.write_text(ob._share_html(run, export, [page_rec], {}, {}), encoding="utf-8")
        os.replace(tmp, home)
    finally:
        tmp.unlink(missing_ok=True)
    publish_json(root / "run.json", run)
    return {"status": "imported", "execution_id": execution}


if __name__ == "__main__":
    guest_main()
