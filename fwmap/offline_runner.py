"""VM 侧离线观察执行器：只跑服务/请求/日志，不下结论。

这个文件会被复制进 observation bundle 的 `runner/run_observation.py`，
只依赖 Python 标准库、`unshare`、`chroot` 和 VM 里已有的 qemu-static。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from datetime import datetime
from pathlib import Path

RESULT_SCHEMA = 1
RUNNER_VERSION = "1"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical(data: dict) -> bytes:
    return json.dumps(data, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _manifest_digest(manifest: dict) -> str:
    clean = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return hashlib.sha256(_canonical(clean)).hexdigest()


def _load_manifest(bundle: Path) -> dict:
    path = bundle / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(manifest, dict):
        raise ValueError("manifest.json 不是对象")
    if manifest.get("schema") != 1:
        raise ValueError("manifest schema 不匹配")
    got = str(manifest.get("manifest_sha256") or "")
    want = _manifest_digest(manifest)
    if got != want:
        raise ValueError("manifest 摘要不匹配")
    return manifest


def _verify_checksums(bundle: Path) -> None:
    path = bundle / "checksums.sha256"
    if not path.is_file():
        raise ValueError("缺少 checksums.sha256")
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise ValueError("checksums.sha256 格式不对")
        digest, rel = parts
        if rel.startswith("/") or ".." in Path(rel).parts:
            raise ValueError(f"checksums 里有不安全路径：{rel}")
        target = bundle / rel
        if not target.is_file():
            raise ValueError(f"checksums 指向的文件不存在：{rel}")
        if _sha256(target) != digest:
            raise ValueError(f"文件摘要不匹配：{rel}")


def _qemu_path(arch: str) -> str:
    for name in (f"qemu-{arch}-static", f"qemu-{arch}"):
        found = shutil.which(name)
        if found:
            return found
        for prefix in ("/usr/bin/", "/usr/local/bin/"):
            path = prefix + name
            if os.path.isfile(path):
                return path
    return ""


def _doctor(bundle: Path, manifest: dict) -> int:
    ok = True
    print(f"bundle: {manifest.get('bundle_id')}")
    print(f"python: {sys.version.split()[0]}")
    if sys.version_info < (3, 10):
        print("[!] 需要 Python 3.10+")
        ok = False
    for tool in ("unshare", "chroot"):
        path = shutil.which(tool) or (f"/usr/sbin/{tool}" if os.path.isfile(f"/usr/sbin/{tool}") else "")
        print(f"{tool}: {path or 'MISSING'}")
        ok = bool(path) and ok
    for arch in (manifest.get("requires") or {}).get("qemu") or []:
        path = _qemu_path(str(arch))
        print(f"qemu-{arch}: {path or 'MISSING'}  {_qemu_version(str(arch))}")
        ok = bool(path) and ok
    target = manifest.get("target") or {}
    print(f"arch: {target.get('arch')}  endian: {target.get('endianness')}")
    binary = str(target.get("binary") or "")
    want = str(target.get("binary_sha256") or "")
    got = _binary_sha(bundle / "input" / "rootfs.tar.gz",
                      bundle / "unpacked", binary)
    print(f"target: {binary}  sha={got[:16]}…  "
          f"{'OK' if got == want else 'MISMATCH'}")
    ok = bool(got == want) and ok
    try:
        _verify_checksums(bundle)
        print("checksums: OK")
    except ValueError as exc:
        print(f"checksums: {exc}")
        ok = False
    need = int((manifest.get("requires") or {}).get("disk_mb") or 0)
    free = shutil.disk_usage(bundle).free // (1024 * 1024)
    print(f"disk: {free} MiB free, {need} MiB required")
    if need and free < need:
        ok = False
    print("结论：" + ("可以运行" if ok else "还有缺项"))
    return 0 if ok else 2


def _tar_read_member(tgz: Path, binary: str) -> bytes:
    rel = binary.lstrip("/")
    with tarfile.open(tgz, "r:*") as archive:
        for member in archive.getmembers():
            name = member.name.lstrip("./")
            if name == rel:
                stream = archive.extractfile(member)
                return stream.read() if stream else b""
    return b""


def _binary_sha(tgz: Path, root: Path, binary: str) -> str:
    path = root / binary.lstrip("/")
    if path.is_file():
        return _sha256(path)
    data = _tar_read_member(tgz, binary)
    return hashlib.sha256(data).hexdigest() if data else ""


def _qemu_version(arch: str) -> str:
    path = _qemu_path(arch)
    if not path:
        return "MISSING"
    try:
        out = subprocess.run([path, "--version"], capture_output=True,
                             text=True, timeout=5)
        return (out.stdout or out.stderr or "").strip().splitlines()[0][:160]
    except (OSError, subprocess.SubprocessError):
        return path


def _run_profile(bundle: Path, manifest: dict, entry: dict,
                 work: Path, log, timeout: float = 300.0) -> dict:
    name = str(entry.get("name") or "")
    profile_path = bundle / "input" / "profiles" / f"{name}.json"
    if not profile_path.is_file():
        raise ValueError(f"缺少 profile：{name}")
    if _sha256(profile_path) != str(entry.get("sha256") or ""):
        raise ValueError(f"profile 摘要不匹配：{name}")
    session = uuid.uuid4().hex
    result_path = work / f"{name}.json"
    runner_log = work / f"{name}-runner.log"
    rootfs_tgz = bundle / "input" / "rootfs.tar.gz"
    cmd = [sys.executable, str(bundle / "runner" / "webcheck_guest.py"),
           str(work), str(rootfs_tgz), str(profile_path), session,
           str(result_path)]
    env = dict(os.environ)
    env.pop("IN_NS", None)
    started = datetime.now().astimezone().isoformat(timespec="seconds")
    with open(runner_log, "wb") as stream:
        try:
            completed = subprocess.run(cmd, cwd=str(bundle), env=env,
                                       stdin=subprocess.DEVNULL,
                                       stdout=stream, stderr=subprocess.STDOUT,
                                       timeout=timeout)
            code = completed.returncode
            error = None if code == 0 else f"执行器退出码 {code}"
        except subprocess.TimeoutExpired:
            code = -1
            error = "执行器超时（300 秒）"
        except (OSError, ValueError) as exc:
            code = -1
            error = f"{type(exc).__name__}: {exc}"[:200]
    if result_path.is_file():
        try:
            guest = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            guest = {"session": session, "outcome": "not_run", "complete": False,
                     "reason": f"结果读取失败：{type(exc).__name__}"}
    else:
        guest = {"session": session, "outcome": "not_run", "complete": False,
                 "reason": error or "执行器没有写回结果"}
    guest["guest_session"] = session
    guest["runner_exit"] = code
    if error and not guest.get("reason"):
        guest["reason"] = error
    return {
        "name": name,
        "version": entry.get("version"),
        "sha256": entry.get("sha256"),
        "digest": entry.get("digest"),
        "started_at": started,
        "finished_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "guest_session": session,
        "runner_exit": code,
        "result": guest,
    }


def _package(result: dict, logs: list[Path], output: Path) -> None:
    fd, temporary = tempfile.mkstemp(dir=output.parent, suffix=".part")
    try:
        with os.fdopen(fd, "wb") as stream:
            _write_package(result, logs, output.name, stream)
        os.replace(temporary, output)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _write_package(result: dict, logs: list[Path], filename: str, stream) -> None:
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        data = json.dumps(result, ensure_ascii=False, indent=1).encode("utf-8")
        info = tarfile.TarInfo("result.json")
        info.size = len(data)
        info.mode = 0o644
        import io
        archive.addfile(info, io.BytesIO(data))
        for path in logs:
            if not path.is_file():
                continue
            arc = f"logs/{path.name}"
            info = tarfile.TarInfo(arc)
            info.size = path.stat().st_size
            info.mode = 0o644
            with path.open("rb") as stream:
                archive.addfile(info, stream)
        readme = ("fwmap 离线观察结果。\n"
                  "在主机执行：python -m fwmap observation attach <原输出目录> "
                  + filename + "\n\n"
                  "注意：result.json 含原始采集字段（collected），"
                  "用于主机判断归属；这是受限传输包，不要随报告分享。\n").encode("utf-8")
        info = tarfile.TarInfo("README.txt")
        info.size = len(readme)
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(readme))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="fwmap 离线动态观察执行器")
    parser.add_argument("--bundle", default=".", help="bundle 目录")
    parser.add_argument("--out", help="结果包输出路径")
    parser.add_argument("--doctor", action="store_true", help="只检查环境")
    parser.add_argument("--with-logs", action="store_true",
                        help="把服务/执行器原始日志也放进结果包（默认不放）")
    parser.add_argument("--timeout", type=float, default=300.0,
                        help="单次执行总超时秒数（默认 300）")
    args = parser.parse_args(argv)
    bundle = Path(args.bundle).resolve()
    try:
        manifest = _load_manifest(bundle)
        _verify_checksums(bundle)
    except ValueError as exc:
        print(f"[!] 包校验失败：{exc}", file=sys.stderr)
        return 2
    if args.doctor:
        return _doctor(bundle, manifest)

    target = manifest.get("target") or {}
    arch = str(target.get("arch") or "mips")
    if not _qemu_path(arch):
        print(f"[!] 找不到 qemu-{arch}-static", file=sys.stderr)
        return 2
    started = datetime.now().astimezone().isoformat(timespec="seconds")
    work = Path(tempfile.mkdtemp(prefix="fwmap-observer-"))
    profiles = []
    logs: list[Path] = []
    try:
        for entry in manifest.get("profiles") or []:
            print(f"[*] 执行 {entry.get('name')} …", flush=True)
            one = _run_profile(bundle, manifest, entry, work, print,
                               timeout=args.timeout)
            profiles.append(one)
            for log_name in (f"{entry.get('name')}-runner.log", "httpd.log"):
                path = work / log_name
                if path.is_file():
                    logs.append(path)
            for extra in work.glob("*.extra.log"):
                logs.append(extra)
        binary_sha = _binary_sha(bundle / "input" / "rootfs.tar.gz",
                                 work / "root", str(target.get("binary") or ""))
        status = ("completed" if profiles and all(
            p["result"].get("outcome") not in (None, "not_run")
            for p in profiles) else "partial")
        result = {
            "schema": RESULT_SCHEMA,
            "kind": "observation-result",
            "bundle_id": manifest.get("bundle_id"),
            "manifest_sha256": manifest.get("manifest_sha256"),
            "run_id": manifest.get("run_id"),
            "execution_id": uuid.uuid4().hex,
            "runner_version": RUNNER_VERSION,
            "started_at": started,
            "finished_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "status": status,
            "environment": {
                "python": sys.version.split()[0],
                "platform": platform.platform(),
                "qemu": _qemu_version(arch),
            },
            "target": {"binary": target.get("binary"),
                       "binary_sha256": binary_sha},
            "profiles": profiles,
        }
        if not args.out:
            args.out = str(bundle.parent /
                           f"observation-result-{manifest.get('bundle_id')}.tar.gz")
        output = Path(args.out)
        output.parent.mkdir(parents=True, exist_ok=True)
        _package(result, logs if args.with_logs else [], output)
        print(f"[+] 结果包：{output}")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
