"""检查解包副本，并在已配置的 VMware 来宾中读取 BusyBox 版本、验证 echo。"""
from __future__ import annotations

import gzip
import json
import os
import stat
import subprocess
import tarfile
import tempfile
import uuid
from pathlib import Path

from . import vm
from .elf import ELFError, read_elf


RUNTIMES = {
    (8, 32, ">"): "mips", (8, 32, "<"): "mipsel", (40, 32, "<"): "arm",
    (183, 64, "<"): "aarch64", (62, 64, "<"): "x86_64",
}


def _layout(root: Path) -> dict:
    result = {}
    for name in ("var", "dev/null", "etc/nvram.default", "var/etc/nvram.conf"):
        try:
            path = root / name
            if not path.parent.resolve().is_relative_to(root):
                result[name] = "上级链接指向目录外"
                continue
            mode = path.lstat().st_mode
        except (FileNotFoundError, NotADirectoryError):
            result[name] = "未找到"
            continue
        except (RuntimeError, OSError):
            result[name] = "无法读取"
            continue
        result[name] = next((label for test, label in (
            (stat.S_ISLNK, "符号链接"), (stat.S_ISDIR, "目录"),
            (stat.S_ISCHR, "字符设备"), (stat.S_ISREG, "普通文件"),
        ) if test(mode)), "其他文件类型")
    return result


def _library_bundle(root: Path, dest: Path) -> None:
    # 将根目录内的库文件及其别名存为普通文件，避免把宿主路径或设备节点送进 VM。
    with dest.open("wb") as output, gzip.GzipFile(filename="", fileobj=output, mode="wb",
            mtime=0) as compressed, tarfile.open(fileobj=compressed, mode="w|") as archive:
        for name in ("lib", "usr/lib"):
            folder = root / name
            if not folder.resolve().is_relative_to(root):
                raise ValueError(f"{name} 指向解包目录外")
            for directory, subdirs, files in os.walk(folder):
                subdirs.sort()
                for filename in sorted(files):
                    path = Path(directory) / filename
                    target = path.resolve()
                    if target.is_relative_to(root) and target.is_file():
                        member = tarfile.TarInfo(path.relative_to(root).as_posix())
                        with target.open("rb") as stream:
                            member.size = os.fstat(stream.fileno()).st_size
                            archive.addfile(member, stream)


def check(rootfs: str, cfg: dict | None = None) -> dict:
    root = Path(rootfs).resolve()
    result = {"ok": False, "program": "bin/busybox", "layout": _layout(root)}
    try:
        program = (root / "bin/busybox").resolve()
        if not program.is_relative_to(root) or not program.is_file():
            raise ValueError("解包目录内未找到 bin/busybox")
        with program.open("rb") as stream:
            info = read_elf(stream.read(64))
        result["program_sha256"] = vm._digest(str(program))
        arch = RUNTIMES.get((info.machine_id, info.bits, info.endian))
        if not arch:
            raise ValueError(f"尚未支持 {info.arch} {info.bits} 位（字节序 {info.endian}）")
        result["arch"] = arch
        cfg = vm.load_config() if cfg is None else cfg
        ready, why = vm.available(cfg)
        if not ready:
            raise ValueError(why)
        qemu = (cfg.get("qemu") or {}).get(arch) or vm.QEMU[arch]
        with tempfile.TemporaryDirectory(prefix="fwmap-check-") as local:
            _observe(program, root, Path(local), cfg, qemu, result)
    except (ELFError, ValueError, RuntimeError) as exc:
        result["reason"] = str(exc)
    except (OSError, subprocess.SubprocessError) as exc:
        # TimeoutExpired 的命令行中含 VM 认证参数，不把它写入报告。
        result["reason"] = f"运行检查未完成（{type(exc).__name__}）"
    return result


def _observe(program, root, local, cfg, qemu, result):
    session = uuid.uuid4().hex
    guest = "/tmp/fwmap-check-" + session
    vmx = cfg["vmx"]
    bundle = local / "libraries.tgz"
    _library_bundle(root, bundle)
    result.update(session=session, libraries_sha256=vm._digest(str(bundle)))

    def call(action, *args):
        completed = vm._vmrun(cfg, [action, vmx, *map(str, args)])
        if completed.returncode:
            # vmrun 自身的报错可能回显命令行。只保留动作和返回码。
            raise ValueError(f"VMware {action} 失败（{completed.returncode}），请检查虚拟机电源和来宾工具")

    call("createDirectoryInGuest", guest)
    try:
        for source, filename in ((program, "busybox"), (bundle, "libraries.tgz"),
                                 (Path(__file__).with_name("busybox_guest.py"), "check.py")):
            call("copyFileFromHostToGuest", source, f"{guest}/{filename}")
        call("runProgramInGuest", "/usr/bin/python3", guest + "/check.py", qemu, session)
        output = local / "result.json"
        call("copyFileFromGuestToHost", guest + "/result.json", output)
        with output.open("rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384:
            raise ValueError("来宾返回的检查记录过大")
        observation = json.loads(raw)
        if not isinstance(observation, dict) or any(observation.get(k) != result[k] for k in
                ("session", "program_sha256", "libraries_sha256")):
            raise ValueError("来宾返回的运行编号或文件摘要不匹配")
        for field in ("output", "qemu_version", "help_exit", "echo_exit", "echo_matched"):
            if field in observation:
                result[field] = observation[field]
        result["ok"] = observation.get("ok") is True and observation.get("echo_matched") is True
        if not result["ok"]:
            result["reason"] = str(observation.get("reason") or "来宾未完成 echo 校验")[:240]
        result["image_sha256"] = result["libraries_sha256"]  # 兼容旧版库包摘要字段
    finally:
        try:
            call("deleteDirectoryInGuest", guest)
        except (ValueError, OSError, subprocess.SubprocessError):
            result["cleanup_note"] = f"来宾临时目录待清理：{guest}"
