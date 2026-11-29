"""在用户已有的 Linux VM 里做正常观察（只读运行，不改固件）。

设计：
- 配置放 `data/vm.json`（不含密码；密码从环境变量读，名字写在配置里）；
- 用 VMware 自带的 `vmrun` 把程序和相关库送进去、跑一次、把输出取回来；
- 观察只回答「这个程序在这个环境里正常启动并报告了什么」，不改变静态结论。

没有配置、VM 不可达或架构不支持时，`available()` 返回原因，调用方降级为静态报告。
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT_CONFIG = os.path.join(ROOT, "data", "vm.json")

# 程序架构 → 来宾里的 qemu
QEMU = {"mips": "/usr/bin/qemu-mips-static",
        "mipsel": "/usr/bin/qemu-mipsel-static",
        "arm": "/usr/bin/qemu-arm-static",
        "aarch64": "/usr/bin/qemu-aarch64-static",
        "x86_64": "/usr/bin/qemu-x86_64-static"}


def load_config(path: str | None = None) -> dict:
    p = path or os.environ.get("FWMAP_VM_CONFIG") or DEFAULT_CONFIG
    try:
        with open(p, encoding="utf-8-sig") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        return {}
    cfg["_path"] = p
    # 本机私有配置（含密码）单独放一个文件，不进版本库
    local = os.path.join(os.path.dirname(p), "vm.local.json")
    try:
        with open(local, encoding="utf-8-sig") as fh:
            cfg.update(json.load(fh) or {})
        cfg["_local"] = local
    except (OSError, ValueError):
        pass
    return cfg


def _pass(cfg: dict) -> str:
    return (os.environ.get(cfg.get("password_env") or "FWMAP_VM_PASS", "")
            or str(cfg.get("password") or ""))


def available(cfg: dict | None = None) -> tuple[bool, str]:
    """能不能用：文件、密码、vmrun 都要在。返回 (可用, 原因)。"""
    cfg = load_config() if cfg is None else cfg
    if not cfg:
        return False, "没有配置 VM（data/vm.json 缺失）"
    vmx = cfg.get("vmx") or ""
    if not vmx or not os.path.isfile(vmx):
        return False, f"VM 不存在：{vmx or '未配置'}"
    if not _pass(cfg):
        return False, f"没有设置密码环境变量 {cfg.get('password_env') or 'FWMAP_VM_PASS'}"
    if not _vmrun_path(cfg):
        return False, "找不到 vmrun（VMware Workstation 未安装？）"
    return True, ""


def _vmrun_path(cfg: dict) -> str:
    p = cfg.get("vmrun") or ""
    if p and os.path.isfile(p):
        return p
    for c in (r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe",
              r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"):
        if os.path.isfile(c):
            return c
    return ""


def _vmrun(cfg: dict, args: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    cmd = [_vmrun_path(cfg), "-T", cfg.get("type") or "ws",
           "-gu", cfg.get("guest_user") or "ubuntu",
           "-gp", _pass(cfg)] + args
    return subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


def _digest(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _bundle(rootfs: str, out_tgz: str) -> str:
    """把 lib / usr/lib 打包，供 -L 当 sysroot 用。"""
    with tarfile.open(out_tgz, "w:gz") as tf:
        for rel in ("lib", "usr/lib"):
            src = os.path.join(rootfs, *rel.split("/"))
            if os.path.isdir(src):
                tf.add(src, arcname=rel)
    return out_tgz


def probe(cfg: dict | None = None) -> dict:
    """环境是否就绪：系统、qemu 路径。"""
    cfg = load_config() if cfg is None else cfg
    ok, why = available(cfg)
    if not ok:
        return {"ok": False, "reason": why}
    try:
        r = _vmrun(cfg, ["runProgramInGuest", cfg["vmx"], "/bin/sh", "-c",
                         "uname -sr > /tmp/fwmap-probe; "
                         "ls /usr/bin/qemu-mips-static /usr/bin/qemu-mipsel-static "
                         "2>/dev/null >> /tmp/fwmap-probe"])
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "reason": f"调用 vmrun 失败：{exc}"}
    if r.returncode != 0:
        return {"ok": False, "reason": (r.stderr or r.stdout or "").strip()[:200]}
    host_out = os.path.join(tempfile.gettempdir(), "fwmap-probe.out")
    r2 = _vmrun(cfg, ["copyFileFromGuestToHost", cfg["vmx"], "/tmp/fwmap-probe", host_out])
    if r2.returncode != 0:
        return {"ok": False, "reason": "取不回探测结果"}
    lines = [x.strip() for x in open(host_out, encoding="utf-8", errors="replace")
             if x.strip()]
    return {"ok": True, "system": lines[0] if lines else "",
            "qemu": [x for x in lines[1:] if x.startswith("/")], "reason": ""}


def observe_elf(rootfs: str, elf_rel: str, arch: str, args: list[str] | None = None,
                cfg: dict | None = None, workdir: str | None = None) -> dict:
    """把 rootfs 里的一个 ELF 送进 VM 跑一次，取回输出。

    返回 {ok, program, arch, cmd, output, exit_hint, image_sha256, reason}。
    只运行指定程序、只取标准输出；不改固件、不联网。
    """
    cfg = load_config() if cfg is None else cfg
    ok, why = available(cfg)
    if not ok:
        return {"ok": False, "reason": why}
    qemu = (cfg.get("qemu") or {}).get(arch) or QEMU.get(arch, "")
    if not qemu:
        return {"ok": False, "reason": f"不支持的程序架构：{arch}"}

    src = os.path.join(rootfs, *elf_rel.split("/"))
    if not os.path.isfile(src):
        return {"ok": False, "reason": f"rootfs 里没有这个文件：{elf_rel}"}

    work = workdir or tempfile.mkdtemp(prefix="fwmap-vm-")
    os.makedirs(work, exist_ok=True)
    tgz = os.path.join(work, "libs.tgz")
    _bundle(rootfs, tgz)
    host_out = os.path.join(work, "obs.out")
    argv = " ".join(args or [])
    try:
        _vmrun(cfg, ["copyFileFromHostToGuest", cfg["vmx"], src, "/tmp/fwprog"])
        _vmrun(cfg, ["copyFileFromHostToGuest", cfg["vmx"], tgz, "/tmp/fwlibs.tgz"])
        cmd = ("rm -rf /tmp/fwroot; mkdir -p /tmp/fwroot; "
               "tar -xzf /tmp/fwlibs.tgz -C /tmp/fwroot 2>/dev/null; "
               "chmod +x /tmp/fwprog; "
               f"{qemu} -L /tmp/fwroot /tmp/fwprog {argv} > /tmp/fwobs.out 2>&1")
        r = _vmrun(cfg, ["runProgramInGuest", cfg["vmx"], "/bin/sh", "-c", cmd])
        if r.returncode != 0:
            return {"ok": False, "reason": (r.stderr or r.stdout or "").strip()[:200]}
        r2 = _vmrun(cfg, ["copyFileFromGuestToHost", cfg["vmx"], "/tmp/fwobs.out",
                          host_out])
        if r2.returncode != 0:
            return {"ok": False, "reason": "取不回运行输出"}
        out = open(host_out, encoding="utf-8", errors="replace").read()
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "reason": f"VM 执行失败：{exc}"}
    return {"ok": True, "program": elf_rel, "arch": arch,
            "cmd": f"{qemu} -L <rootfs> {elf_rel} {argv}".strip(),
            "output": out.strip()[:2000],
            "image_sha256": _digest(tgz),
            "session": os.path.basename(work), "reason": ""}


def main(argv=None) -> int:
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    cfg = load_config()
    if not argv:
        print(json.dumps(probe(cfg), ensure_ascii=False, indent=1))
        return 0 if probe(cfg).get("ok") else 2
    rootfs, elf, arch = argv[0], argv[1], argv[2] if len(argv) > 2 else "mips"
    res = observe_elf(rootfs, elf, arch, argv[3:], cfg=cfg)
    print(json.dumps(res, ensure_ascii=False, indent=1))
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())
