"""解包隔离：上一次的 .extracted 不能当成本次结果。"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import health, unpack  # noqa: E402


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def rootfs(path):
    os.makedirs(os.path.join(path, "bin"), exist_ok=True)
    os.makedirs(os.path.join(path, "etc"), exist_ok=True)
    with open(os.path.join(path, "bin", "busybox"), "wb") as fh:
        fh.write(b"\x7fELF")


def main() -> int:
    ok = True
    tmp = tempfile.mkdtemp(prefix="fwmap-unpack-iso-")
    image = os.path.join(tmp, "note.bin")
    with open(image, "w", encoding="utf-8") as fh:
        fh.write("this is not firmware")
    stale = os.path.join(tmp, "previous.extracted")
    rootfs(stale)

    real_run = unpack.subprocess.run
    real_find = unpack.find_tool
    try:
        unpack.find_tool = lambda name: "fake-tool"

        def fail(cmd, **_kw):
            return subprocess.CompletedProcess(cmd, 1, b"", b"not a firmware")

        unpack.subprocess.run = fail
        out = os.path.join(tmp, "rootfs", "7z")
        res = unpack._run_tool("7z", image, out)
        ok &= check("failed tool does not pick a sibling .extracted",
                    res["ok"] is False, res)
        ok &= check("failed tool leaves no accepted rootfs",
                    not os.path.isdir(os.path.join(out, "bin")), out)

        def success_7z(cmd, **_kw):
            outdir = next((x[2:] for x in cmd if str(x).startswith("-o")), "")
            if outdir:
                rootfs(outdir)
            return subprocess.CompletedProcess(cmd, 0, b"ok", b"")

        unpack.subprocess.run = success_7z
        res = unpack._run_tool("7z", image, out)
        ok &= check("successful tool accepts its own output",
                    res["ok"] is True and res["dir"] == out, res)

        def success_binwalk(cmd, **_kw):
            target = cmd[-1]
            extracted = target + ".extracted"
            rootfs(extracted)
            return subprocess.CompletedProcess(cmd, 0, b"ok", b"")

        unpack.subprocess.run = success_binwalk
        out2 = os.path.join(tmp, "rootfs", "binwalk")
        res = unpack._run_tool("binwalk", image, out2)
        ok &= check("binwalk output is tied to this run",
                    res["ok"] is True and res["dir"] == out2
                    and os.path.isdir(os.path.join(out2, "bin")), res)
        ok &= check("stale sibling is untouched",
                    os.path.isdir(os.path.join(stale, "bin")), stale)

        # 目录输入复用输出目录：旧 unpack.json 的镜像名不能出现在新首页
        case = os.path.join(tmp, "report")
        current = os.path.join(tmp, "current-root")
        rootfs(current)
        os.makedirs(case, exist_ok=True)
        with open(os.path.join(case, "report.json"), "w", encoding="utf-8") as fh:
            import json
            json.dump({"rootfs": current, "binaries": [], "dyn_requested": False,
                       "stats": {"chains": 0, "kept": 0, "known": 0,
                                 "confirmed": 0, "elapsed": 1.0}}, fh)
        with open(os.path.join(case, "run.json"), "w", encoding="utf-8") as fh:
            import json
            json.dump({"input": current, "input_kind": "dir",
                       "started_at": "2026-12-02 16:00:00",
                       "status": "completed"}, fh)
        with open(os.path.join(case, "unpack.json"), "w", encoding="utf-8") as fh:
            import json
            json.dump({"image": "prior-image.bin", "rootfs": stale}, fh)
        home = health.build(case)
        ok &= check("directory input ignores stale unpack.json image",
                    "prior-image.bin" not in home
                    and os.path.basename(current) in home, home[:500])

        # 外部 rootfs 不伪装成输出目录内；跨盘不抛 ValueError
        external = health._rootfs_line(stale, case)
        ok &= check("external rootfs says it is external",
                    "使用所选的外部解包目录" in external, external)
        inside = os.path.join(case, "rootfs", "7z")
        line = health._rootfs_line(inside, case)
        ok &= check("inside rootfs gets a relative path",
                    "rootfs/7z" in line and "本输出目录内" in line, line)
        if os.name == "nt":
            cross = health._rootfs_line("W:\\firmware\\rootfs", "C:\\out")
            ok &= check("cross-drive rootfs does not raise",
                        "使用所选的外部解包目录" in cross, cross)
    finally:
        unpack.subprocess.run = real_run
        unpack.find_tool = real_find
        shutil.rmtree(tmp, ignore_errors=True)

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
