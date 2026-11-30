"""VMware Linux 来宾使用的独立标准库脚本。"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            h.update(block)
    return h.hexdigest()


def main(folder, qemu, session):
    os.chdir(folder)
    binary = folder / "busybox"
    libraries = folder / "libraries.tgz"
    root = folder / "root"
    result = {"session": session, "ok": False, "program_sha256": digest(binary),
              "libraries_sha256": digest(libraries)}

    def run(*args):
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            process = subprocess.run(["timeout", "-k", "1", "8", *map(str, args)],
                                     stdin=subprocess.DEVNULL, stdout=output,
                                     stderr=errors, check=False)
            output.seek(0)
            errors.seek(0)
            return (process.returncode, output.read(8192).decode("utf-8", errors="replace"),
                    errors.read(2048).decode("utf-8", errors="replace"))

    try:
        root.mkdir()
        with tarfile.open(libraries) as archive:
            for member in archive:
                target = (root / member.name).resolve()
                if not member.isfile() or root not in target.parents:
                    raise ValueError("库文件包包含不支持的条目")
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as source, target.open("xb") as dest:
                    shutil.copyfileobj(source, dest)
        binary.chmod(0o700)
        code, version, _ = run(qemu, "--version")
        if code or not version.strip():
            raise ValueError("来宾中无法运行配置的 QEMU")
        result["qemu_version"] = version.splitlines()[0][:160]
        prefix = (qemu, "-L", root, binary)
        help_code, banner, help_err = run(*prefix, "--help")
        match = re.search(r"(?m)^BusyBox v[\w.+-]+(?: \([^\r\n)]*\))?", banner + "\n" + help_err)
        result["help_exit"] = help_code
        result["output"] = match.group(0)[:200] if match else ""
        code, echoed, error = run(*prefix, "echo", session)
        result["echo_exit"] = code
        result["echo_matched"] = code == 0 and echoed.rstrip("\r\n") == session
        if not result["echo_matched"]:
            detail = " ".join((echoed or error).split())[:120]
            raise ValueError(f"BusyBox echo 未返回本次校验值（退出码 {code}，输出 {detail or '空'}）")
        result["ok"] = True
    except (ValueError, OSError, tarfile.TarError) as exc:
        result["reason"] = str(exc)[:240]
    (folder / "result.json").write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main(Path(__file__).resolve().parent, sys.argv[1], sys.argv[2])
