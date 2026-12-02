"""规则取证：把登记好的检查项在真实固件里落成材料。

一条检查（`data/checks/*.json`）声明：
- 目标程序（相对路径 + SHA-256，确保是同一构建）；
- 要检查的函数（地址/名字）；
- 要求（字段、必须遮盖、来源）；
- 规则（目前支持 `log.redaction`）。

取证只做三件事：反编译目标函数、写要求、写绑定来源。运行日志（正常操作产生
的那一份）由同一检查的 `collect.log` 声明；没有采集到时，裁决里会写成缺口，
不会假装运行过。

材料落到 `<输出目录>/materials/<检查 id>/`，后续与手工材料走同一条裁决路径。
"""
from __future__ import annotations

import glob
import hashlib
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK_DIR = os.path.join(ROOT, "data", "checks")


def _digest(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class _Strings:
    """把反编译里没还原的 DAT_/PTR_ 常量按 ELF 段映射还原成字符串。

    Ghidra 的脚本只会还原「直接指向字符串」的常量；像
    `printf(DAT_00048e50, ...)` 这种「常量存的是字符串指针」的情况会留在
    C 里，导致规则看不到 `Password=%s`。这里补一层：按程序头把虚拟地址映射
    回文件，先试直接读字符串，再试解一次指针。
    """

    def __init__(self, path: str):
        with open(path, "rb") as fh:
            self.data = fh.read()
        self.segments = self._segments()
        self.endian = "little" if self.data[5] == 1 else "big"

    def _segments(self) -> list[tuple[int, int, int]]:
        d = self.data
        if len(d) < 64 or d[:4] != b"\x7fELF":
            return []
        is64 = d[4] == 2
        endian = "little" if d[5] == 1 else "big"
        try:
            if is64:
                phoff = int.from_bytes(d[32:40], endian)
                phentsize = int.from_bytes(d[54:56], endian)
                phnum = int.from_bytes(d[56:58], endian)
            else:
                phoff = int.from_bytes(d[28:32], endian)
                phentsize = int.from_bytes(d[42:44], endian)
                phnum = int.from_bytes(d[44:46], endian)
        except IndexError:
            return []
        out = []
        for i in range(phnum):
            base = phoff + i * phentsize
            chunk = d[base:base + phentsize]
            if len(chunk) < 32:
                break
            if is64:
                p_type = int.from_bytes(chunk[0:4], endian)
                p_offset = int.from_bytes(chunk[8:16], endian)
                p_vaddr = int.from_bytes(chunk[16:24], endian)
                p_filesz = int.from_bytes(chunk[32:40], endian)
            else:
                p_type = int.from_bytes(chunk[0:4], endian)
                p_offset = int.from_bytes(chunk[4:8], endian)
                p_vaddr = int.from_bytes(chunk[8:12], endian)
                p_filesz = int.from_bytes(chunk[16:20], endian)
            if p_type == 1 and p_filesz:              # PT_LOAD
                out.append((p_vaddr, p_offset, p_filesz))
        return out

    def _read(self, vaddr: int, size: int) -> bytes:
        for start, offset, filesz in self.segments:
            if start <= vaddr < start + filesz:
                pos = offset + (vaddr - start)
                return self.data[pos:pos + size]
        return b""

    def _cstring(self, vaddr: int) -> str | None:
        raw = self._read(vaddr, 64)
        if not raw:
            return None
        end = raw.find(b"\0")
        if end <= 0:
            return None
        raw = raw[:end]
        try:
            text = raw.decode("latin-1")
        except UnicodeDecodeError:
            return None
        if any(ord(c) < 0x20 and c not in "\t\n\r" for c in text):
            return None
        return text

    def _at(self, vaddr: int) -> str | None:
        direct = self._cstring(vaddr)
        if direct:
            return direct
        word = self._read(vaddr, 4)
        if len(word) == 4:
            return self._cstring(int.from_bytes(word, self.endian))
        return None

    def resolve(self, code: str) -> str:
        import re

        def quote(text: str) -> str:
            return '"' + (text.replace("\\", "\\\\").replace('"', '\\"')
                          .replace("\n", "\\n").replace("\r", "\\r")
                          .replace("\t", "\\t")) + '"'

        def repl(m):
            text = self._at(int(m.group(1), 16))
            return quote(text) if text else m.group(0)

        code = re.sub(r"\b(?:DAT|PTR_DAT)_([0-9a-fA-F]{4,16})\b", repl, code)
        return code


def load_checks(folder: str | None = None) -> list[dict]:
    checks = []
    for path in sorted(glob.glob(os.path.join(folder or CHECK_DIR, "*.json"))):
        try:
            with open(path, encoding="utf-8-sig") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("id") and data.get("target"):
            data["_path"] = path
            checks.append(data)
    return checks


def _find_target(rootfs: str, check: dict) -> tuple[str, str]:
    rel = str((check.get("target") or {}).get("binary") or "").replace("\\", "/").lstrip("/")
    if not rel or ".." in rel.split("/"):
        return "", "目标程序路径不合法"
    path = os.path.join(rootfs, *rel.split("/"))
    if not os.path.isfile(path):
        return "", f"这份固件里没有 `{rel}`"
    expected = str((check.get("target") or {}).get("sha256") or "")
    actual = _digest(path)
    if expected and expected != actual:
        return "", "程序摘要不符（不是登记的那一份构建）"
    return path, ""


def _write_material(outdir: str, check: dict, rel: str, sha: str,
                    code: str | None, run_id: str) -> str:
    base = os.path.join(outdir, "materials", check["id"])
    os.makedirs(base, exist_ok=True)
    requirement = dict(check.get("requirement") or {})
    requirement.setdefault("applies_to", rel)
    with open(os.path.join(base, "requirement.json"), "w", encoding="utf-8") as fh:
        json.dump(requirement, fh, ensure_ascii=False, indent=1)
    if code is not None:
        with open(os.path.join(base, "decompiled.txt"), "w", encoding="utf-8") as fh:
            fh.write(code)
    bind = {
        "schema": 2,
        "binary": rel,
        "function": str((check.get("target") or {}).get("function") or ""),
        "run": run_id,
        "program_sha256": sha,
        "rule": str(check.get("rule") or ""),
        "check": {
            "path": f"materials/{check['id']}/decompiled.txt",
            "addr": str((check.get("target") or {}).get("addr") or ""),
        },
    }
    check_line = (check.get("collect") or {}).get("check_line")
    if not isinstance(check_line, int) and code is not None:
        from . import logcheck
        hit = logcheck._call_line(code.splitlines(), str(requirement.get("field") or ""),
                                  str(requirement.get("param") or ""))
        check_line = hit[0] if hit else 0
    if isinstance(check_line, int) and check_line > 0:
        bind["check"]["line"] = check_line
    with open(os.path.join(base, "bind.json"), "w", encoding="utf-8") as fh:
        json.dump(bind, fh, ensure_ascii=False, indent=1)
    log_rel = str(((check.get("collect") or {}).get("log") or {}).get("path") or "")
    log_path = os.path.join(outdir, log_rel) if log_rel else ""
    if log_path and os.path.isfile(log_path):
        with open(log_path, encoding="utf-8", errors="replace") as src, \
                open(os.path.join(base, "selftest.log"), "w", encoding="utf-8") as dst:
            dst.write(src.read()[:65536])
    return base


def collect(rootfs: str, outdir: str, run_id: str = "", checks: list[dict] | None = None,
            log=print, decompiler=None) -> dict:
    """对适用的检查采集材料；返回 {registered, collected, skipped, errors}。"""
    checks = load_checks() if checks is None else checks
    result = {"registered": [], "collected": [], "skipped": [], "errors": []}
    if decompiler is None:
        from . import m2, m3flow

        def decompiler(binary: str, addr: str):               # noqa: F811
            return m3flow.decompile(m2.find_ghidra(), binary, [addr], timeout=900)
    for check in checks:
        path, why = _find_target(rootfs, check)
        if not path:
            # 「不是这份固件」很正常，不记为错误；登记表会解释为什么没跑
            result["skipped"].append({"id": check.get("id"), "reason": why})
            continue
        result["registered"].append(check.get("id"))
        target = check.get("target") or {}
        code = None
        try:
            blocks = decompiler(path, str(target.get("addr") or target.get("function") or ""))
        except Exception as exc:                               # noqa: BLE001
            result["errors"].append({"id": check.get("id"),
                                     "reason": f"反编译失败：{type(exc).__name__}"})
            log(f"[!] 检查 {check.get('id')} 反编译失败：{type(exc).__name__}: {exc}")
            continue
        if blocks:
            code = list(blocks.values())[0]
            try:
                code = _Strings(path).resolve(code)
            except Exception:                                  # noqa: BLE001
                pass                     # 还原不了就保留原样，不编造字符串
        elif target.get("function"):
            code = None
        if not code:
            result["errors"].append({"id": check.get("id"),
                                     "reason": "反编译没有返回函数体"})
            continue
        rel = str(target.get("binary") or "")
        base = _write_material(outdir, check, rel, _digest(path), code, run_id)
        result["collected"].append({"id": check.get("id"), "material": base,
                                    "binary": rel})
        log(f"[+] 检查 {check.get('id')}：材料就绪 → {base}")
    return result
