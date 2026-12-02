"""规则取证：登记检查 → 材料 → 独立裁决（不启动 Ghidra、不碰 VM）。

    python tests/test_forensics.py
"""
import hashlib
import json
import os
import shutil
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import cli_auto, forensics, health  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_forensics")


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def make_elf(path: str, string_at_0x80: bytes = b"Password=%s\x00",
             code_pointer: int = 0x400080) -> str:
    """造一个 32 位小端 ELF：文件 0x100 处放指针，0x180 处放字符串。"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    data = bytearray(0x200)
    data[0:4] = b"\x7fELF"
    data[4] = 1            # 32 位
    data[5] = 1            # 小端
    data[6] = 1
    struct.pack_into("<I", data, 28, 52)      # e_phoff
    struct.pack_into("<H", data, 42, 32)      # e_phentsize
    struct.pack_into("<H", data, 44, 1)       # e_phnum
    struct.pack_into("<IIIIIIII", data, 52, 1, 0x100, 0x400000, 0x400000,
                     0x100, 0x100, 5, 0x1000)
    struct.pack_into("<I", data, 0x100, code_pointer)
    data[0x180:0x180 + len(string_at_0x80)] = string_at_0x80
    with open(path, "wb") as fh:
        fh.write(data)
    return hashlib.sha256(bytes(data)).hexdigest()


def make_check(sha: str) -> dict:
    return {
        "id": "test-log-check",
        "rule": "log.redaction",
        "requirement": {"id": "T1", "field": "Password", "must": "redact",
                        "source": "test", "applies_to": "bin/x"},
        "target": {"binary": "bin/x", "sha256": sha, "addr": "0x1000",
                   "function": "FUN_1000"},
        "collect": {"code": "ghidra"},
    }


def main() -> int:
    ok = True
    if os.path.isdir(SCRATCH):
        shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)
    root = os.path.join(SCRATCH, "root")
    sha = make_elf(os.path.join(root, "bin", "x"))
    check_def = make_check(sha)

    # 1) 字符串还原：常量里存的是指针，也要还原成字面量
    resolved = forensics._Strings(os.path.join(root, "bin", "x")).resolve(
        "printf(DAT_400080, x);")
    ok &= check("pointer-to-string is resolved",
                resolved == 'printf("Password=%s", x);', resolved)

    # 2) 采集：用假的反编译器，不启动 Ghidra
    code = ("void FUN_1000(char *q)\n{\n"
            '    printf(DAT_400080, q);\n}\n')
    out = os.path.join(SCRATCH, "out")
    res = forensics.collect(root, out, "RUN-1", checks=[check_def],
                            decompiler=lambda _p, _a: {"FUN_1000": code},
                            log=lambda _m: None)
    ok &= check("check is registered", res["registered"] == ["test-log-check"], res)
    ok &= check("material is written", res["collected"]
                and os.path.isfile(os.path.join(
                    out, "materials", "test-log-check", "decompiled.txt")), res)
    text = open(os.path.join(out, "materials", "test-log-check", "decompiled.txt"),
                encoding="utf-8").read()
    ok &= check("material carries the resolved string", '"Password=%s"' in text, text)
    bind = json.load(open(os.path.join(out, "materials", "test-log-check", "bind.json"),
                          encoding="utf-8"))
    ok &= check("bind records run + sha + rule",
                bind["run"] == "RUN-1" and bind["program_sha256"] == sha
                and bind["rule"] == "log.redaction", bind)
    ok &= check("bind records the check line", bind["check"].get("line") == 3, bind)

    # 3) 空报告也能生成独立裁决（模型关闭的情形）
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as fh:
        json.dump({"rootfs": root, "binaries": []}, fh)
    with open(os.path.join(out, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"started_at": "RUN-1", "status": "completed",
                   "stages": [], "input_kind": "dir"}, fh)
    n, counts = cli_auto.write_verdicts(out, "RUN-1")
    items = json.load(open(os.path.join(out, "verdicts.json"),
                           encoding="utf-8"))["items"]
    ok &= check("independent verdict is generated with no rows",
                n == 1 and items[0].get("_independent") is True, items)
    ok &= check("no runtime log -> suspected, not vulnerable",
                items[0]["status"] == "suspected", items[0]["status"])
    ok &= check("gap says the runtime log is missing",
                any("日志" in g for g in items[0]["gaps"]), items[0]["gaps"])
    ok &= check("location points at the registered function",
                items[0]["location"]["function"] == "FUN_1000", items[0]["location"])
    ok &= check("evidence points at the material",
                any("materials/test-log-check" in str(e.get("path"))
                    for e in items[0]["evidence"]), items[0]["evidence"])

    # 4) 首页能独立列出这一条
    health.write(out)
    home = open(os.path.join(out, "体检报告.md"), encoding="utf-8").read()
    ok &= check("homepage shows the independent check",
                "独立安全检查" in home and "R1" in home, home[:1200])
    ok &= check("homepage explains it does not depend on the model",
                "不依赖模型" in home, home[:1200])

    # 5) 摘要不符 / 程序不存在 → 跳过，不报错
    other = dict(check_def, target=dict(check_def["target"], sha256="0" * 64))
    res2 = forensics.collect(root, out, "RUN-2", checks=[other],
                             decompiler=lambda _p, _a: {}, log=lambda _m: None)
    ok &= check("sha mismatch -> skipped", not res2["collected"]
                and any("摘要" in s["reason"] for s in res2["skipped"]), res2)
    missing = dict(check_def, target=dict(check_def["target"], binary="bin/none"))
    res3 = forensics.collect(root, out, "RUN-3", checks=[missing],
                             decompiler=lambda _p, _a: {}, log=lambda _m: None)
    ok &= check("missing binary -> skipped", not res3["collected"]
                and any("没有" in s["reason"] for s in res3["skipped"]), res3)

    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
