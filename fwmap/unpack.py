"""固件解包/拆壳：模型挑工具，跑完用「像不像一个 rootfs」来验收。

为什么单开一层：**解不开的固件，后面所有分析都是零**。
而现实是每一家、每一代都不一样：

    squashfs 4.x   → unsquashfs
    squashfs 3.x   → unsquashfs 拒绝，得用 7z / sasquatch
    cramfs         → cramfsck
    UBI            → ubireader
    JFFS2          → jefferson
    cr6b（D-Link） → 公开工具基本没有，得认输
    TRX / uImage   → 先 dd 出偏移，再解里面的 squashfs

规则写不完，所以还是老套路：**模型从工具清单里挑，代码执行，结果自证**。
「自证」= 解出来的目录里有没有 bin/ etc/ lib/、有多少个 ELF —— 这比相信工具的输出可靠。
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile

__all__ = ["TOOLS", "evidence", "ask", "looks_like_rootfs", "unpack", "plan"]

# 工具清单：name → 怎么用、认什么、会不会改原件
TOOLS = {
    "binwalk": {
        "desc": "通用扫描+提取，能自动识别 squashfs/cramfs/gzip/LZMA/uImage 等并递归解",
        "cmd": ["binwalk", "-e", "-M", "--run-as=root", "{image}"],
        "magic": ["所有"],
        "note": "最省事，但对 squashfs 3.x 也解不了（它内部还是调 unsquashfs）",
    },
    "unsquashfs": {
        "desc": "解 squashfs 4.x（最标准）",
        "cmd": ["unsquashfs", "-f", "-d", "{out}", "{image}"],
        "magic": ["hsqs", "sqsh"],
        "note": "遇到 3.x 会直接报错",
    },
    "7z": {
        "desc": "7-Zip 能读 squashfs 3.x（unsquashfs 4.x 砍掉的旧格式）、cramfs、cpio 等",
        "cmd": ["7z", "x", "-y", "-o{out}", "{image}"],
        "magic": ["hsqs", "shsq", "sqsh", "CRAM"],
        "note": "**会丢执行位**，解完要自己补 +x",
    },
    "cramfsck": {
        "desc": "解 cramfs",
        "cmd": ["cramfsck", "-x", "{out}", "{image}"],
        "magic": ["CRAM"],
        "note": "老路由器常见",
    },
    "ubireader": {
        "desc": "解 UBI 镜像（ubireader_extract_images）",
        "cmd": ["ubireader_extract_images", "-o", "{out}", "{image}"],
        "magic": ["UBI#"],
        "note": "NAND 固件常见",
    },
    "jefferson": {
        "desc": "解 JFFS2",
        "cmd": ["jefferson", "-d", "{out}", "{image}"],
        "magic": ["\x85\x19", "\x19\x85"],
        "note": "需要 pip install jefferson",
    },
}

# 常见安装位置：Windows 上 7-Zip 装完不写 PATH，只查 PATH 会误判成"这台机器没有"。
TOOL_PATHS = {
    "7z": [
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\7-Zip\7z.exe"),
        os.path.expandvars(r"%ProgramFiles%\7-Zip\7za.exe"),
        r"C:\ProgramData\chocolatey\bin\7z.exe",
    ],
}


def find_tool(name: str) -> str | None:
    """先查 PATH，再查常见安装位置。返回可执行文件绝对路径或 None。"""
    hit = shutil.which(name)
    if hit:
        return hit
    for cand in TOOL_PATHS.get(name, []):
        if cand and os.path.exists(cand):
            return cand
    return None


PROMPT = """你在判断一个固件镜像该怎么解包。已知信息：

{evidence}

可用工具（只能从这里选，按你判断的先后顺序排）：
{tools}

只输出一个 JSON 对象，不要解释：
{{"attempts": [{{"tool": "工具名", "why": "一句话"}}], "unsolvable": false, "reason": ""}}

规则：
- 如果头是 cr6b / 熵接近 8 / 明显是厂商私有加密，且没有对应工具，就把 unsolvable 设成 true，
  并在 reason 里写清楚「为什么公开工具解不了」——**不许假装能解**；
- 拿不准就按 binwalk → 7z → unsquashfs 的顺序给，让程序自己试；
- 最多给 4 个。"""


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _read(path: str, n: int = 64) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def _entropy(path: str, chunk: int = 262144) -> float:
    try:
        with open(path, "rb") as fh:
            data = fh.read(chunk)
    except OSError:
        return 0.0
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def evidence(image: str) -> dict:
    """收集「该用什么工具」的依据。"""
    head = _read(image, 64)
    size = os.path.getsize(image) if os.path.exists(image) else 0
    ent = _entropy(image)

    magics = []
    for tool, spec in TOOLS.items():
        for m in spec["magic"]:
            if m in ("所有",):
                continue
            raw = m.encode("latin-1") if isinstance(m, str) else m
            if head.startswith(raw) or raw in head:
                magics.append({"tool": tool, "magic": m})

    # 镜像内部常见文件系统的出现位置（前 8 MB 找一遍）
    found = {}
    try:
        with open(image, "rb") as fh:
            blob = fh.read(8 * 1024 * 1024)
        for name, needle in (("squashfs_le", b"hsqs"), ("squashfs_be", b"sqsh"),
                             ("squashfs_3_le", b"shsq"), ("cramfs", b"CRAM"),
                             ("gzip", b"\x1f\x8b\x08"), ("ubi", b"UBI#")):
            idx = blob.find(needle)
            if idx >= 0:
                found[name] = idx
    except OSError:
        pass

    return {
        "image": os.path.basename(image),
        "size_kb": round(size / 1024),
        "head_hex": head[:16].hex(),
        "head_ascii": "".join(chr(c) if 32 <= c < 127 else "." for c in head[:16]),
        "entropy": round(ent, 2),
        "magic_hits": magics,
        "magic_offsets": found,
        "note": ("熵 > 7.9 通常说明整体加密；" if ent > 7.9 else "")
                + ("头是 cr6b（D-Link 私有加密容器）" if head.startswith(b"cr6b") else ""),
    }


def _json_of(text: str) -> dict:
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return {}
    try:
        return json.loads(m.group(0))
    except ValueError:
        return {}


def ask(pack: dict, chat=None) -> dict:
    """让模型给出「按顺序试哪些工具」；它说解不了就听它的。"""
    if chat is None:
        from .agent import llm as llm_mod

        def chat(messages, **kw):                            # noqa: E306
            return llm_mod.chat(messages, **kw)

    tools_txt = "\n".join(f"- {n}: {v['desc']}（{v['note']}）" for n, v in TOOLS.items())
    prompt = PROMPT.format(evidence=json.dumps(pack, ensure_ascii=False, indent=1)[:2000],
                           tools=tools_txt)
    obj = _json_of(chat([{"role": "user", "content": prompt}], max_new_tokens=300))
    attempts = []
    for a in (obj.get("attempts") or [])[:4]:
        name = str((a or {}).get("tool") or "").strip()
        if name in TOOLS and name not in [x["tool"] for x in attempts]:
            attempts.append({"tool": name, "why": str(a.get("why") or "")[:120]})
    return {"attempts": attempts, "unsolvable": bool(obj.get("unsolvable")),
            "reason": str(obj.get("reason") or "")[:200]}


def plan(pack: dict, chat=None) -> list[dict]:
    """模型没给出可用方案时，按证据兜底排序。"""
    got = ask(pack, chat=chat)
    if got["attempts"]:
        return got["attempts"]
    if got["unsolvable"]:
        return []
    order = ["binwalk", "7z", "unsquashfs"]
    return [{"tool": t, "why": "模型没给方案，按兜底顺序"} for t in order
            if find_tool(t)]


def looks_like_rootfs(path: str) -> dict:
    """验收：解出来的东西像不像一个根文件系统。"""
    if not path or not os.path.isdir(path):
        return {"ok": False, "reason": "目录不存在"}
    dirs = {d.lower() for d in os.listdir(path) if os.path.isdir(os.path.join(path, d))}
    want = {"bin", "etc", "lib", "sbin", "usr"}
    hit = dirs & want
    elf = 0
    for base, _d, files in os.walk(path):
        for f in files:
            if f.endswith((".so", ".so.0")) or f in ("busybox", "sh", "init"):
                elf += 1
        if elf > 20:
            break
    ok = len(hit) >= 2 and elf > 0
    return {"ok": ok, "dirs": sorted(hit), "elf_hint": elf,
            "reason": "" if ok else f"只看到 {len(hit)} 个标准目录、{elf} 个疑似可执行"}


def _list_symlinks(image: str, exe: str) -> list[str]:
    """用 7z 的名单找出哪些条目是符号链接（`Mode = lrwxrwxrwx`）。"""
    try:
        proc = subprocess.run([exe, "l", "-slt", image], capture_output=True,
                              timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return []
    text = proc.stdout.decode("utf-8", "replace")
    out, cur, mode = [], None, ""
    for line in text.splitlines() + [""]:
        if line.startswith("Path = "):
            if cur and mode.startswith("l"):
                out.append(cur)
            cur, mode = line[7:].strip(), ""
        elif line.startswith("Mode = "):
            mode = line[7:].strip()
        elif not line.strip():
            if cur and mode.startswith("l"):
                out.append(cur)
            cur, mode = None, ""
    return out


def _inside(root: str, path: str) -> bool:
    """解析后的路径是否仍在 rootfs 内（防 `../..` 与绝对路径越界）。"""
    try:
        root_r = os.path.realpath(root)
        p_r = os.path.realpath(path)
    except OSError:
        return False
    return p_r == root_r or p_r.startswith(root_r + os.sep)


def _resolve_link_target(root: str, local: str, target: str) -> str | None:
    """按**固件文件系统语义**解析链接目标，并保证结果落在 rootfs 内。

    固件里的链接是相对那个 rootfs 的：`/bin/busybox` 指 rootfs 的 bin/busybox，
    不是 Windows 的 C:\\bin\\。解析后一旦跑出 rootfs，就当目标不确定、跳过。
    """
    target = target.strip()
    if not target:
        return None
    if target.startswith(("/", "\\")):
        cand = os.path.join(root, target.lstrip("\\/"))
    else:
        cand = os.path.join(os.path.dirname(local), target)
    cand = os.path.normpath(cand)
    return cand if _inside(root, cand) else None


def recover_symlinks(image: str, root: str, exe: str | None = None,
                     log=print) -> dict:
    """把 7z 解成 0 字节文件的符号链接精确还原。

    7z 在 Windows 上不还原 squashfs/cramfs 里的符号链接，写成 0 字节文件；
    `/bin/sh`、`/lib/ld-uClibc.so.0` 这种一旦丢了，固件里所有 `system()` 都会 ENOEXEC。
    但 **7z 自己知道目标**：`7z e -so <镜像> <路径>` 会把链接目标的名字打出来。
    所以这里按名单逐个取回目标，精确重建，不靠猜。

    安全边界（都按固件语义，不按 Windows 语义）：
    - 目标解析后必须仍在 rootfs 内，否则**跳过并记数**，不读也不写外面；
    - 先把替代结果准备好（临时文件），再替换占位文件，避免半途失败丢文件；
    - 认不出、读不到、路径可疑时**保留原状**并记录原因。
    """
    exe = exe or find_tool("7z")
    stat = {"linked": 0, "copied": 0, "failed": 0, "outside": 0,
            "missing_target": 0, "targets": 0}
    if not exe or not os.path.isdir(root):
        return stat
    paths = _list_symlinks(image, exe)
    stat["targets"] = len(paths)
    for arc in paths:
        rel = arc.replace("\\", "/").lstrip("/")
        local = os.path.join(root, *rel.split("/"))
        if ".." in rel.split("/"):
            stat["outside"] += 1              # 归档条目本身可疑，不碰
            continue
        if not _inside(root, local):
            stat["outside"] += 1
            continue
        if not os.path.exists(local) or os.path.getsize(local) > 0:
            continue                          # 不是空占位，别覆盖真文件
        try:
            proc = subprocess.run([exe, "e", "-so", image, rel],
                                  capture_output=True, timeout=60)
            target = proc.stdout.decode("utf-8", "replace").strip()
        except (OSError, subprocess.TimeoutExpired):
            stat["failed"] += 1
            continue
        if not target or "\n" in target or len(target) > 200:
            stat["failed"] += 1
            continue
        real = _resolve_link_target(root, local, target)
        if real is None:
            stat["outside"] += 1              # 指向 rootfs 外：不解析、不复制
            continue
        sibling = local + ".fwmap-tmp"
        try:
            # 先试真链接；建不了（普通 Windows 账户）就退到副本。
            try:
                if os.path.lexists(sibling):
                    os.remove(sibling)
                os.symlink(target, sibling)
            except OSError:
                if not (os.path.isfile(real) or os.path.isdir(real)):
                    stat["missing_target"] += 1
                    continue
                if os.path.lexists(sibling):
                    os.remove(sibling)
                if os.path.isdir(real):
                    stat["failed"] += 1
                    continue
                shutil.copy2(real, sibling)
            os.replace(sibling, local)        # 准备好了才替换占位文件
            stat["linked" if os.path.islink(local) else "copied"] += 1
        except OSError:
            stat["failed"] += 1
            try:
                if os.path.lexists(sibling):
                    os.remove(sibling)
            except OSError:
                pass
    if stat["linked"] or stat["copied"]:
        log(f"[unpack] 符号链接还原：建链接 {stat['linked']} 个、"
            f"用副本替代 {stat['copied']} 个"
            + (f"、失败 {stat['failed']} 个" if stat["failed"] else "")
            + (f"、指向 rootfs 外跳过 {stat['outside']} 个" if stat["outside"] else ""))
    return stat


def repair_symlinks(root: str, max_size: int = 64) -> dict:
    """把 7z 写坏的符号链接还原。

    7z 解 squashfs/cramfs 时**不还原符号链接**，而是写成一个只有几十字节的小文件，
    内容是链接目标的名字（比如 `/bin/date` 里存着 `busybox`，
    `/lib/ld-uClibc.so.0` 里存着 `ld-uClibc-0.9.30.3.so`）。
    后果很致命：动态链接的程序全都起不来，报
    `mips-binfmt-P: /lib/ld-uClibc.so.0: Invalid ELF image for this architecture`
    —— 看起来像架构不对，其实是那个"文件"根本不是 ELF。

    判据要严：内容必须是纯路径/名字，而且**目标真的存在**，才敢替换。
    """
    fixed = skipped = 0
    for base, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(base, name)
            try:
                st = os.lstat(path)
                if st.st_size == 0 or st.st_size > max_size:
                    continue
                with open(path, "rb") as fh:
                    raw = fh.read()
                if b"\x00" in raw:
                    continue
                text = raw.decode("ascii").strip()
            except (OSError, UnicodeDecodeError):
                continue
            if not re.fullmatch(r"[A-Za-z0-9_./+-]{1,60}", text or ""):
                continue
            if not (os.path.exists(os.path.join(base, text))
                    or os.path.exists(os.path.join(root, text.lstrip("/")))):
                skipped += 1
                continue
            try:
                os.remove(path)
                os.symlink(text, path)
                fixed += 1
            except OSError:
                pass
    return {"fixed": fixed, "skipped": skipped}


def fix_exec_bits(root: str) -> int:
    """7z 也不保留执行位：所有 ELF 补 +x（否则 chroot/qemu 直接 Permission denied）。"""
    n = 0
    for base, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(base, name)
            try:
                if os.path.getsize(path) < 1024:
                    continue
                with open(path, "rb") as fh:
                    if fh.read(4) != b"\x7fELF":
                        continue
                if not os.access(path, os.X_OK):
                    os.chmod(path, os.stat(path).st_mode | 0o755)
                n += 1
            except OSError:
                pass
    return n


def _count_files(root: str, limit: int = 20000) -> tuple[int, bool]:
    """数普通文件；符号链接不算。超过上限就停下并说「统计未完成」。"""
    if not root or not os.path.isdir(root):
        return 0, False
    n = 0
    try:
        for base, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d))]
            for name in files:
                path = os.path.join(base, name)
                try:
                    st = os.stat(path, follow_symlinks=False)
                except OSError:
                    continue
                if not os.path.isfile(path) or os.path.islink(path):
                    continue
                if st.st_size >= 0:
                    n += 1
                    if n >= limit:
                        return n, True
    except OSError:
        return n, True
    return n, False


def _sample_files(root: str, limit: int = 12) -> list[str]:
    out: list[str] = []
    if not root or not os.path.isdir(root):
        return out
    try:
        for base, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs
                             if not os.path.islink(os.path.join(base, d)))
            for name in sorted(files):
                path = os.path.join(base, name)
                if os.path.islink(path):
                    continue
                rel = os.path.relpath(path, root).replace(os.sep, "/")
                out.append(rel)
                if len(out) >= limit:
                    return out
    except OSError:
        return out
    return out


def _count_elf(root: str, limit: int = 1000) -> int:
    """候选目录里可分析的程序数（只数 ELF 头，不判断架构）。"""
    n = 0
    if not root or not os.path.isdir(root):
        return n
    try:
        for base, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d))]
            for name in files:
                path = os.path.join(base, name)
                if os.path.islink(path) or os.path.getsize(path) < 4:
                    continue
                try:
                    with open(path, "rb") as fh:
                        if fh.read(4) != b"\x7fELF":
                            continue
                except OSError:
                    continue
                n += 1
                if n >= limit:
                    return n
    except OSError:
        return n
    return n


def _narrow_single_wrapper(root: str, max_depth: int = 3) -> str:
    """单层包装目录（squashfs-root/、*.extracted/）往下走，别把包装层当候选。"""
    cur = os.path.abspath(root)
    for _ in range(max_depth):
        try:
            entries = list(os.scandir(cur))
        except OSError:
            break
        real = [e for e in entries if e.name not in (".DS_Store", "Thumbs.db")]
        if len(real) != 1:
            break
        only = real[0]
        try:
            if not only.is_dir(follow_symlinks=False) or only.is_symlink():
                break
        except OSError:
            break
        cur = os.path.abspath(only.path)
    return cur


def _find_rootfs_candidates(root: str, max_depth: int = 3) -> list[str]:
    """在有限深度找根目录命中；父子命中只留父目录。"""
    hits: list[str] = []
    queue: list[tuple[str, int]] = [(os.path.abspath(root), 0)]
    seen = 0
    while queue and seen < 12000:
        cur, depth = queue.pop(0)
        seen += 1
        try:
            if looks_like_rootfs(cur)["ok"]:
                hits.append(cur)
                continue
        except OSError:
            continue
        if depth >= max_depth:
            continue
        try:
            entries = sorted(os.scandir(cur), key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False) and not entry.is_symlink():
                    queue.append((os.path.abspath(entry.path), depth + 1))
            except OSError:
                continue
    # 嵌套父子去重：父目录已经覆盖子目录，不再单列子目录。
    kept: list[str] = []
    for hit in sorted(hits, key=lambda p: (len(p), p)):
        if any(_inside(parent, hit) for parent in kept):
            continue
        kept.append(hit)
    return kept


def _keep_work_outputs(work: str, outdir: str) -> list[str]:
    """binwalk 在临时目录里写 *.extracted；清理前搬进本次归档。"""
    moved: list[str] = []
    if not work or not os.path.isdir(work):
        return moved
    try:
        entries = sorted(os.scandir(work), key=lambda e: e.name)
    except OSError:
        return moved
    for entry in entries:
        if not entry.name.endswith(".extracted"):
            continue
        try:
            if not entry.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        dest = os.path.join(outdir, entry.name)
        if os.path.exists(dest):
            dest = os.path.join(outdir, "%s-%s" % (entry.name, len(moved) + 1))
        try:
            shutil.move(entry.path, dest)
            moved.append(dest)
        except OSError:
            continue
    return moved


def _dir_readable(path: str) -> bool:
    try:
        with os.scandir(path) as entries:
            next(entries, None)
        return True
    except OSError:
        return False


def _rootfs_state(path: str) -> tuple[bool, str]:
    """复查根目录；不可读时返回原因而不是让 PermissionError 中断流程。"""
    if not path or not os.path.isdir(path):
        return False, "目录不存在"
    try:
        verdict = looks_like_rootfs(path)
    except OSError as exc:
        return False, f"根目录不可读：{type(exc).__name__}: {exc}"
    if verdict.get("ok"):
        return True, ""
    return False, str(verdict.get("reason") or "目录不像根文件系统")


def _run_tool(tool: str, image: str, outdir: str, timeout: int = 300) -> dict:
    spec = TOOLS.get(tool)
    if not spec:
        return {"ok": False, "started": False, "error": "未知工具"}
    exe = spec["cmd"][0]
    found = find_tool(exe)
    if found is None:
        # 分清两件事：**工具没装** 与 **这层壳解不了**。混在一起会让人误判固件。
        return {"ok": False, "started": False,
                "error": f"没装 {exe}（缺工具，不是固件的问题）",
                "missing": True, "file_count": 0, "candidate_roots": []}

    # 每次尝试都用本次独有的输出目录；上一次留下的 rootfs 不能当本次结果。
    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir, exist_ok=True)
    work = None
    target_image = image
    if tool == "binwalk":
        # binwalk 会在镜像旁边写 _image.extracted/。把它复制到本次专属目录再跑，
        # 这样旁边永远不会出现上一次的 previous.extracted。
        work = tempfile.mkdtemp(prefix="fwmap-binwalk-")
        target_image = os.path.join(work, os.path.basename(image))
        try:
            shutil.copyfile(image, target_image)
        except OSError as exc:
            shutil.rmtree(work, ignore_errors=True)
            return {"ok": False, "started": True, "error": f"复制镜像失败：{exc}",
                    "file_count": 0, "candidate_roots": []}
    cmd = [found] + [c.format(image=target_image, out=outdir)
                     for c in spec["cmd"][1:]]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        moved = _keep_work_outputs(work, outdir)
        if work:
            shutil.rmtree(work, ignore_errors=True)
        roots = [_narrow_single_wrapper(p) for p in (moved or [outdir])]
        count = sum(_count_files(p)[0] for p in roots)
        return {"ok": False, "started": True, "error": "超时", "timeout": True,
                "error_kind": "timeout", "file_count": count,
                "candidate_roots": [p for p in roots if os.path.isdir(p)]}
    except OSError as ex:
        moved = _keep_work_outputs(work, outdir)
        if work:
            shutil.rmtree(work, ignore_errors=True)
        roots = [_narrow_single_wrapper(p) for p in (moved or [outdir])]
        count = sum(_count_files(p)[0] for p in roots)
        return {"ok": False, "started": True, "error": str(ex)[:120],
                "error_kind": "io", "file_count": count,
                "candidate_roots": [p for p in roots if os.path.isdir(p)]}

    moved = _keep_work_outputs(work, outdir)
    if work:
        shutil.rmtree(work, ignore_errors=True)
    raw_roots = moved or [outdir]
    roots: list[str] = []
    for raw in raw_roots:
        narrowed = _narrow_single_wrapper(raw)
        if narrowed not in roots:
            roots.append(narrowed)
    rootfs_hits: list[str] = []
    for root in roots:
        for hit in _find_rootfs_candidates(root):
            if hit not in rootfs_hits:
                rootfs_hits.append(hit)
    # 父子命中去重：根目录已经覆盖子目录。
    dedup: list[str] = []
    for hit in sorted(rootfs_hits, key=lambda p: (len(p), p)):
        if any(_inside(parent, hit) for parent in dedup):
            continue
        dedup.append(hit)
    rootfs_hits = dedup
    file_count = sum(_count_files(p)[0] for p in roots)
    stderr = proc.stderr.decode("latin-1", "replace")[-300:]
    stdout = proc.stdout.decode("latin-1", "replace")[-300:]
    if len(rootfs_hits) == 1:
        found = rootfs_hits[0]
        if os.path.abspath(found) != os.path.abspath(outdir):
            # 旧调用方约定成功时 dir 就是本次工具的 outdir；把唯一根目录转正，
            # 其余包装层/日志不留在结果里。
            tmp = outdir + ".rootfs"
            try:
                shutil.rmtree(tmp, ignore_errors=True)
                shutil.move(found, tmp)
                shutil.rmtree(outdir, ignore_errors=True)
                shutil.move(tmp, outdir)
            except OSError as exc:
                return {"ok": False, "started": True, "exit_code": proc.returncode,
                        "error": f"移动解包结果失败：{exc}",
                        "error_kind": "io", "file_count": file_count,
                        "candidate_roots": roots, "rootfs_candidates": rootfs_hits}
            found = outdir
        return {"ok": True, "dir": found,
                "verdict": looks_like_rootfs(found),
                "stderr": stderr, "stdout": stdout,
                "warning": stderr.strip() if proc.returncode else "",
                "started": True, "exit_code": proc.returncode,
                "file_count": file_count, "candidate_roots": [found],
                "rootfs_candidates": [found]}
    if len(rootfs_hits) > 1:
        return {"ok": False, "started": True, "exit_code": proc.returncode,
                "error": "发现多个互不包含的根目录，需要选择",
                "error_kind": "ambiguous_roots", "file_count": file_count,
                "candidate_roots": rootfs_hits, "rootfs_candidates": rootfs_hits,
                "stderr": stderr, "stdout": stdout}
    return {"ok": False, "started": True, "exit_code": proc.returncode,
            "error": (stderr or stdout or "")[-200:],
            "error_kind": "not_rootfs" if file_count else "no_output",
            "verdict": {"ok": False, "dirs": [], "elf_hint": 0},
            "file_count": file_count, "candidate_roots": roots,
            "rootfs_candidates": [], "stderr": stderr, "stdout": stdout}


def _candidate_view(root: str, archive: str, tool: str, cid: int) -> dict:
    count, truncated = _count_files(root)
    verdict = looks_like_rootfs(root)
    files = _sample_files(root)
    has_web = any(f.lower().endswith(("www/index.html", "index.html"))
                  for f in files)
    rel = os.path.relpath(root, archive).replace(os.sep, "/")
    if verdict["ok"]:
        reason = "包含标准目录和可执行文件，可直接分析"
    elif has_web:
        reason = "包含网页文件，可继续做主机分析"
    else:
        reason = "只提取到文件，未识别为根目录"
    return {
        "id": cid,
        "relpath": rel,
        "tool": tool,
        "file_count": count,
        "program_count": _count_elf(root),
        "file_count_truncated": bool(truncated),
        "rootfs": bool(verdict["ok"]),
        "dirs": verdict.get("dirs") or [],
        "elf_hint": verdict.get("elf_hint", 0),
        "has_web": has_web,
        "sample_files": files,
        "reason": reason,
    }


def _failure(image: str, image_sha: str, outdir: str, pack: dict,
             tried: list[dict], kept: list[tuple[dict, list[str]]],
             status: str, reason: str, missing_tools: list[str] | None = None,
             unsolvable: bool = False, archive_root: str | None = None) -> dict:
    candidates: list[dict] = []
    roots: list[tuple[dict, str]] = []       # (尝试记录, 绝对路径)
    for record, raw_roots in kept:
        for raw in raw_roots:
            try:
                root = _narrow_single_wrapper(raw)
            except OSError:
                continue
            if not os.path.isdir(root):
                continue
            if any(_inside(existing, root) for _rec, existing in roots):
                continue
            roots = [(rec, r) for rec, r in roots if not _inside(root, r)]
            roots.append((record, root))
    for i, (record, root) in enumerate(roots, 1):
        try:
            cand = _candidate_view(root, archive_root or outdir,
                                   str(record.get("tool") or ""), i)
            if record.get("timeout"):
                cand["interrupted"] = True
                cand["reason"] = ("提取超时，文件可能不完整；"
                                  + str(cand.get("reason") or ""))
            candidates.append(cand)
        except OSError:
            continue
    if status == "awaiting_selection" and not candidates:
        status, reason = "unpack_failed", "unpack_failed"
    diagnostic = {
        "status": status,
        "reason": reason,
        "image": image,
        "image_sha256": image_sha,
        "attempts": tried,
        "candidates": candidates,
        "resume_hint": ("python -m fwmap resume-unpack <本归档> --candidate "
                        f"{candidates[0]['id']} -o <新目录>") if candidates else "",
    }
    log_tail = {
        "awaiting_selection": f"已保留 {len(candidates)} 个候选目录，等待用户选择",
        "missing_tools": "试过的工具这台机器一个都没装",
        "no_output": "工具跑完但没有提取到普通文件",
        "unpack_failed": "所有方案都没解开",
        "move_failed": "根目录转正失败，且没有保留可读的暂存目录",
        "unsolvable": "模型判断公开工具解不了这层壳",
    }.get(status, status)
    return {"image": image, "ok": False, "attempts": tried, "rootfs": None,
            "image_sha256": image_sha, "evidence": pack,
            "unsolvable": unsolvable, "missing_tools": missing_tools or [],
            "reason": reason, "status": status, "candidates": candidates,
            "diagnostic": diagnostic, "diagnostic_summary": log_tail}


def unpack(image: str, outdir: str, *, chat=None, log=print, tools=None,
           archive_root: str | None = None) -> dict:
    """完整流程：证据 → 模型选工具 → 依次试 → 验收（像不像 rootfs）。

    失败不等于「什么都没得到」：工具产出的普通文件会留在本次归档的
    `unpack-attempts/` 下，并登记成候选目录。调用方据此打开诊断页或续做。
    `archive_root` 是候选相对路径的基准；一键分析把 rootfs 放在子目录，
    传归档根，候选路径才能从归档解析。默认等于 outdir。
    """
    archive_root = os.path.abspath(archive_root or outdir)
    pack = evidence(image)
    image_sha = _sha256_file(image)
    log(f"[unpack] {pack['image']} {pack['size_kb']} KB · 头 {pack['head_ascii']!r} · "
        f"熵 {pack['entropy']} · 命中 {[m['magic'] for m in pack['magic_hits']]}"
        + (f" · {pack['note']}" if pack["note"] else ""))

    attempts = plan(pack, chat=chat)
    if not attempts:
        log("[unpack] 模型判断：公开工具解不了这层壳（如实记录，不硬试）")
        return _failure(image, image_sha, outdir, pack, [], [], "unsolvable",
                        "unsolvable", unsolvable=True, archive_root=archive_root)

    tried: list[dict] = []
    kept: list[tuple[dict, list[str]]] = []
    move_failed = False
    os.makedirs(outdir, exist_ok=True)
    attempts_dir = os.path.join(outdir, "unpack-attempts")
    os.makedirs(attempts_dir, exist_ok=True)
    for index, a in enumerate(attempts, 1):
        tool = a["tool"]
        log(f"[unpack] 试 {tool} —— {a.get('why', '')}")
        # 每次尝试一个本次独有的工作区；失败也保留，供诊断页选择。
        attempt = os.path.join(attempts_dir, f"{index:03d}-{tool}")
        try:
            res = _run_tool(tool, image, attempt, timeout=600)
        except Exception as exc:                                  # noqa: BLE001
            res = {"ok": False, "started": True, "error": f"{type(exc).__name__}: {exc}",
                   "error_kind": "exception", "file_count": 0,
                   "candidate_roots": []}
        record = {
            "tool": tool,
            "why": str(a.get("why") or ""),
            "started": bool(res.get("started", True)),
            "ok": bool(res.get("ok")),
            "exit_code": res.get("exit_code"),
            "timeout": bool(res.get("timeout")),
            "missing": bool(res.get("missing")),
            "error": str(res.get("error") or ""),
            "error_kind": str(res.get("error_kind") or ""),
            "outdir": (os.path.relpath(attempt, archive_root).replace(os.sep, "/")
                       if os.path.isdir(attempt) else ""),
            "file_count": int(res.get("file_count") or 0),
            "candidate_count": len(res.get("candidate_roots") or []),
            "kept": bool((res.get("file_count") or 0) > 0
                         and os.path.isdir(attempt)),
        }
        tried.append(record)
        if res["ok"]:
            if res.get("warning"):
                log(f"[unpack] {tool} 有警告但已解出 rootfs："
                    f"{res['warning'][:120]}")
            final = os.path.join(outdir, tool)
            cleanup_error = ""
            rootfs = res.get("dir") or attempt
            if os.path.exists(final):
                try:
                    shutil.rmtree(final)
                except OSError as exc:
                    cleanup_error = f"旧目录清理失败：{exc}"
            if not cleanup_error:
                try:
                    if os.path.abspath(rootfs) != os.path.abspath(final):
                        shutil.move(rootfs, final)
                    rootfs = final
                except OSError as exc:
                    cleanup_error = f"暂存目录转正失败：{exc}"
            if cleanup_error:
                # 旧目录/转正失败：只有根目录仍实际可读，才允许继续使用暂存目录。
                usable, why = _rootfs_state(rootfs)
                if usable:
                    log(f"[unpack] {cleanup_error}；本轮沿用可读的暂存目录 {rootfs}")
                    record["cleanup_error"] = cleanup_error
                    record["kept"] = True
                else:
                    move_failed = True
                    log(f"[unpack] {cleanup_error}；暂存目录不可用：{why}")
                    record["cleanup_error"] = cleanup_error + "；" + why
                    if record["kept"] and os.path.isdir(attempt) \
                            and _dir_readable(attempt):
                        kept.append((record, [attempt]))
                    else:
                        shutil.rmtree(attempt, ignore_errors=True)
                    continue
            usable, why = _rootfs_state(rootfs)
            if not usable:
                # 工具说成功但目录没了/不可读/不像根目录：不能返回 ok=True。
                move_failed = True
                log(f"[unpack] {tool} 报告成功，但根目录不可用：{why}")
                record["cleanup_error"] = why
                if record["kept"] and os.path.isdir(attempt) \
                        and _dir_readable(attempt):
                    kept.append((record, [attempt]))
                else:
                    shutil.rmtree(attempt, ignore_errors=True)
                continue
            record["used"] = True
            log(f"[unpack] {tool} 成功 → {rootfs}"
                f"（{(res.get('verdict') or {}).get('dirs') or []}）")
            # 7z 的三个老毛病：符号链接变成 0 字节文件、链接目标丢失、执行位丢失。
            # 不补的话解出来的固件"能看不能跑"—— 动态链接的程序全都起不来。
            rec = recover_symlinks(image, rootfs, exe=find_tool("7z"))
            sym = repair_symlinks(rootfs)
            ex = fix_exec_bits(rootfs)
            if rec["linked"] or rec["copied"] or sym["fixed"] or ex:
                log(f"[unpack] 自动修复汇总：链接 {rec['linked']}、副本 {rec['copied']}、"
                    f"补执行位 {ex}")
            # 成功时不再保留其他尝试的工作区；但如果本轮只能沿用 attempts 里的
            # 暂存目录，就必须保留它，否则函数返回后 rootfs 会被删掉。
            if not (cleanup_error and _inside(attempts_dir, rootfs)):
                shutil.rmtree(attempts_dir, ignore_errors=True)
            return {"image": image, "ok": True, "tool": tool, "rootfs": rootfs,
                    "image_sha256": image_sha,
                    "cleanup_error": cleanup_error,
                    "warning": res.get("warning") or "",
                    "repaired": {"symlinks": rec["linked"] + sym["fixed"],
                                 "copied": rec["copied"], "exec_bits": ex},
                    "attempts": tried, "evidence": pack, "unsolvable": False,
                    "status": "rootfs_found", "candidates": []}
        log(f"[unpack] {tool} 没成：{str(res.get('error'))[:90]}")
        if record["kept"]:
            roots = res.get("candidate_roots") or [attempt]
            kept.append((record, [r for r in roots if os.path.isdir(r)]))
        else:
            shutil.rmtree(attempt, ignore_errors=True)

    missing = [t["tool"] for t in tried if t.get("missing")]
    if not kept:
        shutil.rmtree(attempts_dir, ignore_errors=True)
    if tried and len(missing) == len(tried):
        log("[unpack] 试过的工具**这台机器一个都没装** —— 这不是固件的问题，"
            "装一个就能继续（Windows 上装 7-Zip 最省事）")
        return _failure(image, image_sha, outdir, pack, tried, [], "missing_tools",
                        "missing_tools", missing_tools=missing,
                        archive_root=archive_root)
    if kept:
        log("[unpack] 工具提取到了文件，但没识别出唯一根目录；保留候选，等待选择")
        return _failure(image, image_sha, outdir, pack, tried, kept,
                        "awaiting_selection", "awaiting_selection",
                        archive_root=archive_root)
    if move_failed:
        return _failure(image, image_sha, outdir, pack, tried, [], "move_failed",
                        "move_failed", archive_root=archive_root)
    total_files = sum(t.get("file_count") or 0 for t in tried)
    if tried and total_files == 0:
        return _failure(image, image_sha, outdir, pack, tried, [], "no_output",
                        "no_output", archive_root=archive_root)
    log("[unpack] 所有方案都没解开 —— 这台固件的壳目前处理不了")
    return _failure(image, image_sha, outdir, pack, tried, [], "unpack_failed",
                    "unpack_failed", archive_root=archive_root)
