"""从 rootfs 里识别组件名与版本，并**把每条版本指回原文件与字段**。

原则（来自评审要求）：
- 只读文件，不执行固件里的任何程序；
- 优先读结构化元数据（包管理状态、系统版本清单）；
- 读不到版本就写「名称候选，版本未知」——**不推测版本**；
- 两个来源矛盾时两边都留，标 `conflict`，不替用户选；
- 同一实体（如 busybox 与它的多个链接副本）不重复计数。

    fwmap components <rootfs> [--advisories 公告目录] [--json 输出.json]

`--advisories` 不给时读仓库的 `data/advisories/`；目录不存在就全部标「本次数据未覆盖」。
"""
from __future__ import annotations

import json
import os
import re

# 结构化来源：路径 → 解析器名。按可信度从高到低。
PKG_STATUS = (
    "var/lib/dpkg/status",
    "usr/lib/opkg/status",
    "var/lib/opkg/status",
    "usr/lib/ipkg/status",
)
OS_RELEASE = ("etc/openwrt_release", "etc/os-release", "etc/fw_version",
              "etc/buildinfo", "etc/version")


def _read(root: str, rel: str, limit: int = 4 << 20) -> str | None:
    path = os.path.join(root, *rel.split("/"))
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "rb") as fh:
            raw = fh.read(limit)
        return raw.decode("utf-8", "replace")
    except OSError:
        return None


def _pkg_status(root: str, rel: str) -> list[dict]:
    """解析 dpkg/opkg 的 status 文件：空行分块，取 Package / Version 与行号。"""
    text = _read(root, rel)
    if not text:
        return []
    out, name, ver, name_line, ver_line = [], None, None, 0, 0
    for i, line in enumerate(text.splitlines(), 1):
        line = line.rstrip()
        if not line.strip():
            if name:
                out.append({"name": name, "version": ver,
                            "version_text": ver, "evidence": {
                                "type": "package_db", "path": rel,
                                "field": "Package/Version",
                                "line": ver_line or name_line}})
            name = ver = None
            name_line = ver_line = 0        # 下一块不能沿用上一块的行号
            continue
        if line.startswith("Package:"):
            name = line.split(":", 1)[1].strip()
            name_line = i
            ver = None
            ver_line = 0
        elif line.startswith("Version:"):
            ver = line.split(":", 1)[1].strip()
            ver_line = i
    if name:
        out.append({"name": name, "version": ver, "version_text": ver,
                    "evidence": {"type": "package_db", "path": rel,
                                 "field": "Package/Version",
                                 "line": ver_line or name_line}})
    return out


def _os_release(root: str, rel: str) -> list[dict]:
    """OpenWrt 的 openwrt_release / os-release：DISTRIB_ID + DISTRIB_RELEASE。"""
    text = _read(root, rel)
    if not text:
        return []
    fields = {}
    lines = {}
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*([A-Z_]+)\s*=\s*['\"]?([^'\"]*)['\"]?\s*$", line)
        if m:
            fields[m.group(1)] = m.group(2).strip()
            lines[m.group(1)] = i
    name = fields.get("DISTRIB_ID") or fields.get("NAME")
    ver = (fields.get("DISTRIB_RELEASE") or fields.get("VERSION_ID"))
    if not name and not ver:
        return []
    # 带上架构/描述，但只作为文本证据，不当版本
    text_parts = [f"{k}={fields[k]}" for k in
                  ("DISTRIB_ID", "DISTRIB_RELEASE", "DISTRIB_ARCH")
                  if k in fields] or [f"{k}={v}" for k, v in fields.items()]
    return [{"name": name or os.path.basename(rel), "version": ver,
             "version_text": " ".join(text_parts) if text_parts else None,
             "evidence": {"type": "os_release", "path": rel,
                          "field": "DISTRIB_ID/DISTRIB_RELEASE",
                          "line": lines.get("DISTRIB_RELEASE")
                          or lines.get("DISTRIB_ID") or 1}}]


def _fingerprint(path: str) -> str | None:
    """内容指纹：用来把「同一实体的多个名字/副本」归到一个组件。"""
    import hashlib
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _binary_names(root: str, limit: int = 40) -> list[dict]:
    """没有包清单的老固件：至少把重要二进制的**名字**列出来，版本写未知。

    同一份内容出现多次（busybox 的 applet 副本、Windows 上的链接副本）只算一个实体，
    其余作为别名记下 —— 否则会把 busybox 数成二十个「独立组件」。
    """
    out = []
    for base, _dirs, files in os.walk(root):
        rel_dir = os.path.relpath(base, root).replace("\\", "/")
        depth = 0 if rel_dir == "." else rel_dir.count("/") + 1
        if depth > 2:
            _dirs[:] = []
            continue
        for name in files:
            path = os.path.join(base, name)
            try:
                if os.path.getsize(path) < 64 * 1024:
                    continue
                with open(path, "rb") as fh:
                    if fh.read(4) != b"\x7fELF":
                        continue
            except OSError:
                continue
            rel = (rel_dir + "/" + name).lstrip("./")
            out.append({"name": name, "version": None, "version_text": None,
                        "fp": _fingerprint(path),
                        "evidence": {"type": "binary_name", "path": rel,
                                     "field": "文件名（无版本信息）", "line": 0}})
            if len(out) >= limit:
                return out
    return out


def _merge_aliases(items: list[dict]) -> list[dict]:
    """按内容指纹把同一实体的多个路径并成一条，其余记进 aliases。"""
    groups: dict[str, list[dict]] = {}
    for c in items:
        key = c.get("fp") or f"name:{c['name']}"
        groups.setdefault(key, []).append(c)
    out = []
    for key, group in groups.items():
        # 代表名：优先 busybox（applet 副本是最常见的成组情况），
        # 否则取路径最短、再按字典序 —— 只是展示用，别名全部保留。
        group.sort(key=lambda c: (
            0 if os.path.basename(c["evidence"]["path"]) == "busybox" else 1,
            len(c["evidence"]["path"]), c["evidence"]["path"]))
        main = group[0]
        aliases = [g["evidence"]["path"] for g in group[1:]]
        out.append({"name": main["name"], "version": main.get("version"),
                    "version_text": main.get("version_text"),
                    "evidence": main["evidence"], "aliases": aliases})
    return out


def scan(root: str, max_binaries: int = 20) -> dict:
    """返回 {"components": [...], "coverage": {...}}。只读，不执行。"""
    found: list[dict] = []
    used = {"package_db": None, "os_release": None}
    for rel in PKG_STATUS:
        items = _pkg_status(root, rel)
        if items:
            used["package_db"] = rel
            found.extend(items)
            break
    for rel in OS_RELEASE:
        items = _os_release(root, rel)
        if items:
            used["os_release"] = rel
            found.extend(items)
            break

    structural = bool(found)
    if not structural:
        found = _merge_aliases(_binary_names(root, limit=max_binaries))

    # 合并同名组件：版本一致就合并证据；不一致标 conflict
    merged: dict[str, dict] = {}
    for c in found:
        key = str(c["name"]).strip().lower()
        if not key:
            continue
        aliases = list(c.get("aliases") or [])
        cur = merged.get(key)
        if cur is None:
            merged[key] = {"name": c["name"], "versions": [],
                           "evidence": [c["evidence"]],
                           "aliases": aliases,
                           "kind": c["evidence"]["type"]}
            if c.get("version"):
                merged[key]["versions"].append(c["version"])
            continue
        cur["evidence"].append(c["evidence"])
        cur["aliases"].extend(aliases)
        if c.get("version") and c["version"] not in cur["versions"]:
            cur["versions"].append(c["version"])

    components = []
    for key, c in sorted(merged.items()):
        versions = c["versions"]
        if len(versions) == 1:
            status = "confirmed"
            version = versions[0]
        elif len(versions) > 1:
            status = "conflict"
            version = None
        else:
            status = "name_only"
            version = None
        components.append({
            "name": c["name"],
            "version": version,
            "version_text": " / ".join(versions) if versions else None,
            "status": status,
            "evidence": c["evidence"],
            "aliases": c.get("aliases") or [],
        })

    return {
        "rootfs": os.path.abspath(root),
        "sources": used,
        "structural": structural,
        "components": components,
        "coverage": {
            "package_db": bool(used["package_db"]),
            "os_release": bool(used["os_release"]),
            "note": ("读到结构化元数据，版本可直接回查原字段" if structural
                     else "没找到包清单/版本清单：只能给出名称候选，版本未知"),
        },
    }


# 公告适用性的五种状态（见 advisories.py；缺版本/冲突时用这里的兜底）
ADV_MATCHED = "matched"        # 与公告适用条件匹配
ADV_OUT = "out_of_range"       # 版本明确在范围外
ADV_CHECK = "needs_check"      # 适用性待核对（缺版本 / 版本冲突 / 条件未知）
ADV_NONE = "not_covered"       # 本次数据未覆盖（没有对应公告源）


def advisory_state(comp: dict, match: dict | None = None) -> tuple[str, str]:
    """这个组件现在能不能说「公告适用」：先看版本，再看有没有公告数据。

    版本都没有的时候不写「未覆盖」——那会让人以为是公告库缺一条；
    真正的问题是**没版本可比**，所以写「待核对」并说明缺什么。
    """
    st = comp.get("status")
    if st == "conflict":
        return ADV_CHECK, "待核对（版本冲突）"
    if st != "confirmed":
        return ADV_CHECK, "待核对（缺版本）"
    if not match:
        return ADV_NONE, "本次数据未覆盖"
    return str(match.get("status") or ADV_CHECK), str(match.get("text") or "待核对")


def _rel(p: str) -> str:
    """公告来源在页面里用仓库相对路径，别把本机绝对路径写进报告。"""
    try:
        r = os.path.relpath(str(p))
    except (OSError, ValueError):
        return str(p)
    return r.replace("\\", "/") if not r.startswith("..") else str(p)


def _advisory_detail(comps: list[dict], adv: dict) -> list[str]:
    """双方证据：组件侧给版本与出处，公告侧给编号、区间、条件和原文位置。"""
    out: list[str] = []
    for c in comps:
        m = adv.get(str(c["name"]).strip().lower()) or {}
        items = m.get("items") or []
        if not items:
            continue
        ev = c["evidence"][0]
        pos = f"{ev['path']}" + (f" : 第 {ev['line']} 行" if ev.get("line") else "")
        out.append("")
        out.append(f"- `{c['name']}` **{c.get('version') or '未知'}**"
                   f"（依据 `{pos}` {ev.get('field') or ''}）→ **{m.get('text')}**")
        for it in items:
            head = [f"公告 `{it.get('id')}`"]
            if it.get("publisher"):
                head.append(str(it["publisher"]))
            src = it.get("source") or {}
            if src.get("snapshot"):
                head.append(f"快照 {src['snapshot']}")
            head.append(f"适用区间 {it.get('range_text')}")
            out.append("  - " + " · ".join(head))
            if it.get("reason"):
                out.append(f"  - 判断：{it['reason']}")
            if it.get("conditions"):
                out.append("  - 额外条件：" + "；".join(str(x) for x in it["conditions"]))
            if it.get("advice"):
                out.append(f"  - 厂商建议：{it['advice']}")
            loc = src.get("url") or src.get("path")
            if src.get("url"):
                out.append(f"  - 公告来源：[{it.get('id')} 原文]({src['url']})")
            elif loc:
                out.append(f"  - 公告来源：`{_rel(loc)}`")
    return out


def render_markdown(result: dict, advisories: dict | None = None,
                    heading: str | None = "## 组件与版本依据") -> str:
    lines = [heading, ""] if heading else []
    adv = advisories if advisories is not None else (result.get("advisories") or {})
    cov = result.get("coverage") or {}
    lines.append(f"- 来源：{cov.get('note')}")
    if result.get("sources", {}).get("package_db"):
        lines.append(f"- 包清单：`{result['sources']['package_db']}`")
    if result.get("sources", {}).get("os_release"):
        lines.append(f"- 版本清单：`{result['sources']['os_release']}`")
    comps = result.get("components") or []
    confirmed = [c for c in comps if c["status"] == "confirmed"]
    conflict = [c for c in comps if c["status"] == "conflict"]
    unknown = [c for c in comps if c["status"] == "name_only"]
    lines.append(f"- 组件 {len(comps)} 个：有版本 {len(confirmed)}、"
                 f"版本冲突 {len(conflict)}、仅名称 {len(unknown)}")
    lines.append("")
    if comps:
        lines.append("| 组件 | 版本 | 版本状态 | 依据（相对路径 : 字段） | 公告适用性 | 别名 |")
        lines.append("|---|---|---|---|---|---|")
        for c in comps[:20]:
            ev = c["evidence"][0]
            pos = f"{ev['path']}"
            if ev.get("line"):
                pos += f" : 第 {ev['line']} 行"
            status = {"confirmed": "有版本", "conflict": "版本冲突",
                      "name_only": "名称候选，版本未知"}[c["status"]]
            # `confirmed` 只表示版本有依据，和候选判词不是一回事。
            adv_state = advisory_state(c, adv.get(str(c["name"]).strip().lower()))
            aliases = c.get("aliases") or []
            alias_txt = (f"另 {len(aliases)} 个同内容副本" if aliases else "—")
            lines.append(f"| `{c['name']}` | {c['version'] or '未知'} | {status} | "
                         f"`{pos}` {ev.get('field') or ''} | {adv_state[1]} | {alias_txt} |")
        if len(comps) > 20:
            lines.append(f"| … | 另有 {len(comps) - 20} 个 | | | | |")
        aliased = [c for c in comps if c.get("aliases")]
        if aliased:
            sample = aliased[0]
            lines.append("")
            lines.append(f"> 已按**内容指纹**归并同一实体：例如 `{sample['name']}` 另有 "
                         f"{len(sample['aliases'])} 个同内容副本"
                         f"（如 `{sample['aliases'][0]}`），不重复计为独立组件。")
        detail = _advisory_detail(comps, adv)
        if detail:
            lines.append("")
            lines.append("**公告依据（组件侧与公告侧，可逐条核对）**")
            lines.extend(detail)
    if comps and not confirmed:
        lines.append("")
        lines.append(f"- 公告适用性：**待核对** —— 这 {len(comps)} 个组件都没有可靠版本，"
                     "没法比对公告的适用区间。")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import sys
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print(__doc__)
        return 2
    root = argv[0]
    adv_dir = argv[argv.index("--advisories") + 1] if "--advisories" in argv else None
    res = scan(root)
    from . import advisories as _A

    _A.attach(res, _A.load(adv_dir))
    if "--json" in argv:
        out = argv[argv.index("--json") + 1]
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, ensure_ascii=False, indent=1)
        print(f"已写出：{out}")
    print(render_markdown(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
