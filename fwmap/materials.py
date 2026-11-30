"""把一次运行附带的材料绑定到具体告警。

材料放在 `<输出目录>/materials/<条目>/`：
- `bind.json`：绑定条件（binary / function / source_param / sink 任选，全部匹配才算）
- `requirement.json`：检查要求（例如日志遮盖的字段）
- `decompiled.txt`：反编译摘录
- `selftest.log`（可选）：同构建正常运行日志

只有显式放了材料才会触发；没有材料时裁决与现在完全一致。
`FWMAP_MATERIALS=off` 可以一键停用这条规则（回退用）。
"""
from __future__ import annotations

import json
import os
from pathlib import Path

FIELDS = ("binary", "function", "source_param", "sink")
MATERIAL_FILES = ("requirement.md", "decompiled.txt", "selftest.log")


def enabled() -> bool:
    return os.environ.get("FWMAP_MATERIALS", "on").strip().lower() not in (
        "off", "0", "false", "no")


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def load(materials_dir: str) -> list[dict]:
    """读取材料条目；坏条目跳过（不打断整次裁决）。"""
    root = Path(materials_dir)
    if not root.is_dir():
        return []
    items = []
    for entry in sorted(root.iterdir()):
        if not entry.is_dir():
            continue
        try:
            bind = json.loads((entry / "bind.json").read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        requirement = None
        try:
            requirement = json.loads(
                (entry / "requirement.json").read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            pass
        items.append({
            "name": entry.name,
            "bind": bind if isinstance(bind, dict) else {},
            "requirement": requirement,
            "material": {
                "component": ((requirement or {}).get("applies_to")
                              or (bind or {}).get("binary") or ""),
                "code": _read_lines(entry / "decompiled.txt"),
                "log": _read_lines(entry / "selftest.log"),
                "paths": {"code": f"materials/{entry.name}/decompiled.html",
                          "log": f"materials/{entry.name}/selftest.html"},
            },
        })
    return items


def matches(item: dict, binary: str, row: dict) -> bool:
    bind = item.get("bind") or {}
    chain = row.get("chain") or {}
    for field in FIELDS:
        want = bind.get(field)
        if not want:
            continue
        got = binary if field == "binary" else str(chain.get(field) or "")
        if str(want) != got:
            return False
    return True


def provider(items: list[dict]):
    """给 adjudicate 用的 material_for(binary,row)。"""
    def material_for(binary: str, row: dict):
        for item in items:
            if matches(item, binary, row):
                return {"material": item["material"],
                        "requirement": item["requirement"],
                        "note": item["name"]}
        return None
    return material_for


def render(items: list[dict], outdir: str) -> list[str]:
    """把材料渲染成可点开的页面（带行锚点），返回渲染失败的名字。"""
    from . import verdict

    failed = []
    for item in items:
        base = os.path.join(outdir, "materials", item["name"])
        for name in MATERIAL_FILES:
            src = os.path.join(base, name)
            if not os.path.isfile(src):
                continue
            dst = os.path.join(base, os.path.splitext(name)[0] + ".html")
            try:
                verdict.render_material(src, dst, title=f"{item['name']} · {name}")
            except Exception:                              # noqa: BLE001
                failed.append(item["name"])
    return failed
