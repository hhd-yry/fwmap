"""把一次运行附带的材料绑定到具体告警。

材料放在 `<输出目录>/materials/<条目>/`：
- `bind.json`：绑定条件（binary / function / source_param / sink，全部匹配才算）；
  自动采集时还要写 `run`、`program_sha256`、`rule`，便于核对来源。
- `requirement.json`：检查要求（字段、必须遮盖、观察标记值）
- `decompiled.txt`：反编译摘录
- `selftest.log`（可选）：同构建正常运行日志

绑定规则（2026-12-02 收紧）：
- **空绑定 / 只有未知字段** 不算匹配：至少写上 binary/function/source_param/sink 之一；
- 一份材料同时匹配多行 → 冲突，不用（避免「排序第一份」悄悄生效）；
- 自动入口只认**本次运行、同一目标程序摘要**的材料；旧运行的材料跳过并写明原因；
- 手动执行 `fwmap materials` 可以导入没有来源信息的材料（标明「来源未核对」），
  旧运行材料要显式 `--import`。

`FWMAP_MATERIALS=off` 可以一键停用这条规则（回退用）。
"""
from __future__ import annotations

import json
import os
from pathlib import Path

FIELDS = ("binary", "function", "source_param", "sink")
# bind.json 里不是绑定条件的键：来源与检查位置
META = ("schema", "run", "program_sha256", "rule", "check", "note")
MATERIAL_FILES = ("requirement.md", "requirement.json", "decompiled.txt", "selftest.log")


def enabled() -> bool:
    return os.environ.get("FWMAP_MATERIALS", "on").strip().lower() not in (
        "off", "0", "false", "no")


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    except OSError:
        return []


def _json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def load(materials_dir: str, run_id: str = "") -> list[dict]:
    """读取材料条目；坏条目也返回（带 issue），由调用方决定怎么跳过。"""
    root = Path(materials_dir)
    if not root.is_dir():
        return []
    items = []
    for entry in sorted(root.iterdir()):
        if not entry.is_dir():
            continue
        bind = _json(entry / "bind.json")
        if not isinstance(bind, dict):
            items.append({
                "name": entry.name, "bind": {}, "requirement": None,
                "material": {}, "issue": "bind.json 缺失或读不出来（无法确定绑定对象）",
                "provenance": {}, "unknown_fields": [],
            })
            continue
        requirement = _json(entry / "requirement.json")
        code = _read_lines(entry / "decompiled.txt")
        log = _read_lines(entry / "selftest.log")
        known = [f for f in FIELDS if str(bind.get(f) or "").strip()]
        unknown = [k for k in bind if k not in FIELDS and k not in META]
        issue = ""
        if not known:
            issue = ("绑定为空：bind.json 没有写 binary / function / source_param / sink "
                     "中的任何一项，不能用来匹配告警")
        elif not isinstance(requirement, dict):
            issue = "没有 requirement.json（缺「依据哪条要求」）"
        elif not code:
            issue = "没有 decompiled.txt（缺代码摘录，无法定位检查位置）"
        provenance = {
            "run": str(bind.get("run") or ""),
            "program_sha256": str(bind.get("program_sha256") or ""),
            "rule": str(bind.get("rule") or ""),
            "check": bind.get("check") if isinstance(bind.get("check"), dict) else {},
        }
        items.append({
            "name": entry.name,
            "bind": bind,
            "requirement": requirement if isinstance(requirement, dict) else None,
            "material": {
                "component": ((requirement or {}).get("applies_to")
                              or bind.get("binary") or ""),
                "code": code,
                "log": log,
                "paths": {
                    "code": f"materials/{entry.name}/decompiled.html",
                    "log": f"materials/{entry.name}/selftest.html",
                    "requirement": f"materials/{entry.name}/requirement.html",
                },
            },
            "issue": issue,
            "provenance": provenance,
            "unknown_fields": unknown,
        })
    return items


def matches(item: dict, binary: str, row: dict) -> bool:
    """绑定条件是否命中这一行。

    空绑定一律不命中；未知字段不影响已写明的条件（只在读取时提示）。
    """
    bind = item.get("bind") or {}
    chain = row.get("chain") or {}
    known = [f for f in FIELDS if str(bind.get(f) or "").strip()]
    if not known:
        return False
    for field in known:
        want = str(bind.get(field) or "")
        got = binary if field == "binary" else str(chain.get(field) or "")
        if want != got:
            return False
    return True


def _digest(path: str) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _source_issue(item: dict, binary: str, run_id: str, sha: str,
                  strict: bool, allow_stale: bool) -> str:
    """来源核对：返回空串表示可用，否则是跳过的原因。"""
    prov = item.get("provenance") or {}
    prow, psha = str(prov.get("run") or ""), str(prov.get("program_sha256") or "")
    if psha and sha and psha != sha:
        return "目标程序摘要不符（材料是另一份构建）"
    if psha and not sha:
        return "本次找不到目标程序文件，无法核对材料来源"
    if strict:
        if not prow or not psha:
            return "来源未记录（不是本次运行采集的材料）"
        if run_id and prow != run_id:
            return f"材料来自另一次运行（{prow}），本次为 {run_id}"
        return ""
    # 手动重算：允许没有来源信息的材料，但旧运行材料要显式导入
    if prow and run_id and prow != run_id and not allow_stale:
        return f"材料来自另一次运行（{prow}）；确认要导入请加 --import"
    return ""


def source_issue(item: dict, binary: str, run_id: str, sha: str,
                 strict: bool = True, allow_stale: bool = False) -> str:
    """给独立检查项使用：与普通告警材料同一套来源核对。"""
    return _source_issue(item, binary, run_id, sha, strict, allow_stale)


def provider(items: list[dict], run_id: str = "", sha_for=None,
             strict: bool = False, allow_stale: bool = False):
    """给 adjudicate 用的 material_for(binary,row)，并记录读到 / 绑定 / 跳过。

    - strict=True 是自动入口：只认本次运行、同一程序摘要的材料；
    - strict=False 是手动重算：没有来源信息的材料可用（标明未核对）。
    """
    read = [{"name": item["name"],
             "issue": item.get("issue") or "",
             "run": (item.get("provenance") or {}).get("run") or "",
             "sha256": (item.get("provenance") or {}).get("program_sha256") or "",
             "rule": (item.get("provenance") or {}).get("rule") or ""}
            for item in items]
    skipped: list[dict] = []
    bound: list[dict] = []
    _skipped_names: set[str] = set()

    def skip(name: str, reason: str) -> None:
        if name in _skipped_names:
            return
        _skipped_names.add(name)
        skipped.append({"name": name, "reason": reason})

    def material_for(binary: str, row: dict):
        sha = ""
        if sha_for is not None:
            try:
                sha = sha_for(binary) or ""
            except OSError:
                sha = ""
        candidates = []
        for item in items:
            if item.get("issue"):
                skip(item["name"], item["issue"])
                continue
            if not matches(item, binary, row):
                continue
            why = _source_issue(item, binary, run_id, sha, strict, allow_stale)
            if why:
                skip(item["name"], why)
                continue
            candidates.append(item)
        if not candidates:
            return None
        if len(candidates) > 1:
            names = "、".join(c["name"] for c in candidates)
            for c in candidates:
                skip(c["name"], f"同时匹配同一行（{names}），无法确定用哪一份")
            return None
        item = candidates[0]
        prov = item.get("provenance") or {}
        bound.append({"name": item["name"], "binary": binary,
                      "function": (row.get("chain") or {}).get("function") or ""})
        return {"material": item["material"],
                "requirement": item["requirement"],
                "note": item["name"],
                "run": prov.get("run") or "",
                "verified": bool(prov.get("run") and prov.get("program_sha256"))}

    material_for.read = read
    material_for.bound = bound
    material_for.skipped = skipped

    def report() -> dict:
        return {"read": read, "bound": bound, "skipped": skipped}

    material_for.report = report
    return material_for


def render(items: list[dict], outdir: str) -> list[str]:
    """把材料渲染成可点开的页面（带行锚点），日志与要求走脱敏视图。"""
    from . import redact, verdict

    failed = []
    for item in items:
        base = os.path.join(outdir, "materials", item["name"])
        for name in MATERIAL_FILES:
            src = os.path.join(base, name)
            if not os.path.isfile(src):
                continue
            stem = "requirement" if name.startswith("requirement") \
                else os.path.splitext(name)[0]
            dst = os.path.join(base, stem + ".html")
            transform = redact.material(name, item.get("requirement"))
            try:
                verdict.render_material(src, dst, title=f"{item['name']} · {name}",
                                        transform=transform)
            except Exception:                              # noqa: BLE001
                failed.append(item["name"])
    return failed
