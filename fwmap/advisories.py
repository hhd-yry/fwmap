"""组件版本 → 公告适用条件：只回答「这条公告适不适用」，并留下双方证据。

这一层刻意**不做**「全文检索猜关联」：
- 公告记录是结构化保存的：编号、发布方、来源（链接或本地原文）、快照日期、
  产品身份、适用区间、端点是否包含、额外条件。缺的项就写未知，不补。
- 版本只按「数字点分」比较（`1.2.3`、`1.19.4-1`、`2010.11.4-1`）。
  带字母的厂商后缀（`2.0rc1`、`1.2.3-beta`）无法可靠排序 → 进「待核对」。
- 五种状态各有具体理由：匹配 / 产品不匹配 / 版本范围不匹配 / 适用性待核对 / 本次数据未覆盖。
  判断顺序是**先产品身份、再版本区间**：先比版本会把「不同厂商的同名产品」说成
  「版本范围不匹配」，读起来像已经核实过适用性。

记录格式（一个文件一条，或一个数组）：

    {
      "id": "DEMO-001",
      "publisher": "示例厂商（演示数据）",
      "source": {"type": "local", "path": "examples/.../DEMO-001.json",
                 "url": "", "snapshot": "2026-11-29"},
      "product": {"vendor": null, "name": "demo-component", "aliases": ["示例组件"]},
      "versions": {"scheme": "numeric_dotted", "introduced": "1.0", "fixed": "2.1",
                   "include_introduced": true, "include_fixed": false},
      "conditions": [],
      "severity": "high",
      "summary": "……",
      "advice": "升级到 2.1 或以上"
    }
"""
from __future__ import annotations

import json
import os
import re

MATCHED = "matched"           # 与公告适用条件匹配
PRODUCT_MISMATCH = "product_mismatch"  # 已知是不同厂商的产品
OUT_OF_RANGE = "out_of_range"  # 版本明确在范围外
NEEDS_CHECK = "needs_check"    # 适用性待核对（缺版本/冲突/身份未确认/条件未知/格式不可比）
NOT_COVERED = "not_covered"    # 本次数据未覆盖（没有对应公告）

STATUS_LABEL = {
    MATCHED: "与公告适用条件匹配",
    PRODUCT_MISMATCH: "该公告产品不匹配",
    OUT_OF_RANGE: "该公告版本范围不匹配",
    NEEDS_CHECK: "适用性待核对",
    NOT_COVERED: "本次数据未覆盖",
}

# 聚合一个组件的多条公告时，谁说了算：宁可「待核对」，也不替用户拍板
_PRIORITY = {NEEDS_CHECK: 0, MATCHED: 1, PRODUCT_MISMATCH: 2,
             OUT_OF_RANGE: 3, NOT_COVERED: 4}


def default_dir() -> str:
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "data", "advisories")


def _norm(v) -> str:
    return str(v or "").strip().lower()


def load(path: str | None = None) -> list[dict]:
    """读公告记录。path 可以是文件或目录；不给就用 data/advisories。"""
    target = path or default_dir()
    files: list[str] = []
    if os.path.isdir(target):
        for name in sorted(os.listdir(target)):
            if name.lower().endswith(".json"):
                files.append(os.path.join(target, name))
    elif os.path.isfile(target):
        files = [target]
    out: list[dict] = []
    for f in files:
        try:
            with open(f, encoding="utf-8-sig") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict) and "advisories" in data:
            items = data["advisories"]
        elif isinstance(data, dict):
            items = [data]          # 一个文件一条记录
        else:
            items = []
        if isinstance(items, dict):
            items = [items]
        for rec in items or []:
            if isinstance(rec, dict) and rec.get("id"):
                rec.setdefault("source", {})
                rec["source"].setdefault("path", os.path.abspath(f))
                out.append(rec)
    return out


def parse_version(v) -> tuple[int, ...] | None:
    """只接受数字点分版本；带字母后缀的一律返回 None（无法可靠比较）。"""
    s = str(v or "").strip()
    if not s or not re.fullmatch(r"\d+(?:[._-]\d+)*", s):
        return None
    return tuple(int(p) for p in re.split(r"[._-]", s))


def _cmp(a: tuple, b: tuple) -> int:
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def range_text(spec: dict) -> str:
    lo = spec.get("introduced")
    hi = spec.get("fixed")
    inc_lo = spec.get("include_introduced", True)
    inc_hi = spec.get("include_fixed", False)
    parts = []
    if lo:
        parts.append(f"{'>=' if inc_lo else '>'} {lo}")
    if hi:
        parts.append(f"{'<=' if inc_hi else '<'} {hi}")
    return " 且 ".join(parts) if parts else "公告没有给出可比较的版本区间"


def _name_keys(rec: dict) -> set[str]:
    prod = rec.get("product") or {}
    keys = {_norm(prod.get("name"))}
    keys.update(_norm(a) for a in (prod.get("aliases") or []))
    keys.discard("")
    return keys


def _item(rec: dict, status: str, reason: str, short: str = "") -> dict:
    spec = rec.get("versions") or {}
    src = rec.get("source") or {}
    return {
        "id": rec.get("id"),
        "publisher": rec.get("publisher") or "",
        "status": status,
        "short": short,
        "reason": reason,
        "range_text": range_text(spec),
        "conditions": list(rec.get("conditions") or []),
        "advice": rec.get("advice") or "",
        "severity": rec.get("severity") or "",
        "source": {"path": src.get("path") or "", "url": src.get("url") or "",
                   "snapshot": src.get("snapshot") or ""},
    }


def judge_one(comp: dict, version: str, rec: dict) -> tuple[str, str, str]:
    """单条公告对单个组件：返回 (状态, 理由, 短标签)。

    **先确认产品身份，再比较版本**：先比版本会得出「版本范围不匹配」，
    读起来像已经核实过这条公告适用——其实连是不是同一个产品都还没确认。
    """
    prod = rec.get("product") or {}
    rec_vendor = _norm(prod.get("vendor"))
    comp_vendor = _norm(comp.get("vendor"))
    if rec_vendor:
        if not comp_vendor:
            return (NEEDS_CHECK,
                    f"公告限定厂商 `{prod.get('vendor')}`，本次没有确认组件厂商，"
                    "要先确认产品身份才谈得上版本区间",
                    "身份待核对")
        if comp_vendor != rec_vendor:
            return (PRODUCT_MISMATCH,
                    f"组件厂商 `{comp.get('vendor')}` 与公告厂商 "
                    f"`{prod.get('vendor')}` 不同，不是同一个产品",
                    "产品不匹配")

    ver = parse_version(version)
    spec = rec.get("versions") or {}
    if ver is None:
        return (NEEDS_CHECK, f"版本 `{version}` 含无法比较的后缀，不能按区间判断",
                "版本后缀不可比")
    lo, hi = spec.get("introduced"), spec.get("fixed")
    p_lo = parse_version(lo) if lo else None
    p_hi = parse_version(hi) if hi else None
    if (lo and p_lo is None) or (hi and p_hi is None):
        return NEEDS_CHECK, "公告的版本端点无法比较（不是数字点分格式）", "公告端点不可比"
    if p_lo is None and p_hi is None:
        return NEEDS_CHECK, "公告没有给出可比较的版本区间", "公告没给区间"

    if p_lo is not None:
        c = _cmp(ver, p_lo)
        if c < 0 or (c == 0 and not spec.get("include_introduced", True)):
            return (OUT_OF_RANGE,
                    f"版本 {version} 早于受影响区间（{range_text(spec)}）",
                    "早于受影响版本")
    if p_hi is not None:
        c = _cmp(ver, p_hi)
        if c > 0 or (c == 0 and not spec.get("include_fixed", False)):
            return (OUT_OF_RANGE,
                    f"版本 {version} 已达到修复版本（{range_text(spec)}）",
                    "已达到修复版本")

    conds = [str(c) for c in (rec.get("conditions") or []) if str(c).strip()]
    if conds:
        # 条件原文在下面的「额外条件」一行里给，这里只说「为什么还不能定」
        return (NEEDS_CHECK,
                f"版本 {version} 在区间内，但公告还有额外适用条件未核实",
                "有未核实条件")
    return MATCHED, f"版本 {version} 落在 {range_text(spec)}", ""


def _summary(status: str, items: list[dict]) -> str:
    if status == MATCHED:
        ids = [i["id"] for i in items if i["status"] == MATCHED]
        return (f"与 `{ids[0]}` 匹配" if len(ids) == 1
                else f"与 `{ids[0]}` 等 {len(ids)} 条公告匹配")
    if status == PRODUCT_MISMATCH:
        ids = [i["id"] for i in items if i["status"] == PRODUCT_MISMATCH]
        base = f"`{ids[0]}` 产品不匹配"
        return base if len(ids) == 1 else f"{base}（共 {len(ids)} 条）"
    if status == OUT_OF_RANGE:
        ids = [i["id"] for i in items if i["status"] == OUT_OF_RANGE]
        base = f"`{ids[0]}` 版本范围不匹配"
        return base if len(ids) == 1 else f"{base}（共 {len(ids)} 条）"
    if status == NEEDS_CHECK:
        short = next((i.get("short") for i in items if i.get("short")), "")
        if not short:
            return "待核对"
        # 短标签本身就是一句完整的话（如「身份待核对」）时不再套一层括号
        return short if "待核对" in short else f"待核对（{short}）"
    return "本次数据未覆盖"


def match_one(comp: dict, records: list[dict]) -> dict:
    """一个组件的公告适用性：状态 + 一句话结论 + 每条公告的判断依据。"""
    hits = [r for r in records if _norm(comp.get("name")) in _name_keys(r)]
    st = comp.get("status")

    if st == "conflict":
        why = "同一组件出现多个版本，无法确定按哪个比对"
        return {"status": NEEDS_CHECK, "text": "待核对（版本冲突）",
                "items": [_item(r, NEEDS_CHECK, why, "版本冲突") for r in hits],
                "reason": why}
    version = comp.get("version") if st == "confirmed" else None
    if not version:
        why = "没有可靠版本，无法比对公告的适用区间"
        # 有同名公告时把公告本身列出来：用户至少能看到「查到的是哪一条、区间是什么」
        return {"status": NEEDS_CHECK, "text": "待核对（缺版本）",
                "items": [_item(r, NEEDS_CHECK, why, "缺版本") for r in hits],
                "reason": why if hits else "只有组件名称，没有可靠版本"}
    if not hits:
        return {"status": NOT_COVERED, "text": "本次数据未覆盖", "items": [],
                "reason": "本地公告数据里没有这个组件的记录（不代表没有公告）"}

    items = []
    for rec in hits:
        s, why, short = judge_one(comp, version, rec)
        items.append(_item(rec, s, why, short))
    status = min((i["status"] for i in items), key=lambda s: _PRIORITY[s])
    return {"status": status, "text": _summary(status, items), "items": items,
            "reason": items[0]["reason"] if items else ""}


def attach(result: dict, records: list[dict] | None = None) -> dict:
    """把公告判断写进组件清单（components.json），首页与 CLI 共用这一份。"""
    records = load() if records is None else records
    comps = result.get("components") or []
    result["advisories"] = {_norm(c.get("name")): match_one(c, records) for c in comps}
    result["advisory_data"] = {
        "count": len(records),
        "path": default_dir(),
        "ids": sorted({str(r.get("id")) for r in records}),
        "note": ("公告记录是本地结构化数据；只按产品名与版本区间判断，"
                 "不按描述全文猜关联" if records else "本地没有公告数据，全部标为「未覆盖」"),
    }
    return result
