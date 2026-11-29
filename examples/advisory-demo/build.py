"""生成组件公告演示页：虚构组件 + 虚构公告，覆盖五种展示状态。

    python examples/advisory-demo/build.py

产物写到本目录的 `preview/`：`体检报告.html` 可直接打开。数据全部虚构，
页首有「演示数据」标记；不要把这批组件或公告当成真实产品记录。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)

from fwmap import advisories as A  # noqa: E402
from fwmap import components as C  # noqa: E402
from fwmap import health  # noqa: E402
from fwmap import triage  # noqa: E402

OUT = os.path.join(HERE, "preview")
ROOTFS = os.path.join(HERE, "rootfs")
ADV_DIR = os.path.join(HERE, "advisories")

DEMO_NOTICE = ("本页由 examples/advisory-demo 生成：组件、版本、公告均为虚构，"
               "用来演示「匹配 / 产品不匹配 / 范围不匹配 / 待核对 / 未覆盖」五种状态。")


def demo_report() -> dict:
    chains = [
        {"function": "demo_cgi", "address": "00401000", "source_api": "get_cgi",
         "source_param": "host", "sink": "_system", "sink_category": "ci",
         "sink_args": "local_38", "via": "local_38", "hops": 1, "verdict": "keep",
         "missing_evidence": ["没有动态验证"]},
        {"function": "demo_cgi_form", "address": "00401100", "source_api": "get_cgi",
         "source_param": "name", "sink": "sprintf", "sink_category": "bof",
         "sink_args": "local_20,param2", "via": "param2", "hops": 1, "verdict": "keep",
         "missing_evidence": ["没有动态验证"]},
    ]
    return {
        "rootfs": "rootfs",
        "time": "2026-11-29 13:00",
        "agent": False,
        "dyn_requested": False,
        "binaries": [{"path": "sbin/demo-httpd", "role": "http_server",
                      "arch": "mips", "size": 123456, "score": 0.8,
                      "m2_strategy": "演示", "endpoint_list": [],
                      "endpoints": 2, "chains": len(chains), "chain_list": chains}],
        "agent_rows": [],
        "knowledge": {},
        "stats": {"chains": len(chains), "kept": len(chains), "known": 0,
                  "confirmed": 0, "exec": 0, "unprotected": 0, "elapsed": 0.4,
                  "oneline": "演示数据"},
        "demo_notice": DEMO_NOTICE,
    }


def _relative(p: str) -> str:
    try:
        r = os.path.relpath(p, ROOT)
    except ValueError:
        return p
    return p if r.startswith("..") else r.replace("\\", "/")


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    comp = C.scan(ROOTFS)
    # 真实流程目前不产出组件厂商；这里给一个组件注入厂商，
    # 只为了演示「同名但厂商不同 → 产品不匹配」这一支。
    for c in comp["components"]:
        if c["name"] == "demo-fork":
            c["vendor"] = "Some Other Vendor"
    A.attach(comp, A.load(ADV_DIR))

    # 演示产物要能入库：组件清单里不写本机绝对路径
    comp["rootfs"] = "rootfs"
    for m in comp["advisories"].values():
        for it in m.get("items") or []:
            src = it.get("source") or {}
            if src.get("path"):
                src["path"] = _relative(src["path"])
    comp.setdefault("advisory_data", {})["path"] = _relative(
        comp.get("advisory_data", {}).get("path") or ADV_DIR)

    with open(os.path.join(OUT, "components.json"), "w", encoding="utf-8") as fh:
        json.dump(comp, fh, ensure_ascii=False, indent=1)
    rep = demo_report()
    with open(os.path.join(OUT, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(rep, fh, ensure_ascii=False, indent=1)
    # 技术详情也生成一份，首页的「完整技术报告」链接不落空
    with open(os.path.join(OUT, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(triage.render(rep))
    with open(os.path.join(OUT, "unpack.json"), "w", encoding="utf-8") as fh:
        json.dump({"image": "demo-firmware.bin", "size_kb": 1024, "tool": "演示",
                   "ok": True}, fh, ensure_ascii=False, indent=1)
    with open(os.path.join(OUT, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"status": "completed", "started_at": "2026-11-29 13:00:00",
                   "finished_at": "2026-11-29 13:00:01",
                   "llm": None, "stages": []}, fh, ensure_ascii=False, indent=1)
    paths = health.write(OUT)

    print(f"{'组件':<16}{'版本':<8}{'公告适用性'}")
    for c in comp["components"]:
        m = comp["advisories"].get(c["name"].lower()) or {}
        print(f"{c['name']:<16}{str(c.get('version') or '未知'):<8}{m.get('text')}")
    print(f"\n首页：{paths['html']}")
    print(f"同源 Markdown：{paths['md']}")

    want = {"demo-component": A.MATCHED, "demo-edge": A.OUT_OF_RANGE,
            "demo-twin": A.NEEDS_CHECK, "demo-cond": A.NEEDS_CHECK,
            "demo-unknown": A.NEEDS_CHECK, "demo-conflict": A.NEEDS_CHECK,
            "demo-fork": A.PRODUCT_MISMATCH, "demo-other": A.NOT_COVERED}
    got = {c["name"]: (comp["advisories"].get(c["name"].lower()) or {}).get("status")
           for c in comp["components"]}
    bad = {k: (v, got.get(k)) for k, v in want.items() if got.get(k) != v}
    if bad:
        print(f"\n[!] 演示状态与预期不符：{bad}")
        return 1
    print("\n八种情形与预期一致（含产品不匹配、身份待核对、缺版本、版本冲突）。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
