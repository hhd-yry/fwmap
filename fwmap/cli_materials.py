"""`fwmap materials <outdir>`：把 materials/ 里的材料应用到已有裁决。

只重算裁决与首页，不跑分析、不碰 VM；材料删掉或设 FWMAP_MATERIALS=off 即回退。
默认接受没有来源信息的材料（标明未核对），旧运行留下的材料要 `--import`。
"""
from __future__ import annotations

import json
import os

from . import cli_auto, verdict as _V


def _load_run(outdir: str) -> dict:
    path = os.path.join(outdir, "run.json")
    try:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _materials_summary(payload: dict) -> tuple[list, list, list]:
    mats = payload.get("materials")
    if isinstance(mats, list):          # 旧格式：只有「用了哪些」
        return ([{"name": name} for name in mats], [], [])
    if not isinstance(mats, dict):
        return [], [], []
    return (list(mats.get("read") or []), list(mats.get("bound") or []),
            list(mats.get("skipped") or []))


def main(args) -> int:
    outdir = args.outdir
    run = _load_run(outdir)
    run_id = str(run.get("started_at") or "")
    llm = run.get("llm") or {}
    conf = os.path.basename(str(llm.get("configured") or ""))
    loaded = os.path.basename(str(llm.get("loaded") or ""))
    trust = (not conf) or (conf == loaded)

    n, counts = cli_auto.write_verdicts(
        outdir, run_id, trust_refuted=trust, strict=False,
        allow_stale=bool(getattr(args, "import_", False)))

    payload = {}
    try:
        with open(os.path.join(outdir, "verdicts.json"), encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        pass
    read, bound, skipped = _materials_summary(payload)

    if read:
        print(f"材料：读到 {len(read)} 份，绑定 {len(bound)} 份，跳过 {len(skipped)} 份")
        for item in bound:
            ids = "、".join(item.get("verdicts") or []) or "（未关联到裁决）"
            print(f"  + {item.get('name')} → {ids}")
        for item in skipped:
            print(f"  - {item.get('name')}：{item.get('reason')}")
        for item in read:
            if item.get("issue"):
                print(f"  ! {item.get('name')}：{item.get('issue')}")
    else:
        print("材料：materials/ 为空或已停用（FWMAP_MATERIALS=off），裁决保持原样。")

    print(f"裁决：{n} 条"
          + (f"（成立 {counts.get(_V.VULNERABLE, 0)}、"
             f"疑似 {counts.get(_V.SUSPECTED, 0)}、"
             f"已排除 {counts.get(_V.REFUTED, 0)}、"
             f"未完成 {counts.get(_V.UNFINISHED, 0)}）" if n else ""))

    # 重算后同步首页与运行摘要：GUI 打开旧报告时数字与明细必须一致
    if run:
        detail = (f"{n} 条：成立 {counts.get(_V.VULNERABLE, 0)}、"
                  f"疑似 {counts.get(_V.SUSPECTED, 0)}、"
                  f"已排除 {counts.get(_V.REFUTED, 0)}、"
                  f"未完成 {counts.get(_V.UNFINISHED, 0)}") if n else "没有可裁决的判词"
        stages = run.setdefault("stages", [])
        for stage in stages:
            if stage.get("name") == "adjudicate":
                stage["ok"] = True
                stage["detail"] = detail
                break
        else:
            stages.append({"name": "adjudicate", "ok": True, "detail": detail})
        run["verdicts"] = counts
        with open(os.path.join(outdir, "run.json"), "w", encoding="utf-8") as fh:
            json.dump(run, fh, ensure_ascii=False, indent=1)
    paths = None
    try:
        from . import health
        paths = health.write(outdir, state=run or None)
    except Exception as exc:                                   # noqa: BLE001
        print(f"[!] 首页没有重新生成：{type(exc).__name__}: {exc}")
    if paths:
        print(f"首页：{paths['html']}")
    print(f"明细：{os.path.join(outdir, 'verdicts.html')}")
    return 0
