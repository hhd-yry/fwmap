"""`fwmap materials <outdir>`：把 materials/ 里的材料应用到已有裁决。

只重算裁决，不跑分析、不碰 VM；材料删掉或设 FWMAP_MATERIALS=off 即回退。
"""
from __future__ import annotations

import json
import os

from . import cli_auto, verdict as _V


def main(args) -> int:
    outdir = args.outdir
    run_id = ""
    run_path = os.path.join(outdir, "run.json")
    if os.path.isfile(run_path):
        try:
            with open(run_path, encoding="utf-8-sig") as fh:
                run = json.load(fh)
            run_id = str(run.get("started_at") or "")
            llm = run.get("llm") or {}
            conf = os.path.basename(str(llm.get("configured") or ""))
            loaded = os.path.basename(str(llm.get("loaded") or ""))
            trust = (not conf) or (conf == loaded)
        except (OSError, ValueError):
            trust = True
    else:
        trust = True

    n, counts = cli_auto.write_verdicts(outdir, run_id, trust_refuted=trust)
    payload = {}
    try:
        with open(os.path.join(outdir, "verdicts.json"), encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        pass
    applied = payload.get("materials") or []
    print(f"材料：{'、'.join(applied) if applied else '（无）'}")
    print(f"裁决：{n} 条"
          + (f"（成立 {counts.get(_V.VULNERABLE, 0)}、疑似 {counts.get(_V.SUSPECTED, 0)}、"
             f"已排除 {counts.get(_V.REFUTED, 0)}、未完成 {counts.get(_V.UNFINISHED, 0)}）"
             if n else ""))
    if not applied:
        print("提示：materials/ 为空或已停用（FWMAP_MATERIALS=off），裁决保持原样。")
    print(f"明细：{os.path.join(outdir, 'verdicts.html')}")
    return 0
