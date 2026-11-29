"""判词 → 逐项裁决：状态映射、证据锚点、缺口，以及首页上的计数。

    python tests/test_adjudicate.py
"""
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import adjudicate as A  # noqa: E402
from fwmap import health  # noqa: E402
from fwmap import verdict as V  # noqa: E402

SCRATCH = os.path.join(ROOT, "out", "_test_adjudicate")


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def _row(fn, verdict, evidence="x", cat="ci", param="p", reason="r"):
    return {
        "chain": {"function": fn, "address": "00401%03d" % len(fn),
                  "source_api": "get_cgi", "source_param": param,
                  "sink": "_system" if cat == "ci" else "sprintf",
                  "sink_category": cat},
        "facts": {"sanitized": "no", "bounds_check": "no", "reassigned": "no"},
        "evidence": {"check": evidence, "check_idx": 7} if evidence else {},
        "judge": {"verdict": verdict, "confidence": "high", "reason": reason},
    }


def _report(rows):
    return {"binaries": [{"path": "sbin/httpd", "agent_rows": rows}],
            "agent_rows": rows,
            "stats": {"chains": len(rows), "kept": len(rows), "known": 0,
                      "confirmed": 0, "elapsed": 1.0}}


def main() -> int:
    ok = True
    rep = _report([
        _row("f_ci", "CONFIRMED", cat="ci"),
        _row("f_bof", "CONFIRMED", cat="bof"),
        _row("f_ref", "REFUTED", reason="模型指出检查行"),
        _row("f_rev", "REVIEW", reason="模型判断不了转义情况"),
        _row("f_unp", "UNPROVEN", evidence="", reason="没有拿到可用回答"),
    ])
    vs = A.from_report(rep)
    ok &= check("每条判词一条裁决", len(vs) == 5, len(vs))
    by_fn = {v["location"]["function"]: v for v in vs}
    ok &= check("CONFIRMED 命令注入 → 疑似", by_fn["f_ci"]["status"] == V.SUSPECTED)
    ok &= check("CONFIRMED 缓冲区 → 疑似", by_fn["f_bof"]["status"] == V.SUSPECTED)
    ok &= check("REFUTED → 已排除", by_fn["f_ref"]["status"] == V.REFUTED)
    ok &= check("REVIEW → 疑似", by_fn["f_rev"]["status"] == V.SUSPECTED)
    ok &= check("UNPROVEN → 未完成", by_fn["f_unp"]["status"] == V.UNFINISHED)

    ok &= check("主张写的是具体行为",
                "未经转义进入" in by_fn["f_ci"]["claim"]
                and "未经长度检查" in by_fn["f_bof"]["claim"],
                [v["claim"] for v in vs])
    ok &= check("编号与详情页对齐", [v["id"] for v in vs] == [f"R{i}" for i in range(1, 6)])

    ci = by_fn["f_ci"]
    ok &= check("疑似带静态缺口", len(ci["gaps"]) == 2, ci["gaps"])
    ok &= check("证据指回本次记录", ci["evidence"][0]["path"] == "report.html"
                and ci["evidence"][0]["anchor"] == "agent-1", ci["evidence"])
    ok &= check("证据角色：支持", ci["evidence"][0]["role"] == "support")
    ok &= check("REFUTED 的证据是反证",
                by_fn["f_ref"]["evidence"][0]["role"] == "counter",
                by_fn["f_ref"]["evidence"])
    ok &= check("未完成没有证据", not by_fn["f_unp"]["evidence"], by_fn["f_unp"])
    ok &= check("写明判断来源", "model" in ci["decided_by"], ci["decided_by"])
    ok &= check("每条都能通过校验", all(V.validate(v) == [] for v in vs),
                [V.validate(v) for v in vs if V.validate(v)])

    counts = A.counts(vs)
    ok &= check("计数：疑似 3", counts[V.SUSPECTED] == 3, counts)
    ok &= check("计数：已排除 1", counts[V.REFUTED] == 1, counts)
    ok &= check("计数：未完成 1", counts[V.UNFINISHED] == 1, counts)

    # 降级模型（不是配置里那一个）给出的「已排除」不作数
    downgraded = A.from_report(rep, trust_refuted=False)
    ok &= check("降级模型：排除降为疑似",
                all(v["status"] != V.REFUTED for v in downgraded),
                [v["status"] for v in downgraded])
    ok &= check("降级模型：写明需要人工核对",
                any("降级模型" in "".join(str(g) for g in v["gaps"])
                    for v in downgraded), [v["gaps"] for v in downgraded])

    # ---- 落盘 + 列表页 + 首页计数
    if os.path.isdir(SCRATCH):
        shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH)
    with open(os.path.join(SCRATCH, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(rep, fh, ensure_ascii=False)
    with open(os.path.join(SCRATCH, "verdicts.json"), "w", encoding="utf-8") as fh:
        json.dump(vs, fh, ensure_ascii=False)
    page = V.render_list(vs, SCRATCH)
    ok &= check("列表页落盘", os.path.isfile(page))
    text = open(page, encoding="utf-8").read()
    ok &= check("列表页有三张卡片的标题", text.count('<div class="card"') == 5,
                text.count('<div class="card"'))
    ok &= check("列表页含已排除与未完成", "此条告警已排除" in text and "未完成研判" in text)

    home = health.build(SCRATCH, state={"status": "completed"})
    ok &= check("首页显示逐项裁决", "逐项裁决 5 条" in home, home[:800])
    ok &= check("首页分开计数", "3 条疑似" in home and "1 条已排除" in home
                and "1 条未完成" in home, home[:900])
    ok &= check("首页链到明细", "[明细](verdicts.html)" in home)
    ok &= check("首页仍说没有动态验证", "没有运行时证据" in home)

    # ---- 正常入口的那一步：只给 report.json，也应该产出裁决与列表页
    dst = os.path.join(SCRATCH, "run")
    os.makedirs(dst, exist_ok=True)
    with open(os.path.join(dst, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(rep, fh, ensure_ascii=False)
    from fwmap import cli_auto
    n, c = cli_auto.write_verdicts(dst, "RUN-1")
    ok &= check("入口一步产出 5 条裁决", n == 5 and c.get(V.SUSPECTED) == 3, (n, c))
    payload = json.load(open(os.path.join(dst, "verdicts.json"), encoding="utf-8"))
    ok &= check("裁决文件记了本次运行", payload.get("run") == "RUN-1", payload)
    ok &= check("裁决文件带条目", len(payload.get("items") or []) == 5)
    ok &= check("入口一步写了 verdicts.html",
                os.path.isfile(os.path.join(dst, "verdicts.html")))
    home2 = health.build(dst, state={"status": "completed", "started_at": "RUN-1"})
    ok &= check("同一次运行首页认出裁决", "逐项裁决 5 条" in home2)
    home3 = health.build(dst, state={"status": "completed", "started_at": "RUN-2"})
    ok &= check("别的运行的裁决不会带进来", "逐项裁决" not in home3, home3[:600])

    # ---- 空结果也要落盘：不能靠「文件不存在」表达
    empty = os.path.join(SCRATCH, "empty")
    os.makedirs(empty, exist_ok=True)
    with open(os.path.join(empty, "report.json"), "w", encoding="utf-8") as fh:
        json.dump({"binaries": [], "agent_rows": [],
                   "stats": {"chains": 0, "kept": 0, "known": 0, "elapsed": 1.0}}, fh)
    n2, c2 = cli_auto.write_verdicts(empty, "RUN-9")
    ok &= check("空结果也写 verdicts.json", os.path.isfile(os.path.join(empty, "verdicts.json")))
    empty_payload = json.load(open(os.path.join(empty, "verdicts.json"), encoding="utf-8"))
    ok &= check("空结果写明是空", empty_payload.get("items") == [] and n2 == 0, empty_payload)
    ok &= check("空结果不留明细页", not os.path.isfile(os.path.join(empty, "verdicts.html")))

    # ---- 复用目录：旧裁决属于上一次运行，先清掉
    gone = cli_auto._clear_stale(dst)
    ok &= check("清理清单包含裁决文件",
                "verdicts.json" in gone and "verdicts.html" in gone, gone)

    shutil.rmtree(SCRATCH, ignore_errors=True)
    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
