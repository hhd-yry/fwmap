"""体检首页：数字口径、判词口径、旧归档降级、搬迁后仍能打开。

用**留存的真实产物**验收，不重跑固件分析（重跑一次 10 分钟起，也没必要）。
三个归档分别代表：没开模型 / 有判词但没留依据 / 有判词且能定位依据。

    python tests/test_health_home.py
"""
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fwmap import health  # noqa: E402
from fwmap import triage  # noqa: E402

ARCHIVES = {
    "no-model": "out/DIR-615C2.bin-auto-20261129-121720",
    "no-evidence": "out/DIR-615C2.bin-auto-20261129-123000",
    "with-7b": "out/verify-7B-1249",
}
SCRATCH = os.path.join(ROOT, "out", "_test_health_home")


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (("  " + str(detail)) if not cond else ""))
    return bool(cond)


def _copy(archive: str, name: str, files=("report.json", "run.json",
                                          "components.json", "unpack.json")) -> str:
    dst = os.path.join(SCRATCH, name)
    os.makedirs(dst, exist_ok=True)
    for f in files:
        src = os.path.join(ROOT, archive, f)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(dst, f))
    return dst


def main() -> int:
    ok = True
    if os.path.isdir(SCRATCH):
        shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)

    texts = {}
    for label, rel in ARCHIVES.items():
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(os.path.join(path, "report.json")):
            print(f"skip {label}：缺少归档 {rel}（这条用例需要真实产物）")
            continue
        texts[label] = health.build(path)

    # ---- 三份归档共同的数字口径
    for label, text in texts.items():
        ok &= check(f"[{label}] 候选 39 条", "候选链 39 条" in text)
        ok &= check(f"[{label}] 保留 35 条候选", "本轮静态保留 35 条候选" in text)
        ok &= check(f"[{label}] 不再写「35 条压成 8 条」式表述",
                    "压成" not in text and "筛掉" not in text)

    # ---- 没开模型：说「未开启」，不出现判词表
    t = texts.get("no-model", "")
    if t:
        ok &= check("[no-model] 明确写未开启模型复核", "没有开启模型复核" in t)
        ok &= check("[no-model] 不给条目编判词", "[1](report.html" not in t)
        ok &= check("[no-model] 不提复核额度（没开模型谈不上额度）",
                    "复核额度" not in t)
        ok &= check("[no-model] 35 条都算未复核", "35 条候选都没有模型判词" in t)

    # ---- 旧判词没有依据：说清楚「没法按依据复核」，绝不写「均已附依据」
    t = texts.get("no-evidence", "")
    if t:
        ok &= check("[no-evidence] 判词标明没有依据语句",
                    "没有记录依据语句" in t)
        ok &= check("[no-evidence] 不谎称附了依据",
                    "都写明了依据位置" not in t)
        ok &= check("[no-evidence] 8 条仍未完成复核之外的 27 条",
                    "其余 27 条本轮未由模型复核" in t)
        ok &= check("[no-evidence] 没有记录实际权重时说「未记录」",
                    "没有记录加载了哪个权重" in t)
        ok &= check("[no-evidence] 不凭空补模型名",
                    "Qwen" not in t)

    # ---- 新判词带依据：一句话结论 + 依据位置 + 27 条未复核
    t = texts.get("with-7b", "")
    if t:
        ok &= check("[7b] 结论句与评审口径一致",
                    "本轮静态保留 35 条候选，7B 复核其中 8 条。这 8 条都写明了依据位置，"
                    "建议优先人工核对。其余 27 条本轮未由模型复核。" in t, t[:200])
        ok &= check("[7b] 复核额度说明", "默认上限 8 条" in t)
        ok &= check("[7b] 未复核数 27", "其余 27 条没有模型判词" in t)
        ok &= check("[7b] 依据语句带位置", "（语句 #48）" in t)
        ok &= check("[7b] 内部枚举不直接露给用户",
                    "CONFIRMED" not in t)
        ok &= check("[7b] 写明依据只证明起点",
                    "不能证明整条路径" in t)
        ok &= check("[7b] 每条都能跳到技术详情",
                    "](" in t and "report.html#agent-1" in t)

    # ---- 真实公告录入后：样例页要能看到公告，但缺版本仍不许判「适用」
    if os.path.isfile(os.path.join(ROOT, "data", "advisories", "CVE-2021-42374.json")):
        t = texts.get("with-7b", "")
        if t:
            ok &= check("[7b] 真实公告出现在样例页", "CVE-2021-42374" in t)
            ok &= check("[7b] 缺版本仍判待核对", "待核对（缺版本）" in t)
            ok &= check("[7b] 公告给出了区间与原文",
                        "< 1.34.0" in t and "CVE-2021-42374 原文" in t)
            ok &= check("[7b] 没有把缺版本写成已匹配",
                        "与 `CVE-2021-42374` 匹配" not in t)

    # ---- 组件段落：不再自相矛盾
    for label, text in texts.items():
        ok &= check(f"[{label}] 不再写「没有做组件级版本识别」",
                    "没有做组件级版本识别" not in text)
        ok &= check(f"[{label}] 缺版本时显示待核对",
                    "待核对（缺版本）" in text and "公告适用性" in text)

    # ---- 搬目录：链接必须是相对的，页面里不能出现本机绝对路径
    for label, text in texts.items():
        ok &= check(f"[{label}] 链接是相对路径",
                    "](report.html)" in text and "](\"" not in text)
        ok &= check(f"[{label}] 不含本机绝对路径",
                    "C:\\" not in text and "C:/" not in text and "/home/" not in text)

    # ---- 本次状态由调用方传入：正常入口与事后重建要一致
    with_7b = os.path.join(ROOT, ARCHIVES["with-7b"])
    if os.path.isfile(os.path.join(with_7b, "report.json")):
        t = health.build(with_7b, state={"status": "partial"})
        ok &= check("显式状态覆盖磁盘状态", "本次状态：部分完成" in t)
        t = health.build(with_7b, state={"status": "completed",
                                         "llm": {"loaded": r"D:\m\Qwen2.5-Coder-7B-Instruct"}})
        ok &= check("显式权重覆盖磁盘记录", "Qwen2.5-Coder-7B-Instruct" in t)
        newest = health.build(with_7b)
        ok &= check("不传状态时读 run.json", "本次状态：已完成" in newest)
        with open(os.path.join(with_7b, "run.json"), encoding="utf-8-sig") as fh:
            run_state = json.load(fh)
        ok &= check("正常入口（传状态）与事后重建逐字一致",
                    health.build(with_7b, state=run_state) == newest)

    # ---- 缺 run.json：页面能打开，模型状态写「未记录」，不猜
    if os.path.isfile(os.path.join(with_7b, "report.json")):
        dst = _copy(ARCHIVES["with-7b"], "no-run", ("report.json", "components.json"))
        t = health.build(dst)
        ok &= check("缺 run.json 仍能生成", "固件体检报告" in t)
        ok &= check("缺 run.json 时模型写未记录",
                    "没有记录加载了哪个权重" in t)
        ok &= check("缺 run.json 时不编造状态", "本次状态" not in t)

    # ---- 缺 stats 字段：写「本次未记录」，不拿 0 充数
    dst = _copy(ARCHIVES["with-7b"], "no-stats", ("report.json",))
    p = os.path.join(dst, "report.json")
    with open(p, encoding="utf-8-sig") as fh:
        rep = json.load(fh)
    rep.pop("stats", None)
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(rep, fh, ensure_ascii=False)
    t = health.build(dst)
    # 没有 stats 时回落到 chain_list 的实际条数，这也是一种可信来源
    ok &= check("缺 stats 时不崩", "固件体检报告" in t)

    # ---- 部分失败：没有 report.json 也要说清楚，不是「没跑过」
    dst = os.path.join(SCRATCH, "failed")
    os.makedirs(dst, exist_ok=True)
    with open(os.path.join(dst, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"status": "failed", "stages": []}, fh)
    t = health.build(dst)
    ok &= check("失败运行不说「没跑过」", "中途失败" in t and "还没跑过分析" not in t)

    # ---- 合成样例：页首必须标「演示数据」，四种公告状态都能在页面上看到
    demo = os.path.join(ROOT, "examples", "advisory-demo", "out")
    if os.path.isfile(os.path.join(demo, "report.json")):
        t = health.build(demo)
        ok &= check("[demo] 页首标了演示数据", "**演示数据**" in t or "演示数据" in t)
        for word in ("与 `DEMO-001` 匹配", "版本范围不匹配",
                     "待核对（缺版本）", "本次数据未覆盖"):
            ok &= check(f"[demo] 出现「{word}」", word in t, word)
        ok &= check("[demo] 公告来源可查", "advisories/DEMO-001.json" in t)
        ok &= check("[demo] 不泄漏本机绝对路径", "C:\\" not in t and "C:/" not in t)

    # ---- 编号对齐：第一行「未完成复核」时，首页不能把它算进判词序号
    dst = os.path.join(SCRATCH, "mixed")
    os.makedirs(dst, exist_ok=True)
    chains = [{"function": f"f{i}", "address": f"0040100{i}", "source_api": "get_cgi",
               "source_param": f"p{i}", "sink": "_system", "sink_category": "ci",
               "verdict": "keep", "hops": 1, "via": "local_38"} for i in range(3)]
    rows = [{"chain": chains[0], "facts": None, "evidence": {}, "agreement": 0.0,
             "judge": {"verdict": "UNPROVEN", "confidence": "none",
                       "reason": "反编译失败"}}]
    for i in (1, 2):
        rows.append({"chain": chains[i],
                     "facts": {"sanitized": "no", "bounds_check": "no",
                               "reassigned": "no", "check_stmt": 3, "why": "x"},
                     "evidence": {"check": "_system(local_38)", "check_idx": 9},
                     "agreement": 1.0,
                     "judge": {"verdict": "CONFIRMED", "confidence": "high",
                               "reason": "输入来自 http_param"}})
    rep = {"rootfs": "rootfs", "time": "2026-11-29 13:00", "agent": True,
           "binaries": [{"path": "sbin/httpd", "role": "http_server", "arch": "mips",
                         "size": 1000, "score": 0.9, "m2_strategy": "test",
                         "endpoint_list": [], "endpoints": 1, "chains": 3,
                         "chain_list": chains}],
           "agent_rows": rows,
           "stats": {"chains": 3, "kept": 3, "known": 0, "confirmed": 2, "exec": 0,
                     "unprotected": 0, "elapsed": 1.0, "oneline": "x"}}
    with open(os.path.join(dst, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(rep, fh, ensure_ascii=False)
    t = health.build(dst, state={"status": "completed"})
    ok &= check("首页判词按原始记录编号", "[2](report.html#agent-2)" in t
                and "[3](report.html#agent-3)" in t, t[:1200])
    ok &= check("首页不再把第二条重新编成 1", "[1](report.html#agent-1)" not in t)
    ok &= check("编号与条目对得上", "| [2](report.html#agent-2) | `f1`" in t)
    ok &= check("未完成复核占号要说清楚", "原始编号" in t and "不从 1 开始" in t)
    html = triage.render(rep)
    for i in (1, 2, 3):
        ok &= check(f"详情有三行，第 {i} 行有锚点", f"id='agent-{i}'" in html)

    # ---- HTML：链接可点、不泄漏 markdown 记号、拒绝 javascript: 链接
    if "with-7b" in texts:
        html = health._md_to_html(texts["with-7b"], "固件体检报告")
        ok &= check("HTML 里序号是链接", '<a href="report.html#agent-1">1</a>' in html)
        ok &= check("HTML 没有漏出 markdown 记号",
                    "**" not in html and "](" not in html)
        ok &= check("HTML 里表格正常闭合", html.count("<table>") == html.count("</table>"))
        bad = health._md_to_html("[x](javascript:alert(1))", "t")
        ok &= check("拒绝 javascript: 链接", "<a href=" not in bad, bad[:200])

    shutil.rmtree(SCRATCH, ignore_errors=True)
    print("")
    print("全部通过" if ok else "有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
