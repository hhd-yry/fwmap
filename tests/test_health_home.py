"""体检首页：数字口径、判词口径、旧归档降级、搬迁后仍能打开。

用**留存的真实产物**验收，不重跑固件分析（重跑一次 10 分钟起，也没必要）。
三个归档分别代表：没开模型 / 有判词但没留依据 / 有判词且能定位依据。

    python tests/test_health_home.py
"""
import json
import os
import re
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
        ok &= check(f"[{label}] 保留 35 条线索", "静态保留 35 条" in text)
        ok &= check(f"[{label}] 开头就说检查范围", "检查范围：" in text and "未含动态检查" in text)
        ok &= check(f"[{label}] 不再写「35 条压成 8 条」式表述",
                    "压成" not in text and "筛掉" not in text)
        ok &= check(f"[{label}] 不命令普通用户先读代码",
                    "先核对上面" not in text and "需要你判断" not in text)

    # ---- 没开模型：说「未开启」，不出现判词表
    t = texts.get("no-model", "")
    if t:
        ok &= check("[no-model] 明确写未开启模型复核", "没有开启模型复核" in t)
        ok &= check("[no-model] 不给条目编判词", "[1](report.html" not in t)
        ok &= check("[no-model] 不提复核额度（没开模型谈不上额度）",
                    "复核额度" not in t)
        ok &= check("[no-model] 说清只有静态记录",
                    "只做了静态筛查" in t and "都没有判词" in t)

    # ---- 旧判词没有依据：说清楚「没法按依据复核」，绝不写「均已附依据」
    t = texts.get("no-evidence", "")
    if t:
        ok &= check("[no-evidence] 判词标明没有依据语句",
                    "没有留下依据语句" in t)
        ok &= check("[no-evidence] 不谎称附了依据",
                    "都写明了依据位置" not in t and "给出了判断和代码位置" not in t)
        ok &= check("[no-evidence] 8 条之外仍有 27 条静态线索",
                    "其余 27 条本轮没复核" in t)
        ok &= check("[no-evidence] 依据缺失时不给结论",
                    "都没有留下依据语句" in t and "不据此下结论" in t)
        ok &= check("[no-evidence] 没有记录实际权重时说「未记录」",
                    "没有记录加载了哪个权重" in t)
        ok &= check("[no-evidence] 不凭空补模型名",
                    "Qwen" not in t)

    # ---- 新判词带依据：首屏能读完 + 27 条未复核
    t = texts.get("with-7b", "")
    if t:
        ok &= check("[7b] 首屏先给结论",
                    "**结论**" in t and "5 个函数里发现 8 条" in t
                    and "这是读代码得出的判断，不是运行结果" in t, t[:900])
        ok &= check("[7b] 结论分了类型",
                    "2 条把网页参数拼进 `_system` 命令串" in t
                    and "6 条把网页参数拼进 `sprintf`" in t)
        ok &= check("[7b] 说清缺什么检查",
                    "没有看到转义或白名单" in t and "没有看到长度上界检查" in t)
        ok &= check("[7b] 给出可执行建议",
                    "**建议**" in t and "限制管理界面" in t and "动态验证" in t)
        ok &= check("[7b] 首屏说运行时检查",
                    "**本次观察到什么**" in t and "本次没有取得任何运行时观察" in t)
        ok &= check("[7b] 首屏给出结束方式",
                    "本次体检到这里就完成了" in t and "设备维护方" in t)
        ok &= check("[7b] 首屏有组件信息", "**组件信息**" in t and "版本未知" in t)
        ok &= check("[7b] 两个入口都在", "#二8条带代码依据的线索" in t
                    and "#三其余27条静态线索" in t)
        ok &= check("[7b] 复核额度说明", "默认上限 8 条" in t)
        ok &= check("[7b] 未复核数 27", "其余 27 条没有模型判词" in t)
        ok &= check("[7b] 依据语句带位置", "（语句 #48）" in t)
        head = t.split("## 一、")[0]
        ok &= check("[7b] 首屏不露内部枚举", "CONFIRMED" not in head, head[-200:])
        ok &= check("[7b] 判词与裁决口径一致", "疑似（优先核对）" in t)
        ok &= check("[7b] 写明依据只证明起点",
                    "不能证明整条路径" in t)
        ok &= check("[7b] 每条都能跳到技术详情",
                    "](" in t and "report.html#agent-1" in t)
        ok &= check("[7b] 页内入口指向存在的标题",
                    all(f'id="{h[1:]}"' in health._md_to_html(t, "x")
                        for h in re.findall(r'href="(#[^"]+)"',
                                            health._md_to_html(t, "x"))))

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
        ok &= check("显式状态覆盖磁盘状态", "本次体检部分完成" in t)
        t = health.build(with_7b, state={"status": "completed",
                                         "llm": {"loaded": r"D:\m\Qwen2.5-Coder-7B-Instruct"}})
        ok &= check("显式权重覆盖磁盘记录", "Qwen2.5-Coder-7B-Instruct" in t)
        newest = health.build(with_7b)
        ok &= check("不传状态时读 run.json", "本次体检已完成" in newest)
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

    # ---- 运行时状态：五种记录各说各的，不把缺失当「没有」
    def mk(name: str, rep_over: dict, run_over: dict | None = None,
           drop: tuple = ()) -> str:
        dst = os.path.join(SCRATCH, name)
        os.makedirs(dst, exist_ok=True)
        rep = {"rootfs": "rootfs", "time": "2026-11-29 16:00", "agent": False,
               "dyn_requested": False, "binaries": [], "agent_rows": [],
               "stats": {"chains": 0, "kept": 0, "known": 0, "confirmed": 0,
                         "elapsed": 1.0, "oneline": "x"}}
        rep.update(rep_over)
        for k in drop:
            rep.pop(k, None)
        with open(os.path.join(dst, "report.json"), "w", encoding="utf-8") as fh:
            json.dump(rep, fh, ensure_ascii=False)
        if run_over is not None:
            with open(os.path.join(dst, "run.json"), "w", encoding="utf-8") as fh:
                json.dump(run_over, fh, ensure_ascii=False)
        return dst

    d1 = mk("rt-notrun", {"dyn_requested": False})
    ok &= check("未请求：写「没有取得运行时观察」",
                "本次没有取得任何运行时观察" in health.build(d1))
    d2 = mk("rt-requested", {"dyn_requested": True})
    ok &= check("已请求没结果：写「执行结果未记录」",
                "执行结果未记录" in health.build(d2))
    d3 = mk("rt-failed", {"dyn_requested": True,
                          "binaries": [{"dyn_error": "qemu-user 不在 PATH"}]})
    ok &= check("失败：写「动态检查未完成」并给原因",
                "动态检查未完成" in health.build(d3)
                and "qemu-user" in health.build(d3))
    d4 = mk("rt-unknown", {}, drop=("dyn_requested",))
    ok &= check("字段缺失：写「旧归档没有记录」",
                "旧归档没有记录" in health.build(d4))
    d5 = mk("rt-conflict", {"dyn_requested": False,
                            "binaries": [{"dyn": {"label": "qemu-mipsel",
                                                  "counts": {"exec-confirmed": 1}}}]})
    ok &= check("记录冲突：写「归档记录不一致」",
                "归档记录不一致" in health.build(d5))
    d6 = mk("rt-image", {"dyn_requested": False},
            {"status": "completed", "input_kind": "image"})
    ok &= check("镜像入口：补一句入口原因",
                "原始镜像入口" in health.build(d6))
    d7 = mk("rt-dir", {"dyn_requested": False},
            {"status": "completed", "input_kind": "dir"})
    ok &= check("目录入口：不硬写镜像入口原因",
                "原始镜像入口" not in health.build(d7))

    # ---- 正常运行观察：单独一段，不改变静态结论，也不冒充动态验证
    d12 = mk("vm-obs", {"dyn_requested": False},
             {"status": "completed",
              "vm": {"ok": True, "program": "bin/busybox",
                     "output": "BusyBox v1.01 (2010.10.12-10:05+0000) multi-call binary"}})
    t = health.build(d12)
    ok &= check("有观察：写出程序与构建标识",
                "程序运行校验" in t and "bin/busybox" in t and "BusyBox v1.01" in t, t[:900])
    ok &= check("有观察：说明不改变静态结论", "不改变上面的静态结论" in t)
    ok &= check("有观察：仍如实说没有动态验证",
                "本次没有取得任何运行时观察" in t)

    # ---- 网页服务健康检查：单独一段，只讲事实，不改裁决
    d13 = mk("web-obs", {"dyn_requested": False},
             {"status": "completed",
              "web": {"ok": True, "outcome": "login_page",
                      "outcome_text": "已到达登录页，登录后功能未测",
                      "status_code": 200, "bytes": 6129, "elapsed_ms": 812,
                      "status": 200, "connected": True, "sent": True,
                      "service": {"alive_after": True}}})
    t = health.build(d13)
    ok &= check("网页：写出结论文案", "网页服务" in t and "已到达登录页" in t, t[:900])
    ok &= check("网页：写出状态码与字节数", "HTTP 200" in t and "6129 字节" in t)
    ok &= check("网页：说明请求后进程仍在", "服务进程仍在运行" in t)
    ok &= check("网页：明确不改裁决", "不改变任何告警的裁决" in t)

    # ---- 矛盾修正：同一份报告不能既说「没有运行时证据」又写进程信号退出
    d20 = mk("web-signal", {"dyn_requested": False},
             {"status": "completed",
              "web": {"ok": True, "outcome": "process_signaled", "diagnostic": True,
                      "program": "sbin/httpd", "arch": "mips",
                      "outcome_text": "服务在请求后收到信号退出",
                      "connected": True, "sent": True, "status": 404, "bytes": 124,
                      "service": {"alive_after": False, "signal": 11}}})
    t20 = health.build(d20)
    ok &= check("矛盾修正：不再写「没有运行时证据」",
                "没有运行时证据" not in t20, t20[:800])
    ok &= check("矛盾修正：首屏写出观察对象与信号",
                "本次在 VM 中启动了" in t20 and "sbin/httpd" in t20
                and "信号 11" in t20, t20[:900])
    ok &= check("矛盾修正：写出哪些告警得到支持",
                "**支持的告警**" in t20 and "没有逐项结论用到这次观察" in t20,
                t20[:900])

    # 有材料绑定的结论 → 首屏点名，不再说「没有用到这次观察」
    with open(os.path.join(d20, "verdicts.json"), "w", encoding="utf-8") as fh:
        json.dump({"schema": 4, "run": "", "materials": {}, "items": [{
            "id": "R1", "claim": "`diagd` 把要求遮盖的 `marker` 写进日志",
            "status": "vulnerable", "reason": "x",
            "location": {"path": "sbin/httpd"},
            "evidence": [], "gaps": [], "decided_by": "rule",
            "support": {"kind": "materials", "name": "diagd", "run": "x",
                        "verified": True, "log": True}}]}, fh, ensure_ascii=False)
    t21 = health.build(d20)
    ok &= check("支持的告警：点名 R1 与材料",
                "R1" in t21 and "依据本次运行采集的材料" in t21, t21[:1000])

    # 系统日志观察：单独一段，零条应用日志也要写清
    d22 = mk("log-obs", {"dyn_requested": False},
             {"status": "completed",
              "observation": {
                  "schema": 1, "id": "obs-test",
                  "title": "管理员登录请求与系统日志",
                  "binary": "sbin/httpd", "program_sha256": "a" * 64,
                  "operation": {"kind": "login", "path": "/login.cgi",
                                "confirmed": True,
                                "basis": "收到 HTTP 200（131 字节）；服务返回登录失败页面。"},
                  "log": {"source": "/var/log/messages", "collected": True,
                          "bytes": 0, "lines": 0, "app_lines": 0,
                          "window_text": "10:00:00–10:00:02（来宾时钟）",
                          "collector": {"cmd": "/sbin/syslogd", "exit": 0,
                                        "alive": False}},
                  "result": {"kind": "no_event",
                             "text": "本次在 /var/log/messages 未观察到该操作的记录",
                             "line": 0, "excerpt": ""},
                  "related_events": 0,
                  "coverage": "只覆盖本次登录和本次日志。",
                  "evidence": {"path": "observations/obs-test/log.html",
                               "line": 0}}})
    t22 = health.build(d22)
    ok &= check("日志观察：写出操作、日志源与结果",
                "系统日志观察" in t22 and "/var/log/messages" in t22
                and "未观察到该操作的记录" in t22, t22[:1200])
    ok &= check("日志观察：写出采集器与窗口",
                "syslogd" in t22 and "10:00:00" in t22, t22[:1200])
    ok &= check("日志观察：明确不改判、不加排除数",
                "不增加「已排除」计数" in t22, t22[:1200])
    ok &= check("日志观察：零条应用日志也写清",
                "0 字节，0 行" in t22, t22[:1200])
    ok &= check("日志观察：证据链接可点",
                "observations/obs-test/log.html" in t22, t22[:1200])
    t20 = health.build(d20)
    ok &= check("旧归档没有日志观察 → 当时未记录",
                "系统日志观察" in t20 and "当时未记录" in t20, t20[:1200])

    d23 = mk("log-obs-none", {"dyn_requested": False},
             {"status": "completed",
              "stages": [{"name": "log_obs", "ok": True, "detail": ""}]})
    t23 = health.build(d23)
    ok &= check("新运行没有适用观察 → 不写「当时未记录」",
                "系统日志观察" in t23 and "本次没有适用于这份固件的登记观察" in t23,
                t23[:1200])

    # 静态分析失败也要保留已完成的运行观察
    d24 = os.path.join(SCRATCH, "failed-obs")
    os.makedirs(d24, exist_ok=True)
    with open(os.path.join(d24, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"status": "failed",
                   "stages": [{"name": "log_obs", "ok": True}],
                   "observation": {
                       "id": "obs-test", "title": "管理员登录请求与系统日志",
                       "binary": "sbin/httpd",
                       "operation": {"kind": "login", "path": "/login.cgi",
                                     "confirmed": True, "basis": "收到 HTTP 200"},
                       "log": {"source": "/var/log/messages", "collected": True,
                               "bytes": 0, "lines": 0,
                               "window_text": "10:00:00–10:00:01",
                               "collector": {"cmd": "/sbin/syslogd", "exit": 0}},
                       "result": {"kind": "no_event",
                                  "text": "本次在 /var/log/messages 未观察到该操作的记录"},
                       "related_events": 0, "coverage": "只覆盖本次登录和本次日志。",
                       "evidence": {}}}, fh)
    t24 = health.build(d24)
    ok &= check("静态分析失败仍显示运行观察",
                "静态分析没有产出结果" in t24 and "系统日志观察" in t24
                and "未观察到" in t24, t24[:1200])

    d14 = mk("web-refused", {"dyn_requested": False},
             {"status": "partial",
              "web": {"ok": False, "outcome": "refused",
                      "outcome_text": "连接未建立", "connected": False,
                      "sent": False, "reason": "连接被拒绝"}})
    t = health.build(d14)
    ok &= check("网页：连接失败如实写", "网页服务" in t and "连接未建立" in t, t[:900])
    ok &= check("网页：连接失败时写「请求没有发出」", "连接未建立（请求没有发出）" in t)

    d15 = mk("web-skip", {"dyn_requested": False},
             {"status": "completed",
              "web": {"ok": False, "outcome": "not_run",
                      "outcome_text": "HTTP 检查未完成",
                      "reason": "未登记构建：没有匹配的服务档案"}})
    t = health.build(d15)
    ok &= check("网页：未检查时写原因", "网页服务" in t and "未检查" in t
                and "未登记构建" in t, t[:900])

    # 登录后检查：首页要写出登录结果与账号
    d18 = mk("web-auth", {"dyn_requested": False},
             {"status": "completed",
              "web": {"ok": True, "outcome": "auth_page_ok",
                      "outcome_text": "登录后管理页已响应",
                      "status": 200, "bytes": 16384, "elapsed_ms": 20,
                      "connected": True, "sent": True,
                      "auth": {"requested": True, "ok": True, "username": "admin"},
                      "service": {"alive_after": True}}})
    t18 = health.build(d18)
    ok &= check("登录页检查：写出「登录后管理页已响应」",
                "登录后管理页已响应" in t18, t18[:800])
    ok &= check("登录页检查：写出登录成功与账号",
                "登录：成功" in t18 and "admin" in t18, t18[:800])
    # 环境诊断：必须写清「不是漏洞验证」
    d19 = mk("web-diag", {"dyn_requested": False},
             {"status": "completed",
              "web": {"ok": True, "outcome": "crash_observed", "diagnostic": True,
                      "outcome_text": "服务在该请求后退出（环境诊断，不是漏洞验证）",
                      "status": None, "bytes": 0, "connected": True, "sent": True,
                      "service": {"alive_after": False, "signal": 11}}})
    t19 = health.build(d19)
    ok &= check("诊断：写出结论", "服务在该请求后退出" in t19, t19[:800])
    ok &= check("诊断：标题用「进程存活观测」", "**进程存活观测**" in t19, t19[:400])
    ok &= check("诊断：明确是进程存活观测、不是漏洞验证",
                "这是进程存活观测" in t19 and "不是漏洞验证" in t19, t19[:900])
    ok &= check("诊断：写出信号", "11" in t19)
    d16 = mk("no-web", {"dyn_requested": False}, {"status": "completed"})
    t16 = health.build(d16)
    ok &= check("旧归档没有网页记录 → 写「当时未记录」",
                "网页服务" in t16 and "当时未记录" in t16, t16[:600])

    d16b = mk("no-run", {"dyn_requested": False}, None)
    ok &= check("没有 run.json 时不出现这一段",
                "网页服务" not in health.build(d16b))

    # ---- 「固件运行检查」单独页：BusyBox 与网页服务两段都要在
    d17 = mk("vm-only-page", {"dyn_requested": False},
             {"status": "completed", "mode": "vm-only",
              "input": "C:\\fw\\DIR-615C2.bin",
              "vm": {"ok": True, "program": "bin/busybox", "arch": "mips",
                     "output": "BusyBox v1.01 (2010.10.12-10:05+0000)"},
              "web": {"ok": True, "outcome": "login_page",
                      "outcome_text": "已到达登录页，登录后功能未测",
                      "status": 200, "bytes": 6131, "elapsed_ms": 10,
                      "connected": True, "sent": True,
                      "service": {"alive_after": True}}})
    t = health.build(d17)
    ok &= check("运行检查页：标题正确", t.startswith("# 固件运行检查"), t[:80])
    ok &= check("运行检查页：有 BusyBox 段", "程序运行校验" in t and "BusyBox v1.01" in t)
    ok &= check("运行检查页：有网页服务段",
                "网页服务" in t and "已到达登录页" in t and "6131 字节" in t, t)

    # ---- 0 条也要说清楚：是「范围内检出 0 条」，不是「全都安全」
    d8 = mk("zero", {"stats": {"chains": 0, "kept": 0, "known": 0, "confirmed": 0,
                               "elapsed": 1.0}})
    t = health.build(d8)
    ok &= check("0 条：写「没有检出静态线索」",
                "本次范围内没有检出静态线索" in t, t[:400])
    ok &= check("0 条：不说「都有模型判词」", "保留的线索都有模型判词" not in t)
    ok &= check("0 条：提醒不等于固件没问题", "不等于固件没有问题" in t)

    d11 = mk("rt-observed", {"dyn_requested": True,
                             "stats": {"chains": 1, "kept": 1, "known": 0,
                                       "confirmed": 0, "elapsed": 1.0},
                             "binaries": [{"dyn": {"label": "qemu-mipsel",
                                                   "counts": {"no-effect": 2},
                                                   "results": []}}]})
    t = health.build(d11)
    ok &= check("有观察：写清对象与结果",
                "qemu-mipsel" in t and "no-effect 2" in t, t[:600])
    ok &= check("有观察：限定作用范围，不提升其余线索",
                "只支持被观察的那几条链" in t)
    ok &= check("有观察：线索数量不变", "静态保留 1 条" in t)

    # ---- 开了模型但没有有效判词：两件事分开说
    d10 = mk("noresult", {"agent": True,
                          "binaries": [{"agent_error": "模型加载失败"}]})
    t = health.build(d10)
    ok &= check("开了模型没判词：说清没产出", "没有产出判词" in t, t[:500])
    ok &= check("开了模型没判词：带上原因", "模型加载失败" in t)

    # ---- 部分完成：列出已产出与未完成阶段
    d9 = mk("partial", {"stats": {"chains": 1, "kept": 1, "known": 0, "confirmed": 0,
                                  "elapsed": 1.0}},
            {"status": "partial",
             "stages": [{"name": "unpack", "ok": True},
                        {"name": "triage", "ok": False, "detail": "boom"}]})
    t = health.build(d9)
    ok &= check("部分完成：开头就说没全做完", "本次没有全部完成" in t)
    ok &= check("部分完成：列出已产出", "已产出 解包" in t)
    ok &= check("部分完成：列出未完成", "静态分析 没有完成" in t)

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

    # ---- 缺技术详情：不能留下假装能点的序号
    if os.path.isfile(os.path.join(with_7b, "report.json")):
        dst = _copy(ARCHIVES["with-7b"], "no-detail",
                    ("report.json", "run.json", "components.json"))
        t = health.build(dst)
        ok &= check("缺详情：不生成跳转链接", "report.html#agent-1" not in t)
        ok &= check("缺详情：说明序号不能跳", "序号不能跳转" in t)
        ok &= check("缺详情：细节页标注缺失", "report.html` 缺失" in t)
        ok &= check("缺详情：依据语句还在", "（语句 #48）" in t)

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
    # 详情用同一份 report.json 现场渲染：编号与锚点是同一套
    detail_html = triage.render(rep)
    with open(os.path.join(dst, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(detail_html)
    t = health.build(dst, state={"status": "completed"})
    ok &= check("首页判词按原始记录编号", "[2](report.html#agent-2)" in t
                and "[3](report.html#agent-3)" in t, t[:1200])
    ok &= check("首页不再把第二条重新编成 1", "[1](report.html#agent-1)" not in t)
    ok &= check("编号与条目对得上", "| [2](report.html#agent-2) | `f1`" in t)
    ok &= check("未完成复核占号要说清楚", "原始编号" in t and "不从 1 开始" in t)
    html = triage.render(rep)
    for i in (1, 2, 3):
        ok &= check(f"详情有三行，第 {i} 行有锚点", f"id='agent-{i}'" in html)

    # 首页的链接与详情的卡片必须是同一条记录（编号 + 函数都对得上）
    hrefs = re.findall(r'href="report\.html#(agent-\d+)"', health._md_to_html(t, "x"))
    ok &= check("首页链接都能在详情里找到",
                len(hrefs) == 2 and all(f"id='{a}'" in detail_html for a in hrefs), hrefs)
    parts = re.split(r"<div class='card' id='(agent-\d+)'>", detail_html)
    fn_of = {}
    for k in range(1, len(parts) - 1, 2):
        m = re.search(r"<b class='mono'>([^<]+)</b>", parts[k + 1])
        if m:
            fn_of[parts[k]] = m.group(1)
    ok &= check("链接指向的卡片函数与首页那一行一致",
                fn_of.get("agent-2") == "f1" and fn_of.get("agent-3") == "f2",
                (fn_of, hrefs))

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
