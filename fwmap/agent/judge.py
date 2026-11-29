"""裁决：**规则**消费"有没有上界检查"这个事实，不是 LLM 自己下结论。

分工：
  - 输入来源 = 确定性引擎给的 `source_api`（`read` / `getenv("HTTP_...")` / …），**不问模型**；
  - 有没有上界检查 = LLM 看一段代码给的，必须带语句编号；
  - 结论 = 这里算出来的。
这样换模型不会改变判定口径，且每条结论都能追到一句真实代码。
"""

from __future__ import annotations

import re
from collections import Counter

CONFIRMED = "CONFIRMED"
REFUTED = "REFUTED"
UNPROVEN = "UNPROVEN"
REVIEW = "REVIEW"

# source_api -> 输入类别。没列到的（多半是归纳出来的 FUN_xxx）一律 unknown。
SOURCE_KIND = {
    "getenv": "env",
    # TP-Link 的取参函数（归纳出来的，但语义上确实是 HTTP 参数）
    "httpGetEnv": "http_param", "getEnvToInt": "http_param", "httpGetEnvInt": "http_param",
    "read": "socket", "recv": "socket", "recvfrom": "socket", "recvmsg": "socket",
    "websGetVar": "http_param", "webGetVar": "http_param", "websGetVarN": "http_param",
    "get_cgi": "http_param", "get_cgi_var": "http_param",
    "cgiFormString": "http_param", "cgiFormStringNoNewlines": "http_param",
    "json_object_get_string": "http_param", "json_string_value": "http_param",
    "nvram_get": "config", "nvram_safe_get": "config", "acosNvramConfig_get": "config",
}
# 一条语句"像不像上界检查"：必须有比较/strlen/sizeof/带长度的拷贝之一。
# 模型经常指着一句无关代码说"检查过了"（实测把 strchr 当 strlen 用），
# 所以"yes"必须有证据佐证，否则降为 REVIEW 而不是直接 REFUTED。
BOUND_HINT = re.compile(r"[<>]=?|strlen|sizeof|snprintf|vsnprintf|strncpy\s*\(|strlcpy")


def _looks_like_bound(stmt: str) -> bool:
    return bool(stmt) and bool(BOUND_HINT.search(stmt))


REMOTE_KINDS = {"env", "socket", "http_param", "http_param(induced)", "stdin"}


def kind_of(chain: dict) -> str:
    api = chain.get("source_api", "")
    if api == "inline":
        return "unknown"
    if api in SOURCE_KIND:
        k = SOURCE_KIND[api]
        # getenv 的键名也要看：getenv("REQUEST_URI") 才是外部输入
        if api == "getenv":
            param = (chain.get("source_param") or "").upper()
            if param in ("REQUEST_URI", "QUERY_STRING", "PATH_INFO",
                         "PATH_TRANSLATED", "CONTENT_TYPE") or param.startswith("HTTP_"):
                return "env"
            return "config"
        return k
    # 归纳出来的取参函数（Tenda 的 FUN_0002babc 之类）：名字不认识，
    # 但**参数名**是字段名形状（deviceName / cmdinput / security_5g），
    # 这类在厂商固件里几乎都是表单取值。归类为 http_param(induced)，
    # 置信度靠 judge 那边的一致度体现，不靠这里猜死。
    param = chain.get("source_param") or ""
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{1,30}", param):
        return "http_param(induced)"
    return "unknown"


def _looks_like_lower_bound(stmt: str) -> bool:
    """只挡「太短」的检查不算保护：`strlen(x) < 4`、`0 < n`、`n > 0` 都是下界。"""
    if not stmt:
        return False
    # 常数在左边：0 < n / 1 < n / 0x10 < n
    if re.search(r"(?:0x[0-9a-fA-F]+|\d+)\s*<\s*[A-Za-z_]\w*", stmt):
        return True
    # 和 0 比大小（`n > 0` / `n >= 0`）：只说明非空，不是上界
    if re.search(r">=?\s*0\b", stmt):
        return True
    # 变量在左边、只跟常数比大小且比的是下界
    return bool(re.search(r"<\s*(0x[0-9a-fA-F]+|\d+)", stmt)) and \
        not re.search(r">\s*(0x[0-9a-fA-F]+|\d+)", stmt)


def _is_sink_stmt(chain: dict, text: str) -> bool:
    """这段代码是不是**汇自己那句**（而不是一次重新赋值）。

    formStaDrvSetup 那种写法：`sprintf(buf,"echo '%d' > /tmp/x",n)` 之后 `system(buf)`。
    模型把 sprintf 当成「变量被重新赋值」，于是这条真链被撤回 —— 其实 sprintf
    正是污染写进缓冲的那一步。
    """
    sink = (chain.get("sink") or "").strip()
    if not sink or not text:
        return False
    return bool(re.search(rf"\b{re.escape(sink)}\s*\(", text))


def _reassign_breaks_taint(chain: dict, text: str) -> bool:
    """这次「重新赋值」到底有没有把污染断掉。"""
    if not text:
        return False
    if _is_sink_stmt(chain, text):          # 汇语句本身不算重新赋值
        return False
    if "=" in text:
        rhs = text.split("=", 1)[1]
        # 两个名字都要认，只认一个都会漏：
        #   - index 型源（websGetVar(a1,"x")）→ 污染变量是 via，source_param 是字段名，
        #     反编译代码右侧不会出现它。自引用累加 `uVar3 = uVar3 + 1` 要靠 via 才认得。
        #   - 源就是函数参数时（Edimax formUploadIE 的 param_3）→ 真正出现在代码里的
        #     恰恰是 source_param，via 反而是个不出现的指针名。
        for nm in ((chain.get("via") or ""), (chain.get("source_param") or "")):
            nm = nm.strip()
            if nm and nm != "inline" and re.search(rf"\b{re.escape(nm)}\b", rhs):
                return False
    return True


def _sink_has_constant_size(chain: dict) -> bool:
    """sink 自己带了常数长度（snprintf(dst,0x40,...)）也算有界。"""
    args = chain.get("sink_args", "")
    if chain.get("sink") not in ("snprintf", "strncpy", "vsnprintf", "memcpy"):
        return False
    parts = [a.strip() for a in args.split(",")]
    if len(parts) < 3:
        return False
    return bool(re.fullmatch(r"-?(0x[0-9a-fA-F]+|\d+)|sizeof\(.*\)", parts[2]))


def judge(chain: dict, res: dict) -> dict:
    facts = res.get("facts")
    ev = res.get("evidence") or {}
    agree = res.get("agreement") or 0.0
    kind = kind_of(chain)

    if not facts:
        if res.get("sink_not_found"):
            return {"verdict": UNPROVEN, "confidence": "none", "source_kind": kind,
                    "reason": "反编译里定位不到 sink 语句（多半是归因错/多跳链），不判"}
        return {"verdict": UNPROVEN, "confidence": "none", "source_kind": kind,
                "reason": "模型没有给出可解析的回答（JSON 解析失败）"}

    bc = facts.get("bounds_check", "unclear")
    san = facts.get("sanitized", "unclear")
    check_ev = ev.get("check") or ""
    conf = "high" if agree >= 0.99 else ("medium" if agree >= 0.67 else "low")
    is_ci = chain.get("sink_category") == "ci"

    # 归因错：变量在源和 sink 之间被重新赋值，污染根本没到 sink。
    # 这是上一轮人工判读里 TOTOLINK 那批的主要假阳性成因（4/4）。
    # 但「重新赋值」这个判断本身也会错：Edimax 那轮 4 条 REFUTED 里 3 条引用的
    # 其实是**汇自己那句**（sprintf 把污染写进缓冲、或 if 守卫里就调了 system），
    # 照字面执行会把真链全撤回。所以这里再核一遍。
    if facts.get("reassigned") == "yes":
        re_ev = ev.get("reassign") or ""
        if re_ev and not _looks_like_lower_bound(re_ev) and _reassign_breaks_taint(chain, re_ev):
            return {"verdict": REFUTED, "confidence": conf, "source_kind": kind,
                    "reason": f"`{chain.get('via')}` 在 sink 之前被重新赋值，污染已断：{re_ev[:140]}"}

    # 命令注入和缓冲区溢出的保护条件根本不同：
    # 拿"有没有长度上界"去问 system()/doSystem()，问题本身就是错的
    #（评测里 TOTOLINK 三条真链就是这么被判成 REFUTED 的）。
    #
    # 诱导出来的汇 = "这个函数里有 system()"，不等于"这条数据进了 system()"。
    # P3 实测：FUN_0001d020 的 recvfrom 数据传进 FUN_0001cd94，而后者里的
    # system() 全是常量参数（system(DAT_0001d008)），模型却因为"没转义"判了 CONFIRMED。
    # 引擎现在会做一次"形参有没有走到内部直接 sink"的确认（m3flow.verify_induced_sinks），
    # 确认通过才允许 CONFIRMED；确认失败直接 REFUTED；看不出来才 REVIEW。
    if is_ci and chain.get("induced_sink"):
        sv = chain.get("sink_verified")
        if sv is False:
            return {"verdict": REFUTED, "confidence": "medium", "source_kind": kind,
                    "reason": f"`{chain.get('sink')}` 里有命令执行调用，但这条数据到不了它"
                              f"（引擎确认形参未流到终极 sink）"}
        if sv is not True:
            return {"verdict": REVIEW, "confidence": "low", "source_kind": kind,
                    "reason": f"汇 `{chain.get('sink')}` 是**归纳出来的**执行包装函数，"
                              f"确认不了污染真的进了 system()，需人工核对"}
        # sv is True: 形参确实流到了内部的 system()，继续按正常 ci 判定

    if is_ci:
        if san == "yes":
            return {"verdict": REFUTED, "confidence": conf, "source_kind": kind,
                    "reason": f"命令串前有转义/白名单：{check_ev[:140]}"}
        if san == "no":
            # 说"没有校验"也必须指出它看的是哪一行（提示词要求填 sink 那一句）。
            # 指不出来 = 这条判词没有依据，宁可标"待核对"，也不要让一句话变成 CONFIRMED。
            if not check_ev:
                return {"verdict": REVIEW, "confidence": "low", "source_kind": kind,
                        "reason": "模型称没有转义，但没指出依据语句（无法复核）"}
            if kind in REMOTE_KINDS:
                return {"verdict": CONFIRMED, "confidence": conf, "source_kind": kind,
                        "reason": f"输入来自 {kind}，未见转义/白名单，直达 `{chain.get('sink')}`"}
            return {"verdict": UNPROVEN, "confidence": "low", "source_kind": kind,
                    "reason": f"未见转义，但输入类别是 {kind}（未确认外部可控）"}
        return {"verdict": REVIEW, "confidence": "low", "source_kind": kind,
                "reason": f"模型判断不了转义情况（unclear），输入类别 {kind}，需人工"}

    if bc == "yes":
        if not _looks_like_bound(check_ev):
            return {"verdict": REVIEW, "confidence": "low", "source_kind": kind,
                    "reason": f"模型称有检查，但引用的语句不像上界检查：{check_ev[:100]}"}
        if _looks_like_lower_bound(check_ev):
            return {"verdict": REVIEW, "confidence": "low", "source_kind": kind,
                    "reason": f"模型说有检查，但引用的语句像**下界**检查（不构成保护）：{check_ev[:100]}"}
        return {"verdict": REFUTED, "confidence": conf, "source_kind": kind,
                "reason": f"危险调用前有上界检查：{check_ev[:140]}"}

    if bc == "no":
        if not check_ev:
            # 同上：说"没有上界检查"也要指出依据（提示词要求填 sink 那一句）。
            return {"verdict": REVIEW, "confidence": "low", "source_kind": kind,
                    "reason": "模型称没有上界检查，但没指出依据语句（无法复核）"}
        if _sink_has_constant_size(chain):
            return {"verdict": REFUTED, "confidence": conf, "source_kind": kind,
                    "reason": "sink 的长度实参是常数"}
        if kind in REMOTE_KINDS:
            return {"verdict": CONFIRMED, "confidence": conf, "source_kind": kind,
                    "reason": f"输入来自 {kind}，未见上界检查，污染值直达 `{chain.get('sink')}`"}
        return {"verdict": UNPROVEN, "confidence": "low", "source_kind": kind,
                "reason": f"没有上界检查，但输入类别是 {kind}（引擎未确认外部可控）"}

    return {"verdict": REVIEW, "confidence": "low", "source_kind": kind,
            "reason": f"模型判断不了（unclear），输入类别 {kind}，需人工"}


def summary(rows: list[dict]) -> dict:
    return dict(Counter(r["judge"]["verdict"] for r in rows))
