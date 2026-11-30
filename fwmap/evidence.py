"""本次运行观察 → 裁决：唯一的接线点，默认关闭，关闭时一个字都不改。

为什么默认关闭：服务能连、登录页可见、连接失败，这三件事都只是**前提或缺口**，
不能单独把「疑似」变成「已排除」，也不能把「疑似」变成「成立」。要改判，必须有一条
检查规则能命中主张的条件（例如日志遮盖检查里的「同构建日志 + 遮盖要求 + 代码位置」）。
"""
from __future__ import annotations

import os

MODE_ENV = "FWMAP_RUNTIME_EVIDENCE"
ON_VALUES = ("1", "on", "true", "yes")


def mode() -> str:
    return "on" if os.environ.get(MODE_ENV, "").strip().lower() in ON_VALUES else "off"


def attach(verdicts: list[dict], web: dict | None = None,
           current: str | None = None) -> dict:
    """返回 {verdicts, changed, notes}；当前实现永不改变状态。"""
    current = current or mode()
    notes: list[str] = []
    if not web:
        notes.append("本次没有网页服务观察，运行证据为空。")
        return {"mode": current, "verdicts": verdicts, "changed": [], "notes": notes}

    outcome = str(web.get("outcome") or "not_run")
    if current != "on":
        notes.append("运行观察未参与裁决（默认关闭；设 "
                     f"{MODE_ENV}=on 可打开，但仍需命中具体检查规则）。")
        return {"mode": current, "verdicts": verdicts, "changed": [], "notes": notes}

    # 打开后也只做「前提说明」，不改状态：这是刻意的产品约束。
    if outcome in ("page_ok", "login_page", "auth_page_ok"):
        notes.append("服务可访问只说明运行前提成立；它不能证明任何一条告警可利用，"
                     "也不改变任何裁决。")
    elif outcome in ("refused", "timeout", "not_listening", "service_exit",
                    "auth_failed", "auth_page_login"):
        notes.append("本次没拿到服务响应：只补充「验证缺口」，不据此排除任何告警。")
    else:
        notes.append("运行观察没有可用的结论，不改变任何裁决。")
    return {"mode": current, "verdicts": verdicts, "changed": [], "notes": notes}
