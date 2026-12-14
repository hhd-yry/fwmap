"""只读证据事实：把一次日志观察拆成四类可核对事实。

- 采集通道是否正常
- 这段日志范围是否完整
- 请求时间与采集时间能否核对
- 观察到多少条应用记录

只解释已有字段，不推断；未知就是未知，不把未知转成失败或零。
"""

from __future__ import annotations

from typing import Any

SCHEMA = 1


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def facts_from_observation(observation: dict) -> dict:
    """从 observation.json 结构生成四项事实。输入不是对象时返回未知事实。"""
    obs = _dict(observation)
    log = _dict(obs.get("log"))
    result = _dict(obs.get("result"))
    channel = _dict(log.get("channel"))
    window = _dict(log.get("window"))

    if isinstance(channel.get("ok"), bool):
        channel_state = "pass" if channel["ok"] else "fail"
        channel_text = "通过" if channel["ok"] else "未通过"
    elif channel.get("configured") or channel.get("pre") is not None \
            or channel.get("post") is not None:
        channel_state, channel_text = "unknown", "未核实"
    else:
        channel_state, channel_text = "unknown", "未记录"

    truncated = log.get("truncated")
    complete = window.get("complete")
    start, end = window.get("start"), window.get("end")
    if _is_number(start) and _is_number(end) and start > end:
        range_state, range_text = "conflict", "记录冲突（起点大于终点）"
    elif truncated is True:
        range_state, range_text = "truncated", "截断"
    elif complete is True:
        range_state, range_text = "complete", "完整"
    elif complete is False:
        range_state, range_text = "incomplete", "不完整"
    else:
        range_state, range_text = "unknown", "未核实"

    times = [window.get("started"), window.get("requested_at"),
             window.get("finished")]
    if all(_is_number(t) for t in times):
        covered = times[0] <= times[1] <= times[2]
        time_state = "covered" if covered else "not_covered"
        time_text = "覆盖请求时刻" if covered else "未覆盖请求时刻"
        time_source = "log.window.started/requested_at/finished"
    else:
        time_state, time_text = "unknown", "未核实"
        time_source = "log.window.started/requested_at/finished"

    collected = log.get("collected")
    result_kind = str(result.get("kind") or "")
    observation_ok = obs.get("observation_ok")
    app_lines = log.get("app_lines")
    measured = (collected is True and result_kind != "incomplete"
                and observation_ok is not False)
    app_value = (app_lines if measured and isinstance(app_lines, int)
                 and not isinstance(app_lines, bool) else None)
    related = obs.get("related_events")
    if not isinstance(related, int) or isinstance(related, bool):
        related = result.get("related_events")
    # 未采集、观察未完成或明确失败时，0 可能只是占位值，不能当“零条事件”。
    related_value = (related if measured and isinstance(related, int)
                     and not isinstance(related, bool) else None)

    return {
        "schema": SCHEMA,
        "channel": {
            "state": channel_state, "text": channel_text,
            "source": "log.channel.ok/pre/post",
        },
        "range": {
            "state": range_state, "text": range_text,
            "source": "log.window.complete/start/end + read_full/truncated",
        },
        "time_relation": {
            "state": time_state, "text": time_text, "source": time_source,
        },
        "app_events": {
            "app_lines": app_value,
            "related_events": related_value,
            "display": "未记录" if app_value is None else f"{app_value} 行",
            "related_display": ("未记录" if related_value is None
                                else f"{related_value} 条"),
            "source": "log.collected/app_lines + related_events/result.kind",
            "collected": collected if isinstance(collected, bool) else None,
            "scope": "仅限本次操作和日志来源",
        },
        "no_event_confirmed": bool(
            channel_state == "pass" and range_state == "complete"
            and time_state == "covered" and app_value == 0
            and related_value == 0 and result_kind == "no_event"),
        "original": {
            "kind": result.get("kind"),
            "text": result.get("text"),
        },
    }


def facts_from_run(run: dict) -> dict:
    """从 run.json 取本次观察（优先 observation，其次 observations[0]）。"""
    state = _dict(run)
    obs = state.get("observation")
    if not isinstance(obs, dict):
        items = state.get("observations")
        obs = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else {}
    return facts_from_observation(obs)


def summary_text(facts: dict) -> str:
    """一行摘要，供报告/界面共用。"""
    f = _dict(facts)
    app = _dict(f.get("app_events"))
    return (f"采集通道：{_dict(f.get('channel')).get('text') or '未记录'}；"
            f"日志范围：{_dict(f.get('range')).get('text') or '未核实'}；"
            f"时间关系：{_dict(f.get('time_relation')).get('text') or '未核实'}；"
            f"应用行数：{app.get('display') or '未记录'}，"
            f"关联事件：{app.get('related_display') or '未记录'}")


def review_flag(claim: str, facts: dict) -> dict:
    """模型建议与事实对照：冲突或超出证据时标“待人工核对”。

    original/rewrite_original 只做记录，任何情况下都不改写原始观察。
    """
    f = _dict(facts)
    channel = str(_dict(f.get("channel")).get("state") or "")
    range_state = str(_dict(f.get("range")).get("state") or "")
    time_state = str(_dict(f.get("time_relation")).get("state") or "")
    app = _dict(f.get("app_events"))
    app_lines = app.get("app_lines")
    related = app.get("related_events")
    problems: list[str] = []
    if claim == "采集无效":
        if channel != "fail" and range_state not in ("incomplete", "truncated", "conflict"):
            problems.append("通道与范围不支持“采集无效”")
        if time_state != "covered":
            problems.append("请求时间与采集时间的关系未核实")
    elif claim == "本窗口未观察到":
        if channel != "pass":
            problems.append("采集通道未通过或未核实")
        if range_state != "complete":
            problems.append("日志范围不完整或未核实")
        if time_state != "covered":
            problems.append("请求时间与采集时间的关系未核实")
        if app_lines is None:
            problems.append("应用事件行数未记录")
    elif claim == "观察到本次事件":
        if not (isinstance(related, int) and related > 0):
            problems.append("没有归属本次操作的记录（应用行数不能代替关联事件）")
    original = _dict(f.get("original"))
    return {"flag": "待人工核对" if problems else "",
            "reason": "；".join(problems),
            "original": original.get("kind"),
            "original_text": original.get("text"),
            "advice": claim,
            "rewrite_original": False}
