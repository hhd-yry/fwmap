"""计时口径：主机任务、分析阶段、专项复核分开记，不跨范围相加。"""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any

HOST_NAME = "主机任务总耗时"
ANALYSIS_NAME = "分析阶段耗时"
REVIEW_NAME = "专项复核耗时"


def _parse(value: Any):
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _seconds(start: Any, end: Any):
    a, b = _parse(start), _parse(end)
    if a is None or b is None:
        return None, "缺少开始或结束时间"
    if (a.tzinfo is None) != (b.tzinfo is None):
        return None, "时区信息不一致"
    try:
        delta = (b - a).total_seconds()
    except (TypeError, ValueError):
        return None, "时间无法比较"
    if delta < 0:
        return None, "结束时间早于开始时间"
    return round(delta, 3), ""


def host_seconds(run: dict):
    """同次任务的 finished_at - started_at；不含事后导入和独立复核。"""
    run = run if isinstance(run, dict) else {}
    return _seconds(run.get("started_at"), run.get("finished_at"))[0]


def _duration(value: Any):
    """读取已记录的秒数；缺失、非有限数或负数都返回原因，不显示负秒。"""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None, "未记录"
    number = float(value)
    if not math.isfinite(number):
        return None, "数值不是有限数"
    if number < 0:
        return None, f"原值为负（{number:g} 秒）"
    return round(number, 3), ""


def _duration_display(value: Any):
    seconds, reason = _duration(value)
    if seconds is not None:
        return seconds, display(seconds)
    if reason == "未记录":
        return None, "未记录"
    return None, f"无法核对（{reason}）"


def analysis_seconds(report: dict):
    """report.json 的 stats.elapsed，保留原始精度；负数视为无法核对。"""
    report = report if isinstance(report, dict) else {}
    stats = report.get("stats") if isinstance(report.get("stats"), dict) else {}
    return _duration(stats.get("elapsed"))[0]


def review_seconds(review: dict):
    """单份复核记录 timings.total_s；负数视为无法核对。"""
    review = review if isinstance(review, dict) else {}
    timings = review.get("timings") if isinstance(review.get("timings"), dict) else {}
    return _duration(timings.get("total_s"))[0]


def display(value) -> str:
    return "未记录" if value is None else f"{value:g} 秒"


def view(run: dict, report: dict | None = None,
         review: dict | None = None) -> dict:
    """三项耗时及各自口径；缺失写 None/未记录，不补零、不相加。"""
    run = run if isinstance(run, dict) else {}
    host, host_reason = _seconds(run.get("started_at"), run.get("finished_at"))
    if host is not None:
        host_display = display(host)
    elif host_reason.startswith("缺少"):
        host_display = "未记录"
    else:
        host_display = f"无法核对（{host_reason}）"
    analysis = analysis_seconds(report or {})
    analysis_display = _duration_display(
        (report.get("stats") if isinstance(report, dict)
         and isinstance(report.get("stats"), dict) else {}).get("elapsed"))[1]
    one_review = review_seconds(review or {})
    review_display = _duration_display(
        (review.get("timings") if isinstance(review, dict)
         and isinstance(review.get("timings"), dict) else {}).get("total_s"))[1]
    return {
        "schema": 1,
        "host_seconds": host,
        "host_display": host_display,
        "host_reason": host_reason,
        "host_note": "同次任务起止时间差，不含事后导入和独立复核",
        "analysis_seconds": analysis,
        "analysis_display": analysis_display,
        "analysis_note": "report.json stats.elapsed",
        "review_seconds": one_review,
        "review_display": review_display,
        "review_note": "按复核编号分别列，不相加",
    }
