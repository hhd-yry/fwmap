"""R14-M2 独立模拟界面：固定样例、假时钟与事件演示。

本入口只用于核对资源状态、等待/取消/查看与 S1–S3 交互：
- 不读取真实系统资源，不启动模型、虚拟机或真实任务；
- 不写偏好/配置，不改默认入口，不接入简洁版生产任务流；
- 所有读数与事件均为固定或手工注入的模拟数据。
"""
from __future__ import annotations

import ctypes
from dataclasses import replace
from pathlib import Path
import sys
import tkinter as tk
from tkinter import ttk

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from desk import resourcestate as rs  # noqa: E402
from desk.workspace_ui import INK, LIGHT, LINE, MUTED, PAPER, TEAL  # noqa: E402

MODEL_LABEL = "7B（模拟配置）"
START_CLOCK = 18 * 3600
GB = 1 << 30
MB = 1 << 20
POLICY = rs.WaitPolicy(interval_seconds=5.0, max_checks=12,
                       max_auto_seconds=60.0, check_timeout_seconds=10.0)

SCENARIOS = {
    "s1_external": {
        "label": "S1 外部占用",
        "title": "S1 资源不足：外部占用",
        "hint": "外部程序占用专用显存。可查看已有结果、暂停/恢复、等到限后手动检查一次。",
    },
    "s1_unknown": {
        "label": "S1 归属未知",
        "title": "S1 资源不足：归属未知",
        "hint": "占用方未知：不推断归属，不自动启动；可查看已有结果、暂停、恢复或取消。",
    },
    "s2_release": {
        "label": "S2 保存与释放",
        "title": "S2 保存、退出与回收证据",
        "hint": "从已使用开始，依次模拟保存待确认、保存成功、退出延迟、回收未知与证据齐全。",
    },
    "s3_abnormal": {
        "label": "S3 异常与切换",
        "title": "S3 采样异常、切换任务与迟到通知",
        "hint": "注入采样失败、过期/零读数、切换任务、同号新一轮和关闭页面后的迟到通知。",
    },
}

EVENT_BUTTONS = {
    "s1_external": ("触发本轮就绪", "本轮仍不可用", "旧请求再来就绪"),
    "s1_unknown": ("触发本轮就绪", "本轮仍不可用", "旧请求再来就绪"),
    "s2_release": ("保存待确认", "保存成功", "保存成功但暂不可读", "退出延迟",
                   "退出完成", "回收未知", "回收完成", "释放失败", "迟到回收成功"),
    "s3_abnormal": ("采样失败", "过期读数", "实测为零", "切换到新任务",
                    "同号新一轮", "关闭页面", "迟到通知（旧任务）"),
}


def enable_dpi_awareness() -> None:
    """仅影响本演示进程：高 DPI 屏幕上让字体和截图尺寸保持一致。"""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def time_text(seconds: float) -> str:
    total = int(max(0.0, seconds)) % 86400
    return f"{total // 3600:02d}:{(total % 3600) // 60:02d}:{total % 60:02d}"


class M2Simulation:
    """固定样例控制器：假时钟、合成读数与事件日志；不触达真实资源。"""

    def __init__(self, scenario: str = "s1_external") -> None:
        if scenario not in SCENARIOS:
            scenario = "s1_external"
        self.scenario = scenario
        self.clock = rs.FakeClock(START_CLOCK)
        self.log: list[str] = []
        self.session: rs.ResourceSession = None  # type: ignore[assignment]
        self.readings = self._empty_readings()
        self.stale_requests: list[rs.CheckRequest] = []
        self.last_issued: rs.CheckRequest | None = None
        self.last_consumed: rs.CheckRequest | None = None
        self.started_count = 0
        self._task_seq = 1
        self.reset(scenario)

    # -------------------------------------------------------------- 样例构建
    def reset(self, scenario: str | None = None) -> None:
        if scenario is not None:
            self.scenario = scenario if scenario in SCENARIOS else "s1_external"
        self.clock = rs.FakeClock(START_CLOCK)
        self.log = []
        self.stale_requests = []
        self.last_issued = None
        self.last_consumed = None
        self.started_count = 0
        self._task_seq = 1
        scenario = self.scenario
        if scenario == "s1_external":
            owner = rs.Owner.EXTERNAL
            self.session = rs.ResourceSession(
                "S1-外部占用", model_label=MODEL_LABEL, clock=self.clock,
                policy=POLICY, existing_result_readable=True)
            self.session.begin_wait("正在等待专用显存", owner=owner)
            self.readings = self._s1_readings(owner)
            self._log("载入固定样例 S1 外部占用；已有一份可查看结果（模拟）")
        elif scenario == "s1_unknown":
            self.session = rs.ResourceSession(
                "S1-归属未知", model_label=MODEL_LABEL, clock=self.clock,
                policy=POLICY, existing_result_readable=True)
            self.session.begin_wait("正在等待专用显存", owner=rs.Owner.UNKNOWN)
            self.readings = self._s1_readings(rs.Owner.UNKNOWN)
            self._log("载入固定样例 S1 归属未知；已有一份可查看结果（模拟）")
        elif scenario == "s2_release":
            self.session = rs.ResourceSession(
                "S2-释放演示", model_label=MODEL_LABEL, clock=self.clock,
                policy=POLICY)
            self.session.begin_wait("正在等待专用显存", owner=rs.Owner.UNKNOWN)
            self.clock.advance(POLICY.interval_seconds)
            request = self.session.poll()
            if request is not None and self.session.accept_result(
                    request, True, now=self.clock()):
                self.session.start_once()
                self.last_issued = request
                self.last_consumed = request
                self.started_count = 1
            self.readings = self._task_used_readings()
            self._log("载入固定样例 S2：任务已使用资源，尚未确认保存结果")
        else:
            self.session = rs.ResourceSession(
                "S3-任务1", model_label=MODEL_LABEL, clock=self.clock,
                policy=POLICY)
            self.session.begin_wait("正在等待专用显存", owner=rs.Owner.UNKNOWN)
            self.clock.advance(POLICY.interval_seconds)
            request = self.session.poll()
            self.last_issued = request
            self.readings = self._s3_base_readings()
            self._log("载入固定样例 S3：初始检查 #1 已发出（自动），等待结果")
        self._log("固定样例与参数为模拟试用值；不读取真实系统/GPU，不写偏好")

    def _s1_readings(self, owner: rs.Owner) -> rs.ResourceSnapshot:
        return rs.ResourceSnapshot(
            system_available=self._reading(3 * GB, rs.Owner.UNKNOWN,
                                           rs.Measure.AVAILABLE),
            dedicated_vram=self._reading(7 * GB, owner, rs.Measure.USED),
            shared_vram=self._reading(512 * MB, owner, rs.Measure.USED),
        )

    def _task_used_readings(self) -> rs.ResourceSnapshot:
        return rs.ResourceSnapshot(
            system_available=self._reading(8 * GB, rs.Owner.UNKNOWN,
                                           rs.Measure.AVAILABLE),
            dedicated_vram=self._reading(2 * GB, rs.Owner.THIS_TASK,
                                         rs.Measure.USED),
            shared_vram=self._reading(256 * MB, rs.Owner.THIS_TASK,
                                      rs.Measure.USED),
        )

    def _after_release_readings(self) -> rs.ResourceSnapshot:
        return rs.ResourceSnapshot(
            system_available=self._reading(10 * GB, rs.Owner.UNKNOWN,
                                           rs.Measure.AVAILABLE),
            dedicated_vram=self._reading(256 * MB, rs.Owner.EXTERNAL,
                                         rs.Measure.USED),
            shared_vram=self._reading(128 * MB, rs.Owner.EXTERNAL,
                                      rs.Measure.USED),
        )

    def _s3_base_readings(self) -> rs.ResourceSnapshot:
        return rs.ResourceSnapshot(
            system_available=self._reading(12 * GB, rs.Owner.UNKNOWN,
                                           rs.Measure.AVAILABLE),
            dedicated_vram=self._reading(1536 * MB, rs.Owner.UNKNOWN,
                                         rs.Measure.USED),
            shared_vram=self._reading(256 * MB, rs.Owner.UNKNOWN,
                                      rs.Measure.USED),
        )

    def _empty_readings(self) -> rs.ResourceSnapshot:
        return rs.ResourceSnapshot(
            system_available=self._unknown_reading(rs.Measure.AVAILABLE),
            dedicated_vram=self._unknown_reading(rs.Measure.USED),
            shared_vram=self._unknown_reading(rs.Measure.USED),
        )

    def _reading(self, value: int, owner: rs.Owner, measure: rs.Measure, *,
                 stale: bool = False, note: str = "",
                 sampled_at: str | None = None) -> rs.ResourceReading:
        return rs.ResourceReading(
            value=value, sampled_at=(time_text(self.clock()) if sampled_at is None
                                     else sampled_at),
            source="模拟采样", owner=owner, measure=measure, stale=stale, note=note)

    def _unknown_reading(self, measure: rs.Measure, *,
                         note: str = "本次采样失败") -> rs.ResourceReading:
        return rs.ResourceReading(value=None, sampled_at="", source="模拟采样",
                                  owner=rs.Owner.UNKNOWN, measure=measure,
                                  note=note)

    # -------------------------------------------------------------- 日志与显示
    def _log(self, text: str) -> None:
        self.log.append(f"[{time_text(self.clock())}] {text}")

    def _flush(self, session: rs.ResourceSession, before: int) -> None:
        for item in session.ignored[before:]:
            self._log("已忽略：" + item)

    def _remember_stale(self, session: rs.ResourceSession) -> None:
        for request in (session.active_request, self.last_issued):
            if request is not None and request not in self.stale_requests:
                self.stale_requests.append(request)

    def time_label(self) -> str:
        return f"模拟时钟 {time_text(self.clock())}（假时钟）"

    def hint(self) -> str:
        return SCENARIOS[self.scenario]["hint"]

    def progress_text(self) -> str:
        s = self.session
        if s.action is rs.WaitAction.WAIT:
            left = s.next_check_in()
            return (f"自动检查剩余 {s.checks_left} 次 · 自动等待剩余 {s.time_left:.0f} 秒 · "
                    f"下次检查 {left:.0f} 秒后（{time_text(s.next_check_at or 0)}）")
        if s.action is rs.WaitAction.CHECKING:
            request = s.active_request
            kind = "手动" if request and request.kind == "manual" else "自动"
            return (f"自动检查剩余 {s.checks_left} 次 · 自动等待剩余 {s.time_left:.0f} 秒 · "
                    f"等待{kind}检查结果")
        if s.action is rs.WaitAction.PAUSED:
            return (f"已暂停：自动检查剩余 {s.checks_left} 次 · 自动等待剩余 "
                    f"{s.time_left:.0f} 秒（冻结，恢复不重置）")
        if s.action is rs.WaitAction.LIMIT:
            if s.manual_offered and not s.manual_used:
                return "自动检查已停止；可点击“立即检查一次”（只一次，不续开整轮）"
            return "自动检查已停止；本次手动检查已用完"
        if s.action is rs.WaitAction.READY:
            return "资源条件已满足，准备启动；重复就绪不会再启动"
        if s.action is rs.WaitAction.CANCELLED:
            return "已取消等待；不会自动开始"
        if s.action is rs.WaitAction.CLOSED:
            return "页面已关闭；迟到通知不再改变本任务状态"
        if s.closed:
            return "页面已关闭"
        return "等待阶段已结束" if s.started_once else "等待阶段尚未开始"

    def pending_text(self) -> str:
        s = self.session
        request = s.active_request
        if request is None:
            return "待执行检查：无（同一时刻最多一个）"
        kind = "手动" if request.kind == "manual" else "自动"
        return (f"待执行检查：#{request.request_id}（{kind}，发出 "
                f"{time_text(request.issued_at)}，超时 {time_text(request.timeout_at)}）")

    def evidence_text(self) -> str:
        short = {"本次资源归属": "归属", "结果保存完成且可读": "保存",
                 "对应进程退出确认": "退出", "退出后资源回收确认": "回收"}
        parts = []
        for record in self.session.release_evidence():
            name = short[record.item]
            if record.ready:
                when = (time_text(record.recorded_at)
                        if record.recorded_at is not None else "?")
                parts.append(f"{name} 有({when})")
            else:
                parts.append(f"{name} 缺")
        return "释放证据：" + " · ".join(parts)

    def owner_text(self) -> str:
        s = self.session
        wait = {rs.Owner.UNKNOWN: "未知", rs.Owner.EXTERNAL: "外部程序",
                rs.Owner.THIS_TASK: "本任务", rs.Owner.MIXED: "外部与本任务"}
        resource = wait[s.resource_owner] if s.started_once else "未知/未开始"
        return (f"等待时占用方：{wait[s.wait_owner]} · 本任务资源归属：{resource} · "
                f"轮次 #{s.round_id}")

    # -------------------------------------------------------------- 时钟与检查
    def advance(self, seconds: float) -> rs.CheckRequest | None:
        s = self.session
        if s.closed:
            self._log("页面已关闭，时钟不再推进")
            return None
        self.clock.advance(seconds)
        before = len(s.ignored)
        request = s.poll()
        if request is not None:
            self.last_issued = request
            kind = "手动" if request.kind == "manual" else "自动"
            self._log(f"时钟 +{seconds:g} 秒；发出{kind}检查 #{request.request_id}，"
                      f"剩余自动检查 {s.checks_left} 次")
        else:
            self._log(f"时钟 +{seconds:g} 秒")
        self._flush(s, before)
        return request

    def advance_to_next(self) -> rs.CheckRequest | None:
        s = self.session
        if s.closed:
            self._log("页面已关闭，没有可推进的下次检查")
            return None
        if s.action is not rs.WaitAction.WAIT or s.next_check_at is None:
            self._log("当前没有排队中的下次检查（检查中、暂停、到限或已结束）")
            return None
        delta = max(0.0, s.next_check_at - self.clock())
        return self.advance(delta)

    def trigger_ready(self) -> bool:
        s = self.session
        request = s.active_request
        if request is None:
            self._log("当前没有待处理的检查；请先推进到下次检查或立即检查一次")
            return False
        before = len(s.ignored)
        ok = s.accept_result(request, True, now=self.clock())
        if not ok:
            self._flush(s, before)
            self._log(f"检查 #{request.request_id} 的就绪消息被拒绝")
            return False
        self.last_consumed = request
        self._log(f"检查 #{request.request_id} 返回可用")
        started = s.start_once()
        self._flush(s, before)
        if started:
            self.started_count += 1
            self.readings = self._task_used_readings()
            self._log(f"资源条件满足：任务启动（第 {self.started_count} 次；只启动一次，"
                      "重复就绪不再启动）")
        else:
            self._log("就绪未被接受启动")
        return started

    def trigger_not_ready(self) -> bool:
        s = self.session
        request = s.active_request
        if request is None:
            self._log("当前没有待处理的检查")
            return False
        before = len(s.ignored)
        ok = s.accept_result(request, False, now=self.clock())
        self._flush(s, before)
        self._log(f"检查 #{request.request_id} 仍不可用" + ("" if ok else "（消息被拒绝）"))
        return ok

    def replay_old_ready(self) -> bool:
        s = self.session
        if s.active_request is not None:
            self._log("当前请求尚未处理；请先触发本轮就绪，或先暂停/取消使旧请求失效")
            return False
        request = (self.stale_requests[-1] if self.stale_requests else
                   (self.last_consumed or self.last_issued))
        if request is None:
            self._log("没有可重放的旧请求")
            return False
        before = len(s.ignored)
        ok = s.accept_result(request, True, now=self.clock())
        self._flush(s, before)
        if ok:
            self.last_consumed = request
            self._log(f"意外：旧请求 #{request.request_id} 被接受")
            return True
        self._log(f"旧请求 #{request.request_id} 再来就绪：已拒绝，状态未变")
        return False

    def pause(self) -> bool:
        s = self.session
        before = len(s.ignored)
        ok = s.pause(now=self.clock())
        self._flush(s, before)
        self._log("操作：暂停检查 -> " + ("已暂停；在途检查失效，剩余次数与时间冻结"
                                          if ok else "未生效"))
        return ok

    def resume(self) -> bool:
        s = self.session
        before = len(s.ignored)
        ok = s.resume(now=self.clock())
        self._flush(s, before)
        self._log("操作：继续检查 -> " + ("已恢复；剩余次数与时间不重置"
                                          if ok else "未生效"))
        return ok

    def manual_check(self) -> rs.CheckRequest | None:
        s = self.session
        before = len(s.ignored)
        request = s.manual_check(now=self.clock())
        self._flush(s, before)
        if request is not None:
            self.last_issued = request
            self._log(f"发出手动检查 #{request.request_id}（仅此一次）")
        else:
            self._log("当前没有可用的单次手动检查")
        return request

    def cancel_wait(self) -> bool:
        s = self.session
        before = len(s.ignored)
        ok = s.cancel_wait(now=self.clock())
        self._flush(s, before)
        self._log("操作：取消等待 -> " + ("已取消，不会自动开始" if ok else "未生效"))
        return ok

    # -------------------------------------------------------------- 保存与释放事件
    def record_save(self, confirmed: bool, readable: bool | None = None) -> bool:
        s = self.session
        before = len(s.ignored)
        ok = s.record_save(confirmed, readable=readable, now=self.clock())
        self._flush(s, before)
        if confirmed and readable is False:
            label = "保存成功但暂不可读"
        elif confirmed:
            label = "保存成功（可读）" if readable is None or readable else "保存成功"
        else:
            label = "保存待确认"
        self._log(f"模拟事件：{label} -> " + ("已记录" if ok else "被拒绝"))
        return ok

    def record_process_exit(self, confirmed: bool) -> bool:
        s = self.session
        before = len(s.ignored)
        ok = s.record_process_exit(confirmed, now=self.clock())
        self._flush(s, before)
        self._log("模拟事件：" + ("退出完成" if confirmed else "退出延迟") + " -> "
                  + ("已记录" if ok else "被拒绝"))
        return ok

    def record_reclaim(self, confirmed: bool) -> bool:
        s = self.session
        before = len(s.ignored)
        ok = s.record_reclaim(confirmed, now=self.clock())
        self._flush(s, before)
        if ok and s.status is rs.ResourceStatus.RELEASED:
            self.readings = self._after_release_readings()
            self._log("模拟读数更新：本任务占用已释放；其他程序仍可能占用显存")
        label = "回收完成" if confirmed else "回收未知"
        self._log(f"模拟事件：{label} -> " + ("已记录" if ok else "被拒绝"))
        return ok

    def record_release_failure(self, reason: str = "模拟释放失败") -> bool:
        s = self.session
        before = len(s.ignored)
        ok = s.record_release_failure(reason, now=self.clock())
        self._flush(s, before)
        self._log("模拟事件：释放失败 -> " + ("已记录，保留原因" if ok else "被拒绝"))
        return ok

    # -------------------------------------------------------------- S3 读数与任务切换
    def sample_failure(self) -> None:
        s = self.session
        if s.closed:
            self._log("页面已关闭，不再更新读数")
            return
        s.record_sample_failure("本次采样失败")
        self.readings = rs.ResourceSnapshot(
            system_available=self._unknown_reading(rs.Measure.AVAILABLE),
            dedicated_vram=self._unknown_reading(rs.Measure.USED),
            shared_vram=self._unknown_reading(rs.Measure.USED),
        )
        self._log("注入采样失败：读数显示未知，不补 0；任务状态不变")

    def stale_readings(self) -> None:
        s = self.session
        if s.closed:
            self._log("页面已关闭，不再更新读数")
            return
        base = self._s3_base_readings()
        old_stamp = time_text(self.clock() - 5)
        self.readings = replace(
            base,
            system_available=replace(base.system_available, sampled_at=old_stamp,
                                     stale=True),
            dedicated_vram=replace(base.dedicated_vram, sampled_at=old_stamp,
                                   stale=True),
            shared_vram=replace(base.shared_vram, sampled_at=old_stamp,
                                stale=True),
        )
        self._log("注入过期读数：标注“上次采样”，不作为当前值")

    def zero_reading(self) -> None:
        s = self.session
        if s.closed:
            self._log("页面已关闭，不再更新读数")
            return
        self.readings = rs.ResourceSnapshot(
            system_available=self._reading(12 * GB, rs.Owner.UNKNOWN,
                                           rs.Measure.AVAILABLE),
            dedicated_vram=self._reading(0, rs.Owner.UNKNOWN, rs.Measure.USED),
            shared_vram=self._reading(0, rs.Owner.UNKNOWN, rs.Measure.USED),
        )
        self._log("注入实测为零：专用显存/共享显存显示 0 B（不是未知）")

    def switch_task(self) -> bool:
        s = self.session
        if s.closed:
            self._log("页面已关闭；请重置样例后再切换任务")
            return False
        self._remember_stale(s)
        old_task, old_round = s.task_id, s.round_id
        self._task_seq += 1
        task_id = f"S3-任务{self._task_seq}"
        new = rs.ResourceSession(task_id, model_label=MODEL_LABEL,
                                 clock=self.clock, policy=POLICY)
        new.begin_wait("正在等待专用显存", owner=rs.Owner.UNKNOWN)
        self.session = new
        self.last_issued = None
        self.last_consumed = None
        self.readings = self._s3_base_readings()
        self._log(f"切换到新任务 {task_id}（轮次 #{new.round_id}）；"
                  f"旧任务 {old_task} 轮次 #{old_round} 的通知不再有效")
        return True

    def new_round_same_task(self) -> bool:
        s = self.session
        if s.closed:
            self._log("页面已关闭；请重置样例后再开新一轮")
            return False
        self._remember_stale(s)
        task_id, old_round = s.task_id, s.round_id
        new = rs.ResourceSession(task_id, model_label=MODEL_LABEL,
                                 clock=self.clock, policy=POLICY)
        new.begin_wait("正在等待专用显存", owner=rs.Owner.UNKNOWN)
        self.session = new
        self.last_issued = None
        self.last_consumed = None
        self.readings = self._s3_base_readings()
        self._log(f"同号新一轮：任务 {task_id} 从轮次 #{old_round} 切到 "
                  f"#{new.round_id}；上一轮消息不再有效")
        return True

    def close_page(self) -> bool:
        s = self.session
        if s.closed:
            self._log("页面已经关闭")
            return False
        self._remember_stale(s)
        before = len(s.ignored)
        ok = s.close(now=self.clock())
        self._flush(s, before)
        self._log("关闭页面：当前轮次消息失效；可点“迟到通知（旧任务）”验证不改变状态")
        return ok

    def late_notification(self) -> bool:
        request = self.stale_requests[-1] if self.stale_requests else self.last_consumed
        if request is None:
            self._log("没有可重放的旧通知（先切换任务、同号新一轮、关闭页面，或先消费一次检查）")
            return False
        s = self.session
        before = len(s.ignored)
        ok = s.accept_result(request, True, now=self.clock())
        self._flush(s, before)
        if ok:
            self.last_consumed = request
            self._log(f"意外：迟到通知 #{request.request_id} 被接受")
        else:
            self._log(f"迟到通知：旧请求 #{request.request_id} 被拒绝，状态未变")
        return ok

    def log_view(self) -> None:
        self._log("查看已保存结果（只读）；任务、剩余次数与取消入口保持不变")


class M2SimApp(tk.Tk):
    """独立模拟演示窗口；不接入生产任务或默认入口。"""

    def __init__(self, scenario: str = "s1_external") -> None:
        enable_dpi_awareness()
        super().__init__()
        self.title("fwmap · R14-M2 资源状态与等待（模拟演示）")
        self.configure(bg=LIGHT)
        self.ui = "Microsoft YaHei UI" if self.tk.call(
            "tk", "windowingsystem") == "win32" else "sans-serif"
        self.sim = M2Simulation(scenario)
        self.buttons: dict[str, tk.Widget] = {}
        self.scenario_buttons: dict[str, tk.Button] = {}
        self._event_labels: set[str] = set()
        self.vars: dict[str, tk.StringVar] = {}
        self.view_window: tk.Toplevel | None = None
        scale = max(1., self.winfo_fpixels("1i") / 96)
        width = min(round(1160 * scale), self.winfo_screenwidth() - 36)
        height = min(round(820 * scale), self.winfo_screenheight() - 80)
        self.geometry(f"{width}x{height}")
        self.minsize(min(width, round(1000 * scale)),
                     min(height, round(800 * scale)))
        self._build()
        self._build_event_buttons()
        self.refresh()

    # -------------------------------------------------------------- 样式助手
    def row(self, parent, pady=0, **options):
        options.setdefault("bg", parent["bg"])
        bar = tk.Frame(parent, **options)
        bar.pack(fill="x", pady=pady)
        return bar

    def card(self, parent):
        box = tk.Frame(parent, bg=PAPER, padx=14, pady=10,
                       highlightthickness=1, highlightbackground=LINE)
        box.pack(fill="x", pady=(0, 8))
        return box

    def label(self, parent, text="", size=9, weight="normal", color=MUTED, **kwargs):
        return tk.Label(parent, text=text, bg=parent["bg"], fg=color, bd=0,
                        font=(self.ui, size, weight), anchor="w", justify="left",
                        **kwargs)

    def heading(self, parent, text):
        self.label(parent, text, 11, "bold", INK).pack(side="left")

    def note(self, parent, text="", wraplength=0, **kwargs):
        item = self.label(parent, text, **kwargs)
        if wraplength:
            item.configure(wraplength=wraplength)
        item.pack(fill="x", pady=(3, 0))
        return item

    def _add_button(self, parent, text, command, *, ttk_button=True, **kwargs):
        if ttk_button:
            button = ttk.Button(parent, text=text, command=command)
        else:
            kwargs.setdefault("font", (self.ui, 9, "bold"))
            button = tk.Button(parent, text=text, command=command, **kwargs)
        self.buttons[text] = button
        return button

    # -------------------------------------------------------------- 界面构建
    def _build(self) -> None:
        header = tk.Frame(self, bg="#112c40")
        header.pack(fill="x")
        self.label(header, "fwmap", 15, "bold", "#8ce3d1").pack(side="left", padx=(18, 12))
        self.label(header, "R14-M2 资源状态与等待（独立模拟演示）", 11, "bold", PAPER).pack(
            side="left")
        badge = tk.Label(header, text="模拟数据", bg="#ffd166", fg="#5a3d00",
                         font=(self.ui, 9, "bold"), padx=8, pady=2)
        badge.pack(side="left", padx=(12, 0))
        self.label(header, "假时钟 · 不读真实资源 · 不启动模型/VM · 不写偏好",
                   9, "normal", "#b0c9d7").pack(side="right", padx=18)
        header.pack(fill="x")

        self.body = tk.Frame(self, bg=LIGHT)
        self.body.pack(fill="both", expand=True, padx=16, pady=10)

        # 固定样例
        scenario_card = self.card(self.body)
        bar = self.row(scenario_card)
        self.heading(bar, "固定样例")
        self.label(bar, "选择后重新载入样例（不写任何真实文件）", size=9).pack(
            side="left", padx=10)
        row = self.row(scenario_card, (6, 0))
        for key, meta in SCENARIOS.items():
            button = tk.Button(
                row, text=meta["label"], command=lambda k=key: self._on_scenario(k),
                font=(self.ui, 9, "bold"), fg=INK, bg="#e7eef3",
                activebackground="#cfe4e0", activeforeground=INK,
                relief="flat", borderwidth=0, padx=10, pady=4, cursor="hand2")
            button.pack(side="left", padx=(0, 8))
            self.scenario_buttons[key] = button
        self.vars["hint"] = tk.StringVar(self)
        self.note(scenario_card, textvariable=self.vars["hint"], color=TEAL,
                  wraplength=1060)

        # 假时钟与等待参数
        clock_card = self.card(self.body)
        top = self.row(clock_card)
        self.heading(top, "模拟时钟与等待参数")
        self.vars["clock"] = tk.StringVar(self)
        self.label(top, textvariable=self.vars["clock"], size=11, weight="bold",
                   color=TEAL).pack(side="right")
        self.note(clock_card,
                  "模拟试用参数：每 5 秒检查一次；最多 12 次或累计自动等待 60 秒，"
                  "先到即停；初次判断不计入 12 次；单次检查超时 10 秒；"
                  "第 12 次如在截止时刻发出，可在超时内返回一次。参数可替换，非产品默认。",
                  color=MUTED, wraplength=1060)
        row = self.row(clock_card, (6, 0))
        for text, command in (("推进 1 秒", lambda: self._advance(1)),
                              ("推进 5 秒", lambda: self._advance(5)),
                              ("推进到下次检查", self._advance_next),
                              ("重置样例", self._reset)):
            button = self._add_button(row, text, command)
            button.pack(side="left", padx=(0, 8))

        # 主区：左状态，右读数
        main = tk.Frame(self.body, bg=LIGHT)
        main.pack(fill="x")
        main.grid_columnconfigure(0, weight=3)
        main.grid_columnconfigure(1, weight=2)
        main.grid_rowconfigure(0, weight=1)
        left = tk.Frame(main, bg=LIGHT)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        right = tk.Frame(main, bg=LIGHT)
        right.grid(row=0, column=1, sticky="nsew")

        status_card = self.card(left)
        self.heading(self.row(status_card), "任务动作、资源状态与结果")
        self.vars["task"] = tk.StringVar(self)
        self.note(status_card, textvariable=self.vars["task"], color=INK,
                  wraplength=600)

        status_row = self.row(status_card, (7, 2))
        for key, caption in (("action", "任务动作"), ("status", "资源状态")):
            box = tk.Frame(status_row, bg="#f7fafc", padx=10, pady=6,
                           highlightthickness=1, highlightbackground=LINE)
            box.pack(side="left", fill="x", expand=True, padx=(0, 8))
            self.label(box, caption, 9, "normal", MUTED).pack(anchor="w")
            self.vars[key] = tk.StringVar(self)
            self.label(box, textvariable=self.vars[key], size=13, weight="bold",
                       color=TEAL).pack(anchor="w")
        self.vars["summary"] = tk.StringVar(self)
        self.note(status_card, textvariable=self.vars["summary"], color=INK,
                  wraplength=600)

        result_row = self.row(status_card, (6, 0))
        self._view_button = self._add_button(
            result_row, "查看已保存结果", self._view_result)
        self._view_button.pack(side="left")
        self.vars["result"] = tk.StringVar(self)
        result_label = self.label(result_row, textvariable=self.vars["result"],
                                  color=MUTED, wraplength=460)
        result_label.pack(side="left", fill="x", expand=True, padx=(10, 0))

        self.vars["progress"] = tk.StringVar(self)
        self.vars["pending"] = tk.StringVar(self)
        self.vars["evidence"] = tk.StringVar(self)
        self.vars["owner"] = tk.StringVar(self)
        for key in ("progress", "pending", "owner", "evidence"):
            self.note(status_card, textvariable=self.vars[key],
                      color=INK if key == "progress" else MUTED, wraplength=600)

        actions_row = self.row(status_card, (8, 0))
        for text, command in (("暂停检查", self._pause),
                              ("继续检查", self._resume),
                              ("立即检查一次", self._manual_check),
                              ("取消等待", self._cancel)):
            button = self._add_button(actions_row, text, command)
            button.pack(side="left", padx=(0, 8))
        self.note(status_card,
                  "暂停后自动检查立即失效；恢复/到限不重置剩余次数与时间。"
                  "“查看已保存结果”固定位置，只读，不触发检查或切换配置。",
                  color=MUTED, wraplength=600)

        readings_card = self.card(right)
        self.heading(self.row(readings_card), "资源读数（模拟采样）")
        self.label(readings_card, "模拟数据", 9, "bold", "#5a3d00").pack(anchor="w")
        for index in range(3):
            self.vars[f"reading{index}"] = tk.StringVar(self)
            item = self.label(readings_card, textvariable=self.vars[f"reading{index}"],
                              size=9, color=INK, wraplength=370)
            item.pack(fill="x", pady=(5, 0))
        self.vars["readings_note"] = tk.StringVar(self)
        self.note(readings_card, textvariable=self.vars["readings_note"], color=MUTED,
                  wraplength=370)
        self.note(readings_card,
                  "过期值仅作上次采样；不据此推断模型切换或加载。",
                  color=MUTED, wraplength=370)

        # 底部：模拟事件 + 日志
        bottom = tk.Frame(self.body, bg=LIGHT)
        bottom.pack(fill="both", expand=True, pady=(0, 0))
        bottom.grid_columnconfigure(0, weight=3)
        bottom.grid_columnconfigure(1, weight=2)
        bottom.grid_rowconfigure(0, weight=1)
        event_card = tk.Frame(bottom, bg=PAPER, padx=14, pady=10,
                              highlightthickness=1, highlightbackground=LINE)
        event_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.heading(self.row(event_card), "模拟事件")
        self.event_frame = tk.Frame(event_card, bg=PAPER)
        self.event_frame.pack(fill="x", pady=(6, 0))
        for col in range(4):
            self.event_frame.grid_columnconfigure(col, weight=1)
        self.note(event_card,
                  "事件按钮只修改本模拟任务；不访问真实进程、显存或历史归档。",
                  color=MUTED, wraplength=600)

        log_card = tk.Frame(bottom, bg=PAPER, padx=14, pady=10,
                            highlightthickness=1, highlightbackground=LINE)
        log_card.grid(row=0, column=1, sticky="nsew")
        self.heading(self.row(log_card), "事件日志")
        self.log_text = tk.Text(log_card, height=8, wrap="word", relief="flat",
                                bg="#f7fafc", fg=INK, font=(self.ui, 9),
                                highlightthickness=1, highlightbackground=LINE)
        log_scroll = ttk.Scrollbar(log_card, orient="vertical",
                                   command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        log_scroll.pack(side="right", fill="y", pady=(6, 0))
        self.log_text.pack(fill="both", expand=True, pady=(6, 0))

        self.label(
            self, "模拟数据 · 不读取真实系统资源、不启动模型/虚拟机、不写偏好或配置；"
            "参数为试用建议，待负责人确认。M2 未接入生产任务。",
            9, "normal", MUTED).pack(fill="x", padx=18, pady=(0, 8))

    def _build_event_buttons(self) -> None:
        for child in self.event_frame.winfo_children():
            child.destroy()
        for label in self._event_labels:
            self.buttons.pop(label, None)
        self._event_labels = set()
        labels = EVENT_BUTTONS.get(self.sim.scenario, ())
        for index, label in enumerate(labels):
            button = ttk.Button(self.event_frame, text=label,
                                command=lambda text=label: self._event(text))
            button.grid(row=index // 4, column=index % 4, sticky="ew",
                        padx=4, pady=3)
            self.buttons[label] = button
            self._event_labels.add(label)

    # -------------------------------------------------------------- 操作
    def click(self, label: str) -> None:
        self.buttons[label].invoke()
        self.update()

    def _event(self, label: str) -> None:
        if label == "触发本轮就绪":
            self.sim.trigger_ready()
        elif label == "本轮仍不可用":
            self.sim.trigger_not_ready()
        elif label == "旧请求再来就绪":
            self.sim.replay_old_ready()
        elif label == "保存待确认":
            self.sim.record_save(False)
        elif label == "保存成功":
            self.sim.record_save(True, True)
        elif label == "保存成功但暂不可读":
            self.sim.record_save(True, False)
        elif label == "退出延迟":
            self.sim.record_process_exit(False)
        elif label == "退出完成":
            self.sim.record_process_exit(True)
        elif label == "回收未知":
            self.sim.record_reclaim(False)
        elif label == "回收完成":
            self.sim.record_reclaim(True)
        elif label == "释放失败":
            self.sim.record_release_failure("模拟释放失败")
        elif label == "迟到回收成功":
            self.sim.record_reclaim(True)
        elif label == "采样失败":
            self.sim.sample_failure()
        elif label == "过期读数":
            self.sim.stale_readings()
        elif label == "实测为零":
            self.sim.zero_reading()
        elif label == "切换到新任务":
            self.sim.switch_task()
        elif label == "同号新一轮":
            self.sim.new_round_same_task()
        elif label == "关闭页面":
            self.sim.close_page()
        elif label == "迟到通知（旧任务）":
            self.sim.late_notification()
        self.refresh()

    def _on_scenario(self, key: str) -> None:
        self._close_view()
        self.sim.reset(key)
        self._build_event_buttons()
        self.refresh()

    def _reset(self) -> None:
        self._close_view()
        self.sim.reset()
        self._build_event_buttons()
        self.refresh()

    def _advance(self, seconds: float) -> None:
        self.sim.advance(seconds)
        self.refresh()

    def _advance_next(self) -> None:
        self.sim.advance_to_next()
        self.refresh()

    def _pause(self) -> None:
        self.sim.pause()
        self.refresh()

    def _resume(self) -> None:
        self.sim.resume()
        self.refresh()

    def _manual_check(self) -> None:
        self.sim.manual_check()
        self.refresh()

    def _cancel(self) -> None:
        self.sim.cancel_wait()
        self.refresh()

    def _view_result(self) -> None:
        s = self.sim.session
        if not s.view_available:
            return
        self.sim.log_view()
        if self.view_window is not None and self.view_window.winfo_exists():
            self.view_window.lift()
            self.refresh()
            return
        window = tk.Toplevel(self)
        window.title("已保存结果（模拟数据，只读）")
        window.configure(bg=LIGHT)
        window.geometry("560x300")
        window.transient(self)
        self.view_window = window
        frame = tk.Frame(window, bg=PAPER, padx=18, pady=14,
                         highlightthickness=1, highlightbackground=LINE)
        frame.pack(fill="both", expand=True, padx=14, pady=14)
        tk.Label(frame, text="已保存结果（模拟数据，只读）", bg=PAPER, fg=INK,
                 font=(self.ui, 11, "bold"), anchor="w").pack(fill="x")
        text = tk.Text(frame, height=8, wrap="word", relief="flat", bg="#f7fafc",
                       fg=INK, font=(self.ui, 9), highlightthickness=1,
                       highlightbackground=LINE)
        text.pack(fill="both", expand=True, pady=(8, 8))
        text.insert("1.0", "这是固定样例中已经保存的报告内容（模拟数据）。\n\n"
                          "只读查看：不会触发资源检查、不会恢复等待、不会切换模型或配置。\n"
                          "关闭本窗口后，任务、剩余检查次数与取消入口保持不变。")
        text.configure(state="disabled")
        ttk.Button(frame, text="关闭", command=self._close_view).pack(anchor="e")
        window.protocol("WM_DELETE_WINDOW", self._close_view)
        window.update_idletasks()
        self.refresh()

    def _close_view(self) -> None:
        if self.view_window is not None:
            try:
                if self.view_window.winfo_exists():
                    self.view_window.destroy()
            except tk.TclError:
                pass
            self.view_window = None

    # -------------------------------------------------------------- 刷新
    def refresh(self) -> None:
        sim = self.sim
        s = sim.session
        v = self.vars
        v["clock"].set(sim.time_label())
        v["hint"].set(sim.hint())
        v["task"].set(f"任务：{s.task_id}（第 {s.round_id} 轮） · "
                      f"已选配置：{s.model_label}（保持不变）")
        v["action"].set(s.action.value)
        v["status"].set(s.status.value)
        v["summary"].set(s.state_text)
        v["result"].set(s.result_text())
        v["progress"].set(sim.progress_text())
        v["pending"].set(sim.pending_text())
        v["owner"].set(sim.owner_text())
        v["evidence"].set(sim.evidence_text())
        lines = sim.readings.lines()
        for index in range(3):
            v[f"reading{index}"].set(lines[index])
        v["readings_note"].set(lines[3])

        acts = set(s.actions())
        for label in ("暂停检查", "继续检查", "立即检查一次", "取消等待"):
            self.buttons[label].configure(
                state="normal" if label in acts else "disabled")
        self._view_button.configure(
            text=s.view_text, state="normal" if s.view_available else "disabled")

        waiting_scenario = sim.scenario in ("s1_external", "s1_unknown", "s3_abnormal")
        can_clock = (waiting_scenario and not s.closed and not s.started_once
                     and s.action not in (rs.WaitAction.IDLE, rs.WaitAction.READY,
                                          rs.WaitAction.CANCELLED, rs.WaitAction.CLOSED))
        for label in ("推进 1 秒", "推进 5 秒"):
            self.buttons[label].configure(state="normal" if can_clock else "disabled")
        can_next = (s.action is rs.WaitAction.WAIT and s.next_check_at is not None
                    and s.active_request is None and not s.closed)
        self.buttons["推进到下次检查"].configure(
            state="normal" if can_next else "disabled")

        for key, button in self.scenario_buttons.items():
            active = key == sim.scenario
            button.configure(bg=TEAL if active else "#e7eef3",
                             fg=PAPER if active else INK,
                             activebackground="#075249" if active else "#cfe4e0")

        for label in self._event_labels:
            enabled = True
            if s.closed and label not in ("迟到通知（旧任务）", "旧请求再来就绪"):
                enabled = False
            if s.started_once and label in ("触发本轮就绪", "本轮仍不可用"):
                enabled = False
            if label in ("触发本轮就绪", "本轮仍不可用") and s.active_request is None:
                enabled = False
            if label in ("旧请求再来就绪", "迟到通知（旧任务）") and s.active_request is not None:
                enabled = False
            self.buttons[label].configure(state="normal" if enabled else "disabled")

        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.insert("1.0", "\n".join(sim.log))
        self.log_text.see("end")
        self.log_text.configure(state="disabled")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--check-ui"]:
        app = M2SimApp()
        app.withdraw()
        app.update()
        count = len(SCENARIOS)
        for key in SCENARIOS:
            app._on_scenario(key)
        app._on_scenario("s1_external")
        app.click("推进到下次检查")
        app.click("暂停检查")
        app.click("继续检查")
        app._on_scenario("s2_release")
        app.click("保存成功")
        app.click("退出延迟")
        app._on_scenario("s3_abnormal")
        app.click("关闭页面")
        app.click("迟到通知（旧任务）")
        app.update_idletasks()
        print("M2 SIM UI OK", count, "scenarios",
              list(app.event_frame.winfo_children())[0].cget("text"))
        app.destroy()
        return 0
    app = M2SimApp()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
