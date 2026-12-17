"""R14-M2 第四批：资源等待与真实任务释放证据流程（不依赖 Tk）。

与 `desk.m2sim` 的合成演示分开：
- 等待流程复用已评审的 `ResourceSession`，但检查结果来自实机只读采样
  `desk.resourcesample`；读数为未知时绝不视为“已满足”。
- 真实任务释放证据单独用 `M2ReleaseTracker` 记录：保存可读、进程退出可以
  从实际结果/进程确认；**本次资源归属**和**退出后回收**在 Windows 计数器
  无法可靠归属时保持缺失，因此显示“回收未核实”，不显示“已释放”。
- 实时任务的产品接入默认关闭（“资源不足时先等待（试用）”），不改变手动路径。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import glob
from pathlib import Path
import math
import os
import time
from typing import Callable, Any

from desk import resourcestate as rs
from desk.projectrecord import REPORT_NAMES, ReportSnapshot, _read_run, report_snapshot
from desk.resourcesample import (
    ResourceSample, ResourceSampler, WaitEvaluation, evaluate_wait,
)

TRIAL_NEED_VRAM_GB = 4.0
TRIAL_NEED_SOURCE = "默认试用值 4.0 GB（未识别模型大小）"
TRIAL_POLICY = rs.WaitPolicy(
    interval_seconds=5, max_checks=12, max_auto_seconds=60,
    check_timeout_seconds=10)


def clock_text(seconds: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(float(seconds)))


def now_text() -> str:
    return datetime.now().strftime("%H:%M:%S")


def model_weight_gb(path: str) -> float:
    """与 fwmap.agent.llm.model_size_gb 同口径，只扫权重文件；不加载权重。"""
    total = 0
    if not path or not os.path.isdir(path):
        return 0.0
    for pattern in ("*.safetensors", "*.bin"):
        for filename in glob.glob(os.path.join(path, pattern)):
            try:
                total += os.path.getsize(filename)
            except OSError:
                pass
    return total / float(1 << 30)


def estimate_need_vram_gb(model_path: str) -> tuple[float, str]:
    """沿用现有 4-bit 粗估（权重/4 + 1 GB）；仅作试用门槛，不是已验证参数。"""
    size = model_weight_gb(model_path)
    if size > 0:
        return (round(size / 4.0 + 1.0, 1),
                f"模型权重 {size:.1f} GB × 1/4 + 1 GB（4-bit 粗估，未标定）")
    return TRIAL_NEED_VRAM_GB, TRIAL_NEED_SOURCE


def _manifest_with_digest(outdir: str) -> tuple[dict, str]:
    """只读本地清单，跳过链接目录和异常文件。"""
    from desk.workspace_ui import _safe_dir
    try:
        if outdir:
            folder = Path(outdir).absolute()
            if _safe_dir(folder):
                return _read_run(folder)
    except (OSError, TypeError, ValueError):
        pass
    return {}, ""


def result_manifest(outdir: str) -> dict:
    return _manifest_with_digest(outdir)[0]


def inspect_saved_result(
    outdir: str, report: str, task_id: str = "",
) -> tuple[rs.SaveState, str, str]:
    """保留外部接口，只有已取得完整摘要时才返回报告路径。"""
    state, current, note = _inspect_saved_result(outdir, report, task_id)
    return state, current.path if current else "", note


# 未提供快照时由同步调用者读取。后台明确返回 None 代表失败，不能在窗口中重试。
_FROM_DISK = object()


def _inspect_saved_result(
    outdir: str, report: str, task_id: str, *, prepared=_FROM_DISK,
) -> tuple[rs.SaveState, ReportSnapshot | None, str]:
    """先核对运行编号，再检查同一目录内登记的顶层报告。"""
    run, run_sha = _manifest_with_digest(outdir)
    if not isinstance(task_id, str) or not task_id.strip() or run.get("run_id") != task_id:
        return rs.SaveState.UNCONFIRMED, None, "任务编号缺失或与清单不一致"
    if report:
        try:
            folder = Path(outdir).absolute()
            path = Path(report).absolute()
            if path.parent != folder or path.name not in REPORT_NAMES:
                return rs.SaveState.UNCONFIRMED, None, "报告与本次归档位置不一致"
            files = run.get("files", {})
            if not isinstance(files, dict):
                return rs.SaveState.UNCONFIRMED, None, "报告登记信息无法核对"
            key = "home_html" if path.name == REPORT_NAMES[0] else "report_html"
            if key == "report_html" and key not in files and files.get("home_html"):
                key = "home_html"
            if key in files:
                saved = files[key]
                if not isinstance(saved, str) or folder / saved != path:
                    return rs.SaveState.UNCONFIRMED, None, "报告路径与清单登记不一致"
            current = report_snapshot(folder, report) if prepared is _FROM_DISK else prepared
            if current is not None:
                if Path(current.path) != path:
                    return rs.SaveState.UNCONFIRMED, None, "核对的路径与报告不一致"
                if current.run_sha256 != run_sha:
                    return rs.SaveState.UNCONFIRMED, None, "读取报告期间清单已变化"
                return rs.SaveState.CONFIRMED_READABLE, current, "本次清单和报告可读"
        except (OSError, TypeError, ValueError):
            pass
    return rs.SaveState.CONFIRMED_UNREADABLE, None, "本次清单可读，报告缺失或不可读"


@dataclass(frozen=True)
class TrackerEvidence:
    item: str
    ready: bool
    at: str = ""


@dataclass
class M2ReleaseTracker:
    """真实任务释放证据；缺一项就不显示“已释放”。

    真实接入只注入“保存/退出”两项；“归属/回收”需要可证明属于本任务且
    已回收的证据，当前 Windows 采样不提供，因此保持缺失、状态为回收未核实。
    """

    task_label: str = ""
    task_id: str = ""
    pid: int | None = None
    exit_code: int | None = None
    started_at: str = ""
    finished_at: str = ""
    running: bool = True
    save_state: rs.SaveState = rs.SaveState.NONE
    save_at: str = ""
    result_path: str = ""
    save_note: str = ""
    ownership_ready: bool = False
    ownership_at: str = ""
    exit_state: rs.ExitState = rs.ExitState.NOT_REPORTED
    exit_at: str = ""
    reclaim_ready: bool = False
    reclaim_at: str = ""
    failure: str = ""
    report_snapshot: ReportSnapshot | None = None

    def finish(
        self,
        exit_code: int | None,
        *,
        save_state: rs.SaveState,
        save_at: str | None = None,
        result_path: str = "",
        finished_at: str | None = None,
        exit_at: str | None = None,
        ownership_ready: bool = False,
        ownership_at: str = "",
        reclaim_ready: bool = False,
        reclaim_at: str = "",
        failure: str = "",
        exit_confirmed: bool = False,
    ) -> None:
        now = finished_at or now_text()
        self.running = False
        self.exit_code = exit_code
        self.finished_at = now
        self.save_state = save_state
        self.save_at = save_at or now
        self.result_path = result_path if save_state is rs.SaveState.CONFIRMED_READABLE else ""
        self.exit_state = (rs.ExitState.CONFIRMED if exit_confirmed
                           else rs.ExitState.NOT_REPORTED)
        self.exit_at = (exit_at or now) if exit_confirmed else ""
        self.ownership_ready = bool(ownership_ready)
        self.ownership_at = (ownership_at or now) if ownership_ready else ""
        self.reclaim_ready = bool(reclaim_ready)
        self.reclaim_at = (reclaim_at or now) if reclaim_ready else ""
        self.failure = failure

    def evidence(self) -> list[TrackerEvidence]:
        return [
            TrackerEvidence("本次资源归属", self.ownership_ready,
                            self.ownership_at if self.ownership_ready else ""),
            TrackerEvidence("结果保存完成且可读",
                            self.save_state is rs.SaveState.CONFIRMED_READABLE,
                            self.save_at if self.save_state is rs.SaveState.CONFIRMED_READABLE else ""),
            TrackerEvidence("对应进程退出确认",
                            self.exit_state is rs.ExitState.CONFIRMED,
                            self.exit_at if self.exit_state is rs.ExitState.CONFIRMED else ""),
            TrackerEvidence("退出后资源回收确认", self.reclaim_ready,
                            self.reclaim_at if self.reclaim_ready else ""),
        ]

    def missing_evidence(self) -> list[str]:
        return [record.item for record in self.evidence() if not record.ready]

    @property
    def status(self) -> rs.ResourceStatus:
        if self.running:
            return rs.ResourceStatus.IN_USE
        if self.failure:
            return rs.ResourceStatus.RELEASE_FAILED
        if not self.missing_evidence():
            return rs.ResourceStatus.RELEASED
        if self.exit_state is rs.ExitState.CONFIRMED:
            return rs.ResourceStatus.RECLAIM_UNVERIFIED
        return rs.ResourceStatus.UNKNOWN

    @property
    def view_available(self) -> bool:
        return (self.save_state is rs.SaveState.CONFIRMED_READABLE
                and bool(self.result_path))

    @property
    def view_text(self) -> str:
        if self.view_available:
            return "查看已保存结果"
        if self.save_state is rs.SaveState.CONFIRMED_UNREADABLE:
            return "已保存但暂不可读"
        return "尚无已保存结果"

    def result_text(self) -> str:
        if self.running:
            return "任务运行中；结果尚未确认保存。"
        if self.save_state is rs.SaveState.CONFIRMED_READABLE:
            return "已保存本次结果，可以查看。"
        if self.save_state is rs.SaveState.CONFIRMED_UNREADABLE:
            return "当前步骤已保存，暂不可读；暂不可查看。"
        return "当前步骤保存未确认；暂不可查看。" + self.save_note

    def state_text(self) -> str:
        if self.running:
            return "本地模型任务运行中；释放证据将在退出后核对。"
        if self.status is rs.ResourceStatus.RELEASED:
            return "本任务占用的资源已释放，其他程序仍可能占用显存。"
        if self.status is rs.ResourceStatus.RELEASE_FAILED:
            return f"释放失败：{self.failure or '原因未知'}；保留已完成结果，不自动重试。"
        if self.status is rs.ResourceStatus.RECLAIM_UNVERIFIED:
            missing = "、".join(self.missing_evidence())
            return f"任务已退出；回收未核实（缺：{missing}）。"
        if not self.exit_state is rs.ExitState.CONFIRMED:
            return "任务未确认启动/退出；本次释放证据未核实。"
        return "释放证据不足；资源状态未核实。"

    def summary(self) -> str:
        return f"{self.state_text()} {self.result_text()}"

    def evidence_text(self) -> str:
        short = {"本次资源归属": "归属", "结果保存完成且可读": "保存",
                 "对应进程退出确认": "退出", "退出后资源回收确认": "回收"}
        parts = []
        for record in self.evidence():
            name = short.get(record.item, record.item)
            parts.append(f"{name} 有({record.at})" if record.ready else f"{name} 缺")
        return "释放证据：" + " · ".join(parts)


class M2FlowController:
    """资源状态、等待与真实释放证据的 Tk 无关控制器。"""

    def __init__(
        self,
        *,
        sampler: ResourceSampler | None = None,
        clock: Callable[[], float] = time.monotonic,
        policy: rs.WaitPolicy | None = None,
        need_vram_gb: float = TRIAL_NEED_VRAM_GB,
        on_update: Callable[[], None] | None = None,
        can_start: Callable[[], bool] | None = None,
    ) -> None:
        self.sampler = sampler if sampler is not None else ResourceSampler()
        self.clock = clock
        self.policy = policy if policy is not None else TRIAL_POLICY
        self.need_vram_gb = float(need_vram_gb)
        self.need_source = TRIAL_NEED_SOURCE
        self.need_override: float | None = None
        self.enabled = False
        self.on_update = on_update
        self.can_start = can_start or (lambda: True)
        self.last_sample: ResourceSample | None = None
        self.last_eval: WaitEvaluation | None = None
        self.last_error = ""
        self.last_check_timed_out = False
        self.blocked_start = False
        self.session: rs.ResourceSession | None = None
        self.task_mode: str | None = None
        self.drill_done = False
        self._ready_cb: Callable[[str], None] | None = None
        self._ready_fired = False
        self.release: M2ReleaseTracker | None = None
        self._existing_result: tuple[ReportSnapshot, str] | None = None
        self.last_task_mode = ""

    # ---------------------------------------------------------------- 读数/门槛
    def notify(self) -> None:
        if self.on_update is not None:
            self.on_update()

    def _recompute_eval(self) -> None:
        """门槛变化时用已有读数重算，不额外采样；没有读数则保持未知。"""
        if self.last_sample is not None:
            self.last_eval = evaluate_wait(
                self.last_sample, need_vram_gb=self.need_vram_gb)

    def estimate_need(self, model_path: str) -> tuple[float, str]:
        value, source = estimate_need_vram_gb(model_path)
        if self.need_override is None:
            self.need_vram_gb = value
            self.need_source = source
            self._recompute_eval()
        return self.need_vram_gb, self.need_source

    def set_need_override(self, value: float | None, *, model_path: str = "") -> None:
        if value is None:
            self.need_override = None
            self.estimate_need(model_path)
        else:
            number = float(value)
            if not math.isfinite(number):
                return
            self.need_override = max(0.0, number)
            self.need_vram_gb = self.need_override
            self.need_source = "手动设置（试用，未标定）"
            self._recompute_eval()
        self.notify()

    def sample_now(self) -> ResourceSample | None:
        """同步只读采样一次；任何异常转为“读数未知”，不抛到 UI。"""
        try:
            sample = self.sampler.sample()
        except Exception as exc:  # noqa: BLE001
            self.set_reading(None, error=f"{type(exc).__name__}: {exc}")
            return None
        self.set_reading(sample)
        return sample

    def set_reading(self, sample: ResourceSample | None, *, error: str = "") -> None:
        """主线程更新显示，不消费等待机会，不改变任务状态。"""
        self.last_sample = sample
        self.last_error = error if sample is None else ""
        self.last_eval = None
        self._recompute_eval()
        self.notify()

    def refresh(self) -> WaitEvaluation | None:
        """手动刷新读数；不当作等待检查结果，不启动任务。"""
        self.sample_now()
        return self.last_eval

    # ---------------------------------------------------------------- 等待
    @property
    def in_wait(self) -> bool:
        s = self.session
        if s is None or s.started_once or s.cancelled or s.closed or self.drill_done:
            return False
        return s.action in (rs.WaitAction.WAIT, rs.WaitAction.CHECKING,
                            rs.WaitAction.PAUSED, rs.WaitAction.LIMIT,
                            rs.WaitAction.READY)

    @property
    def needs_timer(self) -> bool:
        s = self.session
        return bool(s is not None and not s.started_once and not s.cancelled
                    and not s.closed and not self.drill_done
                    and s.action in (rs.WaitAction.WAIT, rs.WaitAction.CHECKING))

    @property
    def wait_stage_label(self) -> str:
        if self.session is None:
            return "尚未开始等待"
        s = self.session
        if self.drill_done:
            return "演练完成：资源条件已满足（未启动任务）"
        return s.action.value

    def clear_finished_wait(self) -> None:
        """新任务不能沿用已结束的等待或演练，也不能中断仍在等待的任务。"""
        if self.in_wait:
            return
        self.session = None
        self.task_mode = None
        self.drill_done = False
        self.blocked_start = False
        self.last_check_timed_out = False
        self._ready_cb = None
        self._ready_fired = False

    def begin_wait(
        self,
        *,
        task_mode: str | None = None,
        label: str = "",
        reason: str = "",
        existing_result_readable: bool = False,
        on_ready: Callable[[str], None] | None = None,
    ) -> bool:
        if self.in_wait:
            return False
        now = self.clock()
        session = rs.ResourceSession(
            task_id=label or ("资源等待演练" if task_mode is None else "M2任务"),
            clock=self.clock, policy=self.policy,
            existing_result_readable=bool(existing_result_readable),
        )
        session.begin_wait(
            reason or "专用显存空闲未达到试用门槛；占用方未知。",
            owner=rs.Owner.UNKNOWN, now=now)
        self.session = session
        self.task_mode = task_mode
        self.drill_done = False
        self._ready_cb = on_ready
        self._ready_fired = False
        self.notify()
        return True

    def drill_wait(self) -> bool:
        return self.begin_wait(task_mode=None, label="资源等待演练",
                               reason="演练：专用显存空闲未达到当前试用门槛；占用方未知。")

    def poll_check(self) -> rs.CheckRequest | None:
        """UI 主线程调用：到点发出检查请求，实际采样可交给工作线程。"""
        session = self.session
        if session is None or self.drill_done:
            return None
        if session.action not in (rs.WaitAction.WAIT, rs.WaitAction.CHECKING):
            return None
        request = session.poll(now=self.clock())
        self.notify()
        return request

    def begin_manual_check(self) -> rs.CheckRequest | None:
        session = self.session
        if session is None or session.action is not rs.WaitAction.LIMIT:
            return None
        request = session.manual_check(now=self.clock())
        self.notify()
        return request

    def accept_sample(self, request: rs.CheckRequest | None,
                      sample: ResourceSample | None,
                      *, error: str = "") -> str:
        """工作线程采样完成后回到 UI 线程调用；先重新校验请求是否仍有效。"""
        session = self.session
        if session is None or request is None:
            return "idle"
        if session.active_request is None or request != session.active_request:
            return "ignored"
        now = self.clock()
        if now > request.timeout_at + 1e-6:
            self.last_check_timed_out = True
            session.poll(now=now)
            self.notify()
            return "timeout"
        if error or sample is None:
            self.last_sample = None
            self.last_eval = None
            self.last_error = error or "资源采样失败"
            available = False
        else:
            self.last_sample = sample
            self.last_error = ""
            self.last_eval = evaluate_wait(sample, need_vram_gb=self.need_vram_gb)
            available = bool(self.last_eval.known and self.last_eval.sufficient)
        accepted = session.accept_result(request, available, now=now)
        if not accepted:
            self.notify()
            return "ignored"
        self.last_check_timed_out = False
        if session.ready_available:
            if self.task_mode is None:
                # 演练：只证明当前满足门槛，不启动任务、不伪造归属证据。
                self.drill_done = True
                self._ready_fired = True
                self.notify()
                return "ready"
            if not self.can_start():
                session.cancel_wait(now=now)
                self.blocked_start = True
                self.notify()
                return "blocked"
            started = session.start_once(now=self.clock())
            if started and not self._ready_fired:
                self._ready_fired = True
                callback = self._ready_cb
                self.notify()
                if callback is not None and self.task_mode is not None:
                    callback(self.task_mode)
                return "started"
            self.notify()
            return "ready"
        self.notify()
        if session.action is rs.WaitAction.LIMIT:
            return "limit"
        return "checked"

    def _do_check(self, request: rs.CheckRequest) -> str:
        sample = self.sample_now()
        return self.accept_sample(request, sample, error=self.last_error)

    def tick(self) -> str | None:
        """UI 定时调用：到点才发起一次检查，同一时刻最多一个；到限后停止。"""
        session = self.session
        if session is None:
            return None
        if self.drill_done or session.action in (
                rs.WaitAction.PAUSED, rs.WaitAction.LIMIT, rs.WaitAction.CANCELLED,
                rs.WaitAction.CLOSED, rs.WaitAction.READY, rs.WaitAction.IDLE):
            return None
        if session.action not in (rs.WaitAction.WAIT, rs.WaitAction.CHECKING):
            return None
        request = session.poll(now=self.clock())
        if request is not None:
            return self._do_check(request)
        self.notify()
        return "idle"

    def manual_check(self) -> str | None:
        session = self.session
        if session is None or session.action is not rs.WaitAction.LIMIT:
            return None
        request = session.manual_check(now=self.clock())
        if request is None:
            self.notify()
            return None
        return self._do_check(request)

    def pause(self) -> bool:
        if self.session is None:
            return False
        ok = self.session.pause(now=self.clock())
        self.notify()
        return ok

    def resume(self) -> bool:
        if self.session is None:
            return False
        ok = self.session.resume(now=self.clock())
        self.notify()
        return ok

    def cancel_wait(self) -> bool:
        if self.session is None:
            return False
        ok = self.session.cancel_wait(now=self.clock())
        self.notify()
        return ok

    def direct_start(self) -> bool:
        """用户明确选择“直接开始”：取消等待，最多启动一次；演练则只取消。"""
        session = self.session
        if session is None or not self.in_wait:
            return False
        self.session.cancel_wait(now=self.clock())
        if self.task_mode is None:
            self.notify()
            return False
        if self._ready_fired:
            self.notify()
            return False
        self._ready_fired = True
        callback = self._ready_cb
        self.notify()
        if callback is not None:
            callback(self.task_mode)
        return True

    # ---------------------------------------------------------------- 显示文本
    def state_text(self) -> str:
        if self.session is None:
            if self.last_eval is not None:
                return "已刷新实机读数；尚未开始等待。"
            if self.last_error:
                return f"读数不可用：{self.last_error}"
            return "尚未检查资源；点“刷新读数”获取实机读数。"
        if self.drill_done:
            return "演练：资源条件已满足（只验证等待流程，未启动任务）。"
        if self.session.started_once:
            return "等待结束：资源条件已满足，任务已启动一次；真实释放证据见下方。"
        return self.session.state_text

    def progress_text(self) -> str:
        s = self.session
        if s is None:
            return "等待阶段尚未开始。"
        if self.drill_done:
            return "演练已完成；未启动任务。"
        if s.started_once:
            return "等待阶段已结束；任务已启动一次。"
        if s.action is rs.WaitAction.WAIT:
            left = s.next_check_in()
            return (f"自动检查剩余 {s.checks_left} 次 · 自动等待剩余 {s.time_left:.0f} 秒 · "
                    f"下次检查 {left:.0f} 秒后（{self._wall_clock(s.next_check_at or 0)}）")
        if s.action is rs.WaitAction.CHECKING:
            return (f"自动检查剩余 {s.checks_left} 次 · 自动等待剩余 "
                    f"{s.time_left:.0f} 秒 · 等待检查结果")
        if s.action is rs.WaitAction.PAUSED:
            return (f"已暂停：自动检查剩余 {s.checks_left} 次 · 自动等待剩余 "
                    f"{s.time_left:.0f} 秒（冻结，恢复不重置）")
        if s.action is rs.WaitAction.LIMIT:
            if s.manual_offered and not s.manual_used:
                return "自动检查已停止；可点击“立即检查一次”（只一次，不续开整轮）"
            return "自动检查已停止；本次手动检查已用完"
        if s.action is rs.WaitAction.READY:
            return "资源条件已满足，准备启动；只启动一次"
        if s.action is rs.WaitAction.CANCELLED:
            return "已取消等待；不会自动开始"
        if s.action is rs.WaitAction.CLOSED:
            return "页面已关闭；迟到通知不再改变本任务状态"
        return "等待阶段已结束" if s.started_once else "等待阶段尚未开始"

    def pending_text(self) -> str:
        s = self.session
        if s is None or s.active_request is None:
            return "待执行检查：无（同一时刻最多一个）"
        request = s.active_request
        kind = "手动" if request.kind == "manual" else "自动"
        now = self.clock()
        elapsed = max(0.0, now - request.issued_at)
        remaining = max(0.0, request.timeout_at - now)
        return (f"待执行检查：#{request.request_id}（{kind}，已等待 "
                f"{elapsed:.0f} 秒，超时剩余 {remaining:.0f} 秒）")

    def _wall_clock(self, ts: float) -> str:
        """把单调时钟时间戳换算成当前本地时刻，仅用于显示。"""
        offset = time.time() - self.clock()
        return time.strftime("%H:%M:%S", time.localtime(ts + offset))

    def reading_text(self) -> str:
        sample = self.last_sample
        if sample is None:
            return "实机读数：未采样" + (f"（{self.last_error}）" if self.last_error else "")
        lines = sample.snapshot.lines()
        return "\n".join(lines)

    def evaluation_text(self) -> str:
        if self.last_eval is None:
            return "试用门槛：尚无读数。"
        return f"试用门槛（{self.need_vram_gb:.1f} GB）：{self.last_eval.summary()}"

    def clear_results(self) -> None:
        self.release = None
        self._existing_result = None

    def bind_existing_result(self, folder: str, run_id: str, report: str,
                             *, expected: ReportSnapshot | None = None,
                             prepared=_FROM_DISK) -> None:
        """如预检前已显示报告，还要与当时的内容一致。"""
        _, current, _ = _inspect_saved_result(folder, report, run_id, prepared=prepared)
        self._existing_result = ((current, run_id)
                                 if current and (expected is None or current == expected) else None)

    def recheck_view(self, *, prepared=_FROM_DISK) -> bool:
        """在用户打开前复读原文件。当前结果失效时也不能改开旧报告。"""
        tracker = self.release
        tracked = tracker is not None and tracker.view_available
        if tracked:
            path, run_id = tracker.result_path, tracker.task_id
            original = tracker.report_snapshot
        elif self._existing_result:
            original, run_id = self._existing_result
            path = original.path
        else:
            return False
        state, current, note = _inspect_saved_result(
            str(Path(path).parent), path, run_id, prepared=prepared)
        if original is not None and current == original:
            return True
        if current is not None:
            state, note = rs.SaveState.UNCONFIRMED, "报告或清单已变化，无法核对原始内容"
        if tracked:
            tracker.save_state, tracker.result_path, tracker.save_note = state, "", note
            tracker.report_snapshot = None
        self._existing_result = None
        self.notify()
        return False

    def view_path(self) -> str:
        if self.release is not None and self.release.view_available:
            return self.release.result_path
        return self._existing_result[0].path if self._existing_result else ""

    @property
    def view_available(self) -> bool:
        return bool(self.view_path())

    def view_text(self) -> str:
        if self.release is not None and self.release.view_available:
            return "查看本次结果"
        if self.view_available:
            return "查看已有结果（本次未确认）"
        if self.release is not None and self.release.save_state is rs.SaveState.CONFIRMED_UNREADABLE:
            return "已保存但暂不可读"
        return "尚无已保存结果"

    # ---------------------------------------------------------------- 真实任务证据
    def record_finished_task(
        self,
        *,
        task_label: str,
        task_id: str = "",
        pid: int | None = None,
        exit_code: int | None = None,
        started_at: str = "",
        outdir: str = "",
        report: str = "",
        finished_at: str | None = None,
        exit_confirmed: bool = False,
        ownership_ready: bool = False,
        ownership_at: str = "",
        reclaim_ready: bool = False,
        reclaim_at: str = "",
        prepared=_FROM_DISK,
    ) -> M2ReleaseTracker:
        save_state, current, note = _inspect_saved_result(outdir, report, task_id, prepared=prepared)
        tracker = M2ReleaseTracker(
            task_label=task_label, task_id=task_id, pid=pid, report_snapshot=current,
            exit_code=exit_code, started_at=started_at)
        tracker.finish(
            exit_code, save_state=save_state, result_path=current.path if current else "",
            finished_at=finished_at, ownership_ready=ownership_ready,
            ownership_at=ownership_at, reclaim_ready=reclaim_ready,
            reclaim_at=reclaim_at, exit_confirmed=exit_confirmed)
        tracker.save_note = note
        self.release = tracker
        self.notify()
        return tracker
