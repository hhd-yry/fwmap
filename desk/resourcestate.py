"""M2 资源状态与等待的纯模拟层（R14-M2 第二批整改版）。

只定义状态、读数格式化和 S1–S3 所需的转换规则：
- 不读取真实系统内存或显存，不启动/终止进程，不加载模型；
- 真实采样、归属确认和进程控制待第三/四批按负责人决定接入；
- 未知值不显示为 0，证据不完整不显示“已释放”，等待不会无限重试；
- 检查请求带任务号、轮次和请求编号；暂停、取消、到限、切换任务或
  关闭页面后，旧结果不再改变当前状态。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import itertools
import time
from typing import Callable

_EPS = 1e-9
_ROUNDS = itertools.count(1)


class ResourceStatus(str, Enum):
    UNKNOWN = "未知"
    UNUSED = "未使用"
    WAITING = "等待"
    IN_USE = "使用中"
    RELEASING = "释放中"
    RECLAIM_UNVERIFIED = "回收未核实"
    RELEASED = "已释放"
    RELEASE_FAILED = "释放失败"


class Owner(str, Enum):
    UNKNOWN = "未知"
    THIS_TASK = "本任务"
    EXTERNAL = "外部程序"
    MIXED = "外部与本任务"


class Measure(str, Enum):
    AVAILABLE = "可用"
    USED = "已用"
    TOTAL = "总量"


class WaitAction(str, Enum):
    IDLE = "空闲"
    WAIT = "等待"
    CHECKING = "检查中"
    READY = "资源已满足"
    PAUSED = "已暂停"
    LIMIT = "已停止自动检查"
    CANCELLED = "已取消等待"
    CLOSED = "页面已关闭"


class SaveState(str, Enum):
    NONE = "尚未保存"
    UNCONFIRMED = "保存未确认"
    CONFIRMED_UNREADABLE = "已保存，暂不可读"
    CONFIRMED_READABLE = "已保存，可查看"


class ExitState(str, Enum):
    NOT_REPORTED = "尚未报告退出"
    PENDING = "仍在退出"
    CONFIRMED = "已确认退出"


def format_bytes(value: int | None) -> str:
    """把字节数写成单行；None 不当作 0。"""
    if value is None:
        return "未知"
    if value == 0:
        return "0 B"
    if value < 1 << 30:
        return f"{value / (1 << 20):.1f} MB"
    return f"{value / (1 << 30):.1f} GB"


@dataclass(frozen=True)
class ResourceReading:
    """一次资源读数。value=None 表示没采到；0 才是实测为零。"""

    value: int | None = None
    sampled_at: str = ""
    source: str = ""
    owner: Owner = Owner.UNKNOWN
    measure: Measure = Measure.USED
    stale: bool = False
    note: str = ""

    def describe(self, label: str) -> str:
        bits = [self.measure.value]
        if self.value is None:
            if not self.sampled_at:
                bits.append("未采样")
            elif self.stale:
                bits.append("上次采样 " + self.sampled_at)
            else:
                bits.append("采样 " + self.sampled_at)
            if self.source:
                bits.append("来源 " + self.source)
            bits.append("归属 " + self.owner.value)
            if self.note:
                bits.append(self.note)
            return f"{label}：未知（{'；'.join(bits)}）"
        if self.value == 0:
            bits.append("实测为 0")
        if self.sampled_at:
            bits.append(("上次采样 " if self.stale else "采样 ") + self.sampled_at)
        if self.source:
            bits.append("来源 " + self.source)
        bits.append("归属 " + self.owner.value)
        if self.note:
            bits.append(self.note)
        return f"{label}：{format_bytes(self.value)}（{'；'.join(bits)}）"


@dataclass(frozen=True)
class ResourceSnapshot:
    """系统内存、专用显存、共享显存分列，不合计。"""

    system_available: ResourceReading
    dedicated_vram: ResourceReading
    shared_vram: ResourceReading

    def lines(self) -> list[str]:
        return [
            self.system_available.describe("系统可用内存"),
            self.dedicated_vram.describe("专用显存"),
            self.shared_vram.describe("共享显存"),
            "三项分列，不相加；未知不等于 0。",
        ]


@dataclass(frozen=True)
class WaitPolicy:
    """等待参数；建议值来自交互试用，可在评审后替换。"""

    interval_seconds: float = 5.0
    max_checks: int = 12
    max_auto_seconds: float = 60.0
    check_timeout_seconds: float = 10.0


class FakeClock:
    """可控时钟，测试和模拟界面不实际等待。"""

    def __init__(self, start: float = 0.0) -> None:
        self._now = float(start)

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        self._now += float(seconds)
        return self._now


@dataclass(frozen=True)
class EventToken:
    task_id: str
    round_id: int
    resource_id: str = "dedicated-vram"


@dataclass(frozen=True)
class CheckRequest:
    token: EventToken
    request_id: int
    kind: str
    issued_at: float
    timeout_at: float


@dataclass(frozen=True)
class EvidenceRecord:
    """一项释放证据及其时间；时间与任务/轮次/资源 token 一起用于核对。"""

    item: str
    ready: bool
    recorded_at: float | None = None
    token: EventToken | None = None


@dataclass
class ResourceSession:
    """一个任务视图的合成状态机。

    任务动作（action）、资源状态（status）和读数分开。真实采样、进程退出和
    回收结果由调用方以事件注入；所有事件按任务号、轮次、请求编号校验。
    """

    task_id: str
    model_label: str = ""
    resource_id: str = "dedicated-vram"
    resource_name: str = "专用显存"
    policy: WaitPolicy = field(default_factory=WaitPolicy)
    clock: Callable[[], float] = time.monotonic
    round_id: int | None = None
    existing_result_readable: bool = False
    status: ResourceStatus = ResourceStatus.UNKNOWN
    action: WaitAction = WaitAction.IDLE
    reason: str = ""
    wait_owner: Owner = Owner.UNKNOWN
    resource_owner: Owner = Owner.UNKNOWN
    save_state: SaveState = SaveState.NONE
    exit_state: ExitState = ExitState.NOT_REPORTED
    reclaim_confirmed: bool = False
    release_failed: bool = False
    release_error: str = ""
    ownership_evidence_at: float | None = None
    save_evidence_at: float | None = None
    exit_evidence_at: float | None = None
    reclaim_evidence_at: float | None = None
    release_failed_at: float | None = None
    sampling_note: str = ""
    auto_checks_left: int = 0
    auto_time_left: float = 0.0
    next_check_at: float | None = None
    active_request: CheckRequest | None = None
    ready_available: bool = False
    manual_offered: bool = False
    manual_used: bool = False
    started_once: bool = False
    closed: bool = False
    cancelled: bool = False
    wait_started_at: float = 0.0
    last_active_at: float = 0.0
    request_seq: int = 0
    ignored: list[str] = field(default_factory=list)
    history: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.round_id is None or int(self.round_id) <= 0:
            self.round_id = next(_ROUNDS)
        else:
            self.round_id = int(self.round_id)

    # ---------------------------------------------------------------- 基本信息
    @property
    def token(self) -> EventToken:
        return EventToken(self.task_id, int(self.round_id), self.resource_id)

    @property
    def checks_left(self) -> int:
        return max(0, int(self.auto_checks_left))

    @property
    def time_left(self) -> float:
        return max(0.0, float(self.auto_time_left))

    @property
    def view_available(self) -> bool:
        return bool(self.existing_result_readable
                    or self.save_state is SaveState.CONFIRMED_READABLE)

    @property
    def view_text(self) -> str:
        if self.view_available:
            return "查看已保存结果"
        if self.save_state is SaveState.CONFIRMED_UNREADABLE:
            return "已保存但暂不可读"
        return "尚无已保存结果"

    @property
    def saved(self) -> bool:
        """兼容旧测试/交接的只读属性：已有可查看结果。"""
        return self.view_available

    def resource_ready(self) -> bool:
        """条件是否已由有效检查确认且尚未启动。"""
        return bool(self.ready_available and not self.started_once
                    and not self.closed and not self.cancelled)

    def next_check_in(self, now: float | None = None) -> float | None:
        if self.next_check_at is None or self.action is not WaitAction.WAIT:
            return None
        return max(0.0, float(self.next_check_at) - self._now(now))

    def _now(self, now: float | None = None) -> float:
        return float(self.clock() if now is None else now)

    def _ignore(self, event: str, reason: str) -> None:
        self.ignored.append(f"{event}：{reason}")

    def _note(self, text: str) -> None:
        self.history.append(text)

    # ---------------------------------------------------------------- 等待
    def begin_wait(self, reason: str, *, owner: Owner = Owner.UNKNOWN,
                   now: float | None = None) -> None:
        if self.started_once or self.action is not WaitAction.IDLE \
                or self.status is not ResourceStatus.UNKNOWN:
            raise ValueError("该模拟任务已经开始等待或启动过")
        now = self._now(now)
        self.reason = str(reason)
        self.wait_owner = owner
        self.wait_started_at = now
        self.last_active_at = now
        self.auto_checks_left = max(0, int(self.policy.max_checks))
        self.auto_time_left = max(0.0, float(self.policy.max_auto_seconds))
        self.next_check_at = None
        if self.auto_checks_left and self.auto_time_left > _EPS:
            self.next_check_at = now + min(float(self.policy.interval_seconds),
                                          self.auto_time_left)
        self.action = WaitAction.WAIT
        self.status = ResourceStatus.WAITING
        self.ready_available = False
        self._note(f"等待：{self.reason}")
        if self.next_check_at is None:
            self._enter_limit()

    def _advance_budget(self, now: float) -> None:
        if self.action not in (WaitAction.WAIT, WaitAction.CHECKING):
            return
        elapsed = max(0.0, now - self.last_active_at)
        if elapsed:
            self.auto_time_left = max(0.0, self.auto_time_left - elapsed)
            self.last_active_at = now

    def _enter_limit(self) -> None:
        self.auto_checks_left = 0
        self.auto_time_left = 0.0
        self.action = WaitAction.LIMIT
        self.status = ResourceStatus.WAITING
        self.ready_available = False
        self.active_request = None
        self.next_check_at = None
        self.manual_offered = not self.manual_used
        self._note("停止自动检查：可手动检查一次" if self.manual_offered
                   else "停止自动检查：本次手动检查未通过")

    def _issue_check(self, kind: str, now: float) -> CheckRequest:
        self.request_seq += 1
        request = CheckRequest(
            token=self.token, request_id=self.request_seq, kind=kind,
            issued_at=now,
            timeout_at=now + max(0.0, float(self.policy.check_timeout_seconds)),
        )
        self.active_request = request
        self.ready_available = False
        self.action = WaitAction.CHECKING
        if kind == "auto":
            self.auto_checks_left = max(0, self.auto_checks_left - 1)
            if self.auto_checks_left > 0 and self.auto_time_left > _EPS:
                self.next_check_at = now + min(float(self.policy.interval_seconds),
                                               self.auto_time_left)
            else:
                self.next_check_at = None
        else:
            self.next_check_at = None
        label = "自动" if kind == "auto" else "手动"
        self._note(f"发出{label}检查 #{request.request_id}（自动剩余 {self.auto_checks_left} 次）")
        return request

    def _expire_active(self, now: float) -> None:
        request = self.active_request
        if request is None:
            return
        self.active_request = None
        self._ignore("检查结果", f"请求 #{request.request_id} 已超时")
        if request.kind == "manual":
            self.manual_offered = False
            self._note(f"手动检查 #{request.request_id} 超时")
            self._enter_limit()
            self.manual_offered = False
            self.manual_used = True
            return
        self._note(f"检查 #{request.request_id} 超时")
        if self.auto_checks_left > 0 and self.auto_time_left > _EPS:
            self.action = WaitAction.WAIT
            self.next_check_at = now + min(float(self.policy.interval_seconds),
                                           self.auto_time_left)
        else:
            self._enter_limit()

    def poll(self, now: float | None = None) -> CheckRequest | None:
        """推进模拟时钟并返回新发出的检查请求；同一时刻最多一个。"""
        now = self._now(now)
        if self.closed or self.cancelled or self.started_once or self.release_failed:
            return None
        if self.action in (WaitAction.IDLE, WaitAction.READY, WaitAction.PAUSED,
                           WaitAction.LIMIT, WaitAction.CANCELLED, WaitAction.CLOSED):
            return None
        if self.active_request is not None:
            self._advance_budget(now)
            if now > self.active_request.timeout_at + _EPS:
                self._expire_active(now)
            return None
        if self.action is WaitAction.CHECKING:
            self.action = WaitAction.WAIT
        elapsed = max(0.0, now - self.last_active_at)
        due = self.next_check_at is not None and now + _EPS >= self.next_check_at
        if due and self.auto_checks_left > 0 and elapsed <= self.auto_time_left + _EPS:
            self._advance_budget(now)
            return self._issue_check("auto", now)
        self._advance_budget(now)
        if self.auto_checks_left <= 0 or self.auto_time_left <= _EPS:
            self._enter_limit()
        return None

    def accept_result(self, request: CheckRequest, available: bool, *,
                      now: float | None = None) -> bool:
        now = self._now(now)
        if self.closed or self.cancelled or self.started_once or self.release_failed:
            self._ignore("检查结果", "任务已关闭/取消/启动或释放失败")
            return False
        if request.token != self.token:
            self._ignore("检查结果", f"请求 #{request.request_id} 任务/轮次/资源不匹配")
            return False
        if self.active_request is None or request != self.active_request:
            self._ignore("检查结果", f"请求 #{request.request_id} 不是当前有效检查")
            return False
        self._advance_budget(now)
        if now > request.timeout_at + _EPS:
            self._expire_active(now)
            return False
        self.active_request = None
        self.ready_available = bool(available)
        if available:
            self.action = WaitAction.READY
            self.next_check_at = None
            self._note(f"检查 #{request.request_id} 返回可用")
            return True
        if request.kind == "manual":
            self.manual_offered = False
            self._note(f"手动检查 #{request.request_id} 仍不可用")
            self._enter_limit()
            self.manual_offered = False
            return True
        if self.auto_checks_left > 0 and self.auto_time_left > _EPS:
            self.action = WaitAction.WAIT
            self.next_check_at = now + min(float(self.policy.interval_seconds),
                                           self.auto_time_left)
            self._note(f"检查 #{request.request_id} 仍不可用，继续等待")
        else:
            self._note(f"检查 #{request.request_id} 仍不可用，自动检查到限")
            self._enter_limit()
        return True

    def pause(self, now: float | None = None) -> bool:
        """稍后继续：停止自动检查并立即使在途检查失效。"""
        now = self._now(now)
        if self.closed or self.cancelled or self.started_once or self.release_failed \
                or self.action not in (WaitAction.WAIT, WaitAction.CHECKING) \
                or self.ready_available:
            self._ignore("暂停", "当前状态不能暂停")
            return False
        self._advance_budget(now)
        if self.active_request is not None:
            old = self.active_request
            self.active_request = None
            self._ignore("检查结果", f"暂停使请求 #{old.request_id} 失效")
            self._note(f"暂停：在途检查 #{old.request_id} 失效")
        self.action = WaitAction.PAUSED
        self.next_check_at = None
        self._note("暂停：手动继续后再检查")
        return True

    def resume(self, now: float | None = None) -> bool:
        """手动继续：剩余次数和时间不重置；到限则只提供手动单次检查。"""
        now = self._now(now)
        if self.closed or self.cancelled or self.started_once or self.release_failed:
            self._ignore("继续", "任务已取消/关闭/启动或释放失败")
            return False
        if self.action is not WaitAction.PAUSED:
            self._ignore("继续", "当前没有暂停的检查")
            return False
        if self.auto_checks_left <= 0 or self.auto_time_left <= _EPS:
            self._enter_limit()
            self._note("继续：剩余次数或时间已用完，停止自动检查")
            return True
        self.action = WaitAction.WAIT
        self.last_active_at = now
        self.next_check_at = now + min(float(self.policy.interval_seconds),
                                       self.auto_time_left)
        self._note("继续：恢复自动检查，剩余次数与时间不重置")
        return True

    def manual_check(self, now: float | None = None) -> CheckRequest | None:
        now = self._now(now)
        if self.closed or self.cancelled or self.started_once or self.release_failed:
            self._ignore("手动检查", "任务已取消/关闭/启动或释放失败")
            return None
        if self.action is not WaitAction.LIMIT or not self.manual_offered \
                or self.manual_used or self.active_request is not None:
            self._ignore("手动检查", "当前没有可用的单次手动检查")
            return None
        self.manual_offered = False
        self.manual_used = True
        return self._issue_check("manual", now)

    def cancel_wait(self, now: float | None = None) -> bool:
        now = self._now(now)
        if self.closed or self.cancelled or self.started_once or self.release_failed:
            self._ignore("取消等待", "任务已关闭/取消/启动或释放失败")
            return False
        if self.action not in (WaitAction.WAIT, WaitAction.CHECKING,
                               WaitAction.PAUSED, WaitAction.LIMIT,
                               WaitAction.READY):
            self._ignore("取消等待", "当前没有等待可取消")
            return False
        self._advance_budget(now)
        old = self.active_request
        self.active_request = None
        if old is not None:
            self._ignore("检查结果", f"取消等待使请求 #{old.request_id} 失效")
            self._note(f"取消等待：在途检查 #{old.request_id} 失效")
        self.cancelled = True
        self.ready_available = False
        self.manual_offered = False
        self.next_check_at = None
        self.action = WaitAction.CANCELLED
        self.status = ResourceStatus.UNUSED
        self.reason = "已取消等待，不会自动开始"
        self._note("取消等待：不会自动开始")
        return True

    def close(self, now: float | None = None) -> bool:
        if self.closed:
            return False
        old = self.active_request
        self.active_request = None
        if old is not None:
            self._ignore("检查结果", f"关闭页面使请求 #{old.request_id} 失效")
        self.closed = True
        self.ready_available = False
        self.manual_offered = False
        self.next_check_at = None
        self.action = WaitAction.CLOSED
        self._note("关闭页面：迟到通知不再改变状态")
        return True

    # ---------------------------------------------------------------- 启动与证据
    def start_once(self, *, token: EventToken | None = None,
                   now: float | None = None) -> bool:
        now = self._now(now)
        if self.closed or self.cancelled or self.release_failed or self.started_once:
            self._ignore("启动", "任务已关闭/取消/启动或释放失败")
            return False
        if token is not None and token != self.token:
            self._ignore("启动", "任务/轮次/资源不匹配")
            return False
        if not self.ready_available or self.action is not WaitAction.READY:
            self._ignore("启动", "没有来自有效检查的就绪结果")
            return False
        self.started_once = True
        self.ready_available = False
        self.resource_owner = Owner.THIS_TASK
        self.ownership_evidence_at = now
        self.action = WaitAction.IDLE
        self.status = ResourceStatus.IN_USE
        self.next_check_at = None
        self._note("启动：本任务开始使用资源（只启动一次）")
        return True

    def mark_existing_result(self, readable: bool = True) -> None:
        if readable:
            self.existing_result_readable = True
        elif self.save_state is not SaveState.CONFIRMED_READABLE:
            self.existing_result_readable = False

    def _accept_task_event(self, event: str, token: EventToken | None) -> bool:
        if self.closed:
            self._ignore(event, "页面已关闭")
            return False
        if token is not None and token != self.token:
            self._ignore(event, "任务/轮次/资源不匹配")
            return False
        if not self.started_once:
            self._ignore(event, "尚无本次使用记录")
            return False
        if self.release_failed:
            self._ignore(event, "释放已失败，本轮迟到消息不覆盖")
            return False
        if self.status is ResourceStatus.RELEASED:
            self._ignore(event, "已确认释放，迟到消息不覆盖")
            return False
        return True

    def _refresh_status(self) -> None:
        if self.release_failed:
            new = ResourceStatus.RELEASE_FAILED
        elif self.started_once:
            if self.save_state is not SaveState.CONFIRMED_READABLE:
                new = ResourceStatus.IN_USE
            elif self.exit_state is ExitState.CONFIRMED:
                new = (ResourceStatus.RELEASED if self.reclaim_confirmed
                       else ResourceStatus.RECLAIM_UNVERIFIED)
            elif self.exit_state is ExitState.PENDING:
                new = ResourceStatus.RELEASING
            else:
                new = ResourceStatus.IN_USE
        else:
            return
        if new is not self.status:
            self.status = new
            self._note(f"资源状态：{new.value}")

    def record_save(self, confirmed: bool, *, readable: bool | None = None,
                    token: EventToken | None = None,
                    now: float | None = None) -> bool:
        now = self._now(now)
        if not self._accept_task_event("保存结果", token):
            return False
        if confirmed:
            if readable is None:
                readable = True
            if readable:
                self.save_state = SaveState.CONFIRMED_READABLE
                self.existing_result_readable = True
                self.save_evidence_at = now
                self._note("保存：当前步骤已保存且可读")
            else:
                self.save_state = SaveState.CONFIRMED_UNREADABLE
                self.save_evidence_at = None
                self._note("保存：当前步骤已保存但暂不可读")
        else:
            self.save_state = SaveState.UNCONFIRMED
            self.save_evidence_at = None
            self._note("保存：当前步骤保存未确认")
        self._refresh_status()
        return True

    def record_process_exit(self, confirmed: bool, *,
                            token: EventToken | None = None,
                            now: float | None = None) -> bool:
        now = self._now(now)
        if not self._accept_task_event("退出通知", token):
            return False
        confirmed = bool(confirmed)
        if self.exit_state is ExitState.CONFIRMED:
            if confirmed:
                self._ignore("退出通知", "退出已确认，忽略重复消息")
            else:
                self._ignore("退出通知", "已确认退出，不降级为退出中")
            return False
        if self.exit_state is ExitState.PENDING and not confirmed:
            self._ignore("退出通知", "仍在退出，忽略重复消息")
            return False
        self.exit_state = ExitState.CONFIRMED if confirmed else ExitState.PENDING
        self.exit_evidence_at = now if confirmed else None
        self._note("退出：已确认退出" if confirmed else "退出：仍在退出")
        self._refresh_status()
        return True

    def record_reclaim(self, confirmed: bool, *,
                       token: EventToken | None = None,
                       now: float | None = None) -> bool:
        now = self._now(now)
        if not self._accept_task_event("回收通知", token):
            return False
        confirmed = bool(confirmed)
        if self.exit_state is not ExitState.CONFIRMED:
            self._ignore("回收通知", "尚未确认退出，不能确认回收")
            return False
        if self.reclaim_confirmed and not confirmed:
            self._ignore("回收通知", "已确认回收，不降级为未知")
            return False
        self.reclaim_confirmed = confirmed
        self.reclaim_evidence_at = now if confirmed else None
        self._note("回收：已确认回收" if confirmed else "回收：证据仍不完整")
        self._refresh_status()
        return True

    def record_release_failure(self, reason: str, *,
                               token: EventToken | None = None,
                               now: float | None = None) -> bool:
        now = self._now(now)
        if not self._accept_task_event("释放失败通知", token):
            return False
        if self.save_state is not SaveState.CONFIRMED_READABLE:
            self._ignore("释放失败通知", "当前步骤保存尚未确认且可读，不能进入释放")
            return False
        self.release_failed = True
        self.release_error = str(reason)
        self.release_failed_at = now
        self._note(f"释放失败：{self.release_error}")
        self._refresh_status()
        return True

    def record_sample_failure(self, reason: str) -> None:
        """采样失败只影响读数可信度，不改变任务状态或补零。"""
        if self.closed:
            self._ignore("采样失败", "页面已关闭")
            return
        self.sampling_note = str(reason)
        self._note(f"采样失败：{self.sampling_note}")

    # ---------------------------------------------------------------- 显示
    def accept_event(self, token: EventToken | str, round_id: int | None = None,
                     request_id: int | None = None) -> bool:
        if self.closed or self.cancelled:
            return False
        if isinstance(token, EventToken):
            if token != self.token:
                return False
        else:
            if token != self.task_id:
                return False
            if round_id is not None and int(round_id) != int(self.round_id):
                return False
        if request_id is not None:
            return (self.active_request is not None
                    and self.active_request.request_id == int(request_id))
        return True

    def missing_release_evidence(self) -> list[str]:
        return [record.item for record in self.release_evidence() if not record.ready]

    def release_evidence(self) -> list[EvidenceRecord]:
        """按归属、保存、退出、回收列出证据；每项带记录时间和同一 token。"""
        owner_ready = bool(
            self.started_once and self.resource_owner is Owner.THIS_TASK
            and self.ownership_evidence_at is not None)
        save_ready = bool(
            self.save_state is SaveState.CONFIRMED_READABLE
            and self.save_evidence_at is not None)
        exit_ready = bool(
            self.exit_state is ExitState.CONFIRMED
            and self.exit_evidence_at is not None)
        reclaim_ready = bool(
            self.reclaim_confirmed and self.reclaim_evidence_at is not None)
        return [
            EvidenceRecord("本次资源归属", owner_ready,
                           self.ownership_evidence_at if owner_ready else None,
                           self.token if owner_ready else None),
            EvidenceRecord("结果保存完成且可读", save_ready,
                           self.save_evidence_at if save_ready else None,
                           self.token if save_ready else None),
            EvidenceRecord("对应进程退出确认", exit_ready,
                           self.exit_evidence_at if exit_ready else None,
                           self.token if exit_ready else None),
            EvidenceRecord("退出后资源回收确认", reclaim_ready,
                           self.reclaim_evidence_at if reclaim_ready else None,
                           self.token if reclaim_ready else None),
        ]

    def result_text(self) -> str:
        if self.save_state is SaveState.CONFIRMED_READABLE:
            return "已保存本次结果，可以查看。"
        if self.save_state is SaveState.CONFIRMED_UNREADABLE:
            if self.existing_result_readable:
                return "当前步骤已保存，暂不可读；已有可查看结果仍可查看。"
            return "当前步骤已保存，暂不可读；暂不可查看。"
        if self.save_state is SaveState.UNCONFIRMED:
            if self.existing_result_readable:
                return "当前步骤保存未确认；已有可查看结果仍可查看。"
            return "当前步骤保存未确认；暂不可查看。"
        if self.existing_result_readable:
            return "已有可查看结果。"
        return "尚无已保存结果。"

    def _owner_text(self) -> str:
        return {
            Owner.UNKNOWN: "占用方未知",
            Owner.EXTERNAL: "占用方为外部程序",
            Owner.THIS_TASK: "占用方为本任务",
            Owner.MIXED: "占用方为外部与本任务",
        }[self.wait_owner]

    def _state_text(self) -> str:
        if self.action is WaitAction.WAIT:
            return f"正在等待{self.resource_name}，{self._owner_text()}。已选配置保持不变。"
        if self.action is WaitAction.CHECKING:
            return (f"正在等待{self.resource_name}，{self._owner_text()}；"
                    "正在检查资源条件。已选配置保持不变。")
        if self.action is WaitAction.READY:
            return "资源条件已满足，准备启动。已选配置保持不变。"
        if self.action is WaitAction.PAUSED:
            return (f"已暂停检查，手动继续后再检查。正在等待{self.resource_name}，"
                    f"{self._owner_text()}。已选配置保持不变。")
        if self.action is WaitAction.LIMIT:
            if self.manual_offered:
                return (f"已停止自动检查，可手动检查一次。正在等待{self.resource_name}，"
                        f"{self._owner_text()}。已选配置保持不变。")
            return "已停止自动检查，本次手动检查未通过。已选配置保持不变。"
        if self.action is WaitAction.CANCELLED:
            return "已取消等待，不会自动开始。已选配置保持不变。"
        if self.action is WaitAction.CLOSED:
            return "页面已关闭；迟到通知不再改变本任务状态。"
        if self.status is ResourceStatus.IN_USE:
            text = "本任务正在使用资源。"
            if self.save_state is SaveState.UNCONFIRMED:
                text += "当前步骤保存未确认，暂不释放。"
            elif self.save_state is SaveState.CONFIRMED_UNREADABLE:
                text += "当前步骤已保存但暂不可读，暂不释放。"
            return text
        if self.status is ResourceStatus.RELEASING:
            return "已确认保存，正在等待本任务退出和回收。"
        if self.status is ResourceStatus.RECLAIM_UNVERIFIED:
            missing = "、".join(self.missing_release_evidence())
            return f"退出已确认，回收证据不完整，不能显示已释放（缺：{missing}）。"
        if self.status is ResourceStatus.RELEASED:
            return "本任务占用的资源已释放，其他程序仍可能占用显存。"
        if self.status is ResourceStatus.RELEASE_FAILED:
            return (f"释放失败：{self.release_error}；保留已完成结果，不自动重试。")
        if self.status is ResourceStatus.UNUSED:
            return "本任务尚未使用资源。"
        return "资源状态未知（缺采样或归属证据）。"

    @property
    def state_text(self) -> str:
        return self._state_text()

    def summary(self) -> str:
        return f"{self._state_text()} {self.result_text()}"

    def actions(self) -> tuple[str, ...]:
        actions = []
        if self.action in (WaitAction.WAIT, WaitAction.CHECKING) and not self.closed:
            actions.append("暂停检查")
        elif self.action is WaitAction.PAUSED:
            actions.append("继续检查")
        elif self.action is WaitAction.LIMIT and self.manual_offered \
                and not self.manual_used and self.active_request is None:
            actions.append("立即检查一次")
        if self.action in (WaitAction.WAIT, WaitAction.CHECKING, WaitAction.PAUSED,
                           WaitAction.LIMIT, WaitAction.READY) \
                and not self.started_once and not self.cancelled:
            actions.append("取消等待")
        if self.view_available:
            actions.append("查看已保存结果")
        return tuple(actions)
