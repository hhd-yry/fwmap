"""M2 资源状态与等待的模拟层。

只定义 R14-M2 的状态、读数格式化和 S1–S3 所需的转换规则：
- 不读取真实系统内存或显存，不启动/终止进程，不加载模型；
- 真实采样、归属确认和进程控制待评审通过后接入；
- 未知值不显示为 0，证据不完整不显示“已释放”，等待不会无限重试。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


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


class WaitDecision(str, Enum):
    IDLE = "空闲"
    CHECK = "检查"
    STOP = "停止自动检查"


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
    stale: bool = False
    note: str = ""

    def describe(self, label: str) -> str:
        if self.value is None:
            text = f"{label}：未知"
            if self.stale and self.sampled_at:
                text += f"（上次采样 {self.sampled_at}）"
            elif self.note:
                text += f"（{self.note}）"
            return text
        bits = []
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


@dataclass
class ResourceSession:
    """一个任务视图的合成状态机。

    只处理 M2 评审稿中的状态与操作；真实采样、进程退出和资源回收结果
    由调用方以事件注入。`task_id` 用于拒绝旧任务的迟到消息。
    """

    task_id: str
    model_label: str = ""
    status: ResourceStatus = ResourceStatus.UNKNOWN
    reason: str = ""
    owner: Owner = Owner.UNKNOWN
    saved: bool = False
    save_confirmed: bool = False
    process_exit_confirmed: bool = False
    reclaim_confirmed: bool = False
    release_error: str = ""
    release_blocked: str = ""
    sampling_note: str = ""
    next_check: str = ""
    waiting_note: str = ""
    max_checks: int = 5
    checks: int = 0
    auto_retry: bool = True
    cancelled: bool = False
    started_once: bool = False
    history: list[str] = field(default_factory=list)

    def _move(self, status: ResourceStatus, reason: str = "") -> None:
        self.status = status
        if reason:
            self.reason = reason
        self.history.append(f"{status.value}：{reason or '—'}")

    def begin_wait(self, reason: str, *, owner: Owner = Owner.UNKNOWN,
                   next_check: str = "") -> None:
        """进入等待；同一任务只能等待一次，且必须在首次启动之前。"""
        if self.started_once or self.status is ResourceStatus.WAITING:
            raise ValueError("任务已经在等待或启动过，不能重复进入等待")
        self.owner = owner
        self.next_check = next_check
        self.waiting_note = ""
        self.checks = 0
        self.auto_retry = True
        self.cancelled = False
        self._move(ResourceStatus.WAITING, reason)

    def wait_next(self) -> WaitDecision:
        """用户点“继续等待”：不重置次数，到上限就停止自动检查。"""
        if self.status is not ResourceStatus.WAITING or self.cancelled:
            return WaitDecision.IDLE
        if not self.auto_retry:
            return WaitDecision.IDLE
        if self.checks >= self.max_checks:
            self.auto_retry = False
            self.waiting_note = "已达到等待上限，停止自动检查"
            self._move(ResourceStatus.WAITING, self.reason)
            return WaitDecision.STOP
        return WaitDecision.CHECK

    def tick(self) -> WaitDecision:
        """一次计划中的检查；最多 max_checks 次，之后不再自动重试。"""
        if self.status is not ResourceStatus.WAITING or self.cancelled:
            return WaitDecision.IDLE
        if not self.auto_retry:
            return WaitDecision.IDLE
        self.checks += 1
        if self.checks >= self.max_checks:
            self.auto_retry = False
            self.waiting_note = "已达到等待上限，停止自动检查"
            self._move(ResourceStatus.WAITING, self.reason)
            return WaitDecision.STOP
        return WaitDecision.CHECK

    def defer(self) -> bool:
        """稍后继续：停止自动检查，保留等待与已完成结果。"""
        if self.status is not ResourceStatus.WAITING or self.cancelled:
            return False
        self.auto_retry = False
        self.waiting_note = "已暂停自动检查，需要手动继续"
        self._move(ResourceStatus.WAITING, self.reason)
        return True

    def resume(self) -> WaitDecision:
        """用户手动继续等待：重新开启检查，次数上限仍有效。"""
        if self.status is not ResourceStatus.WAITING or self.cancelled:
            return WaitDecision.IDLE
        self.checks = 0
        self.auto_retry = True
        self.waiting_note = ""
        self._move(ResourceStatus.WAITING, self.reason)
        return WaitDecision.CHECK

    def cancel_wait(self) -> bool:
        """取消等待：不启动任务；迟到的资源可用消息不得再启动。"""
        if self.started_once or self.status is not ResourceStatus.WAITING:
            return False
        self.cancelled = True
        self.auto_retry = False
        self._move(ResourceStatus.UNUSED, "等待已取消，未使用资源；保留已有结果")
        return True

    def resource_ready(self) -> bool:
        """只表示条件满足；真正启动必须再调用 start_once。"""
        return (self.status is ResourceStatus.WAITING
                and not self.cancelled and not self.started_once)

    def start_once(self) -> bool:
        """条件满足后最多启动一次；重复事件返回 False。"""
        if not self.resource_ready():
            return False
        self.started_once = True
        self.owner = Owner.THIS_TASK
        self.auto_retry = False
        self._move(ResourceStatus.IN_USE, "已确认本任务开始使用资源")
        return True

    def record_save(self, confirmed: bool) -> None:
        self.saved = bool(confirmed)
        self.save_confirmed = bool(confirmed)
        if not confirmed:
            self.release_blocked = "结果保存未确认，暂不释放"
            self._move(self.status if self.status is not ResourceStatus.UNKNOWN
                       else ResourceStatus.IN_USE,
                       self.release_blocked)
        else:
            self.release_blocked = ""

    def record_process_exit(self, confirmed: bool) -> None:
        self.process_exit_confirmed = bool(confirmed)
        if not self.save_confirmed:
            self.release_blocked = self.release_blocked or "结果保存未确认，暂不释放"
            self._move(ResourceStatus.IN_USE, "结果保存未确认，暂不释放")
            return
        if not confirmed:
            self._move(ResourceStatus.RELEASING, "等待本任务独占资源退出")
            return
        if self.reclaim_confirmed:
            self._move(ResourceStatus.RELEASED, "已确认退出并回收")
        else:
            self._move(ResourceStatus.RECLAIM_UNVERIFIED,
                       "退出已确认，但回收数据仍不完整")

    def record_reclaim(self, confirmed: bool) -> bool:
        """退出和保存都确认后才允许进入已释放。"""
        if not (self.save_confirmed and self.process_exit_confirmed):
            return False
        self.reclaim_confirmed = bool(confirmed)
        self._move(ResourceStatus.RELEASED if confirmed
                   else ResourceStatus.RECLAIM_UNVERIFIED,
                   "已确认退出并回收" if confirmed
                   else "退出已确认，但回收数据仍不完整")
        return True

    def record_release_failure(self, reason: str) -> None:
        self.release_error = str(reason)
        self.auto_retry = False
        self._move(ResourceStatus.RELEASE_FAILED, str(reason) or "释放失败")

    def record_sample_failure(self, reason: str) -> None:
        """采样失败只影响数值可信度，不把资源状态推成已释放或零。"""
        self.sampling_note = str(reason)

    def accept_event(self, task_id: str) -> bool:
        """旧任务的迟到消息只能被拒绝，不能改写当前任务。"""
        return task_id == self.task_id

    def actions(self) -> tuple[str, ...]:
        actions = []
        if self.status is ResourceStatus.WAITING and not self.cancelled:
            actions.extend(("继续等待", "稍后继续", "取消等待"))
        if self.saved:
            actions.append("查看已保存结果")
        return tuple(actions)

    def summary(self) -> str:
        if self.status is ResourceStatus.WAITING:
            saved = "已保存本次结果，可以查看。" if self.saved else "本次结果尚未保存。"
            owner = {
                Owner.UNKNOWN: "当前占用方未知",
                Owner.EXTERNAL: "当前由外部程序占用",
                Owner.THIS_TASK: "当前占用方为本任务",
                Owner.MIXED: "外部与本任务同时占用",
            }[self.owner]
            step = self.reason or "正在等待所需资源"
            extra = ""
            if not self.auto_retry:
                extra = (self.waiting_note or "自动检查已暂停") + "。"
            elif self.next_check:
                extra = f"下次检查：{self.next_check}。"
            return (f"{saved}下一步{step}，{owner}。{extra}"
                    "仍使用你选择的配置，模型尚未加载。")
        if self.status is ResourceStatus.IN_USE:
            text = "本任务正在使用资源。"
            if self.release_blocked:
                text += self.release_blocked + "。"
            if self.saved:
                text += "已保存本次结果。"
            return text
        if self.status is ResourceStatus.RELEASING:
            return "已保存本次结果。正在等待本任务独占资源退出和回收。"
        if self.status is ResourceStatus.RECLAIM_UNVERIFIED:
            return "已保存本次结果。退出或回收证据不完整，不能显示已释放；缺哪项见日志。"
        if self.status is ResourceStatus.RELEASED:
            return ("已保存本次结果。本任务已退出并确认回收；"
                    "系统中仍可能有其他占用。")
        if self.status is ResourceStatus.RELEASE_FAILED:
            return (f"已保存本次结果。释放失败：{self.release_error}；"
                    "可查看结果后按提示处理。")
        if self.status is ResourceStatus.UNUSED:
            if self.reason:
                return self.reason if self.reason.endswith(("。", "！", "？")) \
                    else self.reason + "。"
            return "本任务尚未使用资源。" + ("已保留已有结果。" if self.saved else "")
        return "资源状态未知（缺采样或归属证据）。"
