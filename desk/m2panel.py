"""R14-M2 第四批：简洁版“资源状态与等待（试用）”窗口。

显示实机只读读数、试用等待控制与真实任务释放证据；关闭窗口不取消等待。
所有动作委托给 SimpleApp 的 `_m2_*` 方法，保持单一状态源。
"""
from __future__ import annotations

import math
import tkinter as tk
from tkinter import ttk

from desk import resourcestate as rs
from desk.m2flow import M2FlowController

INK = "#162b40"
MUTED = "#52687b"
TEAL = "#09695e"
LIGHT = "#f0f4f7"
PAPER = "#ffffff"
LINE = "#d8e2e8"
RED = "#ac3529"


class M2Panel(tk.Toplevel):
    def __init__(self, app) -> None:
        super().__init__(app)
        self.app = app
        self.controller: M2FlowController = app.m2
        self.title("资源状态与等待（试用）· 实机只读")
        self.configure(bg=LIGHT)
        scale = max(1.0, self.winfo_fpixels("1i") / 96.0)
        width = min(round(930 * scale), self.winfo_screenwidth() - 40)
        height = min(round(800 * scale), self.winfo_screenheight() - 80)
        self.geometry(f"{width}x{height}")
        self.minsize(min(width, 760), min(height, 580))
        self._wrap = max(460, int(width - 100))
        self.ui = "Microsoft YaHei UI" if app.tk.call("tk", "windowingsystem") == "win32" else "sans-serif"
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.buttons: dict[str, ttk.Button] = {}
        self.vars: dict[str, tk.StringVar] = {}
        self._build()
        self.refresh()

    # ------------------------------------------------------------------ 构建
    def _label(self, parent, text="", *, size=9, weight="normal", color=MUTED,
               wrap=False, variable=None):
        options = dict(bg=PAPER, fg=color, font=(self.ui, size, weight),
                       anchor="w", justify="left")
        if variable is not None:
            options["textvariable"] = variable
        if wrap:
            options["wraplength"] = self._wrap
        return tk.Label(parent, text=text, **options)

    def _card(self, parent, title: str):
        card = tk.Frame(parent, bg=PAPER, highlightbackground=LINE,
                        highlightthickness=1, padx=16, pady=12)
        card.pack(fill="x", padx=18, pady=(10, 0))
        bar = tk.Frame(card, bg=PAPER)
        bar.pack(fill="x")
        tk.Label(bar, text=title, bg=PAPER, fg=INK,
                 font=(self.ui, 11, "bold"), anchor="w").pack(side="left")
        body = tk.Frame(card, bg=PAPER)
        body.pack(fill="x", pady=(7, 0))
        return card, body, bar

    def _button(self, parent, key: str, text: str, command, *, primary=False):
        if primary:
            button = tk.Button(
                parent, text=text, command=command, font=(self.ui, 9, "bold"),
                fg=PAPER, bg=TEAL, activebackground="#075249",
                activeforeground=PAPER, disabledforeground="#c7dedb",
                padx=13, pady=4, bd=0, cursor="hand2")
        else:
            button = ttk.Button(parent, text=text, command=command)
        self.buttons[key] = button
        return button

    def _build(self) -> None:
        header = tk.Frame(self, bg=LIGHT)
        header.pack(fill="x", padx=18, pady=(14, 2))
        tk.Label(header, text="资源状态与等待（试用）", bg=LIGHT, fg=INK,
                 font=(self.ui, 14, "bold")).pack(side="left")
        tk.Label(header, text="实机只读 · 试用", bg="#e7f5f2", fg=TEAL,
                 font=(self.ui, 9, "bold"), padx=8, pady=2).pack(side="left", padx=(10, 0))
        self._button(header, "hide", "隐藏面板", self.close).pack(side="right")
        self.vars["hide_note"] = tk.StringVar(self, "")
        tk.Label(header, textvariable=self.vars["hide_note"], bg=LIGHT, fg=MUTED,
                 font=(self.ui, 9)).pack(side="right", padx=8)

        # 1) 实机读数
        _, body, bar = self._card(self, "实机读数（整机，只读）")
        self._button(bar, "refresh", "刷新读数（只读）",
                     self.app._m2_refresh_sample).pack(side="right")
        self.vars["reading"] = tk.StringVar(self, "实机读数：未采样")
        self.vars["eval"] = tk.StringVar(self, "试用门槛：尚无读数。")
        self.vars["source"] = tk.StringVar(self, "")
        self._label(body, variable=self.vars["reading"], color=INK, wrap=True).pack(fill="x")
        self._label(body, variable=self.vars["eval"], color=TEAL, wrap=True).pack(
            fill="x", pady=(5, 0))
        self._label(body, variable=self.vars["source"], size=8, wrap=True).pack(
            fill="x", pady=(4, 0))
        self._label(
            body, text="来源：GlobalMemoryStatusEx / nvidia-smi / Windows GPU Adapter Memory；"
                       "三项分列不相加；归属未知；未知不补 0；刷新只更新读数，不作为等待检查结果。",
            size=8, wrap=True).pack(fill="x", pady=(3, 0))

        # 2) 试用等待
        _, body, _ = self._card(self, "等待检查（试用，默认关闭）")
        self.enable_check = ttk.Checkbutton(
            body, text="资源不足时先等待（试用；不改变默认手动路径）",
            variable=self.app.m2_enabled, style="Paper.TCheckbutton",
            command=self.app._m2_toggle)
        self.enable_check.pack(anchor="w")
        need_row = tk.Frame(body, bg=PAPER)
        need_row.pack(fill="x", pady=(6, 0))
        self._label(need_row, "显存门槛（试用）", color=INK).pack(side="left")
        self.vars["need"] = tk.StringVar(self, f"{self.app.m2.need_vram_gb:.1f}")
        self.need_spin = ttk.Spinbox(
            need_row, from_=0.0, to=16.0, increment=0.5, width=6,
            textvariable=self.vars["need"], command=self._apply_need)
        self.need_spin.pack(side="left", padx=(8, 4))
        self.need_spin.bind("<Return>", lambda _event: self._apply_need())
        self.need_spin.bind("<FocusOut>", lambda _event: self._apply_need())
        self._label(need_row, "GB", color=MUTED).pack(side="left")
        self._button(need_row, "recalc_need", "按模型重算",
                     self.app._m2_recalc_need).pack(side="left", padx=(10, 0))
        self.vars["need_source"] = tk.StringVar(self, "")
        self._label(body, variable=self.vars["need_source"], size=8, wrap=True).pack(
            fill="x", pady=(3, 0))
        self._label(
            body, text="试用参数：5 秒/次，最多 12 次或累计 60 秒，单次检查超时 10 秒；"
                       "暂停冻结；到限后只可手动检查一次；满足后最多自动启动一次。"
                       "手动门槛可填 0 到 16 GB，最多一位小数。自动估算可超过 16 GB，未经标定。系统可用内存只供查看。",
            size=8, wrap=True).pack(fill="x", pady=(3, 0))

        self.vars["wait_state"] = tk.StringVar(self, "")
        self.vars["progress"] = tk.StringVar(self, "")
        self.vars["pending"] = tk.StringVar(self, "")
        self._label(body, variable=self.vars["wait_state"], color=INK, wrap=True).pack(
            fill="x", pady=(7, 0))
        self._label(body, variable=self.vars["progress"], color=TEAL, wrap=True).pack(
            fill="x", pady=(3, 0))
        self._label(body, variable=self.vars["pending"], size=8, wrap=True).pack(
            fill="x", pady=(2, 0))

        row1 = tk.Frame(body, bg=PAPER)
        row1.pack(fill="x", pady=(8, 0))
        self._button(row1, "drill", "演练等待（不启动任务）",
                     self.app._m2_drill).pack(side="left")
        self._button(row1, "pause", "暂停检查", self.app._m2_pause).pack(
            side="left", padx=(6, 0))
        self._button(row1, "resume", "继续检查", self.app._m2_resume).pack(
            side="left", padx=(6, 0))
        self._button(row1, "manual", "立即检查一次", self.app._m2_manual_check).pack(
            side="left", padx=(6, 0))
        row2 = tk.Frame(body, bg=PAPER)
        row2.pack(fill="x", pady=(6, 0))
        self._button(row2, "cancel", "取消等待", self.app._m2_cancel_wait).pack(side="left")
        self._button(row2, "direct", "直接开始任务", self.app._m2_direct_start,
                     primary=True).pack(side="left", padx=(6, 0))
        self._button(row2, "view", "查看已保存结果（只读）",
                     self.app._m2_open_result).pack(side="left", padx=(6, 0))

        # 3) 真实任务释放证据
        _, body, _ = self._card(self, "本次本地模型任务的释放证据（实机）")
        self.vars["release_status"] = tk.StringVar(self, "")
        self.vars["release_state"] = tk.StringVar(self, "")
        self.vars["release_evidence"] = tk.StringVar(self, "")
        self.vars["release_result"] = tk.StringVar(self, "")
        self._label(body, variable=self.vars["release_status"], color=INK,
                    weight="bold", wrap=True).pack(fill="x")
        self._label(body, variable=self.vars["release_state"], color=INK, wrap=True).pack(
            fill="x", pady=(3, 0))
        self._label(body, variable=self.vars["release_evidence"], color=TEAL,
                    wrap=True).pack(fill="x", pady=(3, 0))
        self._label(body, variable=self.vars["release_result"], color=MUTED, wrap=True).pack(
            fill="x", pady=(2, 0))
        self._label(
            body, text="只对能证明属于本任务的资源判断回收。当前 Windows 进程级专用显存"
                       "计数与整机不一致，归属/回收不注入证据，因此真实任务退出后显示"
                       "“回收未核实”，不显示“已释放”；不把整机显存下降、进程号消失或"
                       "等待演练当作回收证据。模拟演示（开始M2模拟演示.cmd）与本面板"
                       "实机记录分表；这里不显示模拟数据。",
            size=8, wrap=True).pack(fill="x", pady=(4, 0))

        tk.Label(self, text="实机只读 · 不加载模型/不申请或释放显存 · 归属未知 · 真实释放未核实",
                 bg=LIGHT, fg=MUTED, font=(self.ui, 8)).pack(anchor="w", padx=20, pady=(8, 10))

    # ------------------------------------------------------------------ 动作
    def _apply_need(self) -> None:
        current = f"{self.controller.need_vram_gb:.1f}"
        raw = self.vars["need"].get().strip()
        # 仅校验用户修改的值。自动估算可能高于手动上限。
        if (raw == current or self.controller.in_wait or self.app._m2_prechecking
                or self.app._m2_busy()):
            self.vars["need"].set(current)
            return
        try:
            value = float(raw)
        except ValueError:
            value = math.nan
        if not (math.isfinite(value) and 0 <= value <= 16 and value == round(value, 1)):
            self.vars["need"].set(current)
            self.app.status.set("手动显存门槛应为 0 到 16 GB，最多一位小数。已保留原值。")
            return
        if value != self.controller.need_vram_gb:
            self.app._m2_set_need(value)
        self.vars["need"].set(f"{self.controller.need_vram_gb:.1f}")

    def refresh_sample(self) -> None:
        self.app._m2_refresh_sample()

    def close(self) -> None:
        # 关闭窗口只隐藏；等待/暂停/到限状态与检查循环保持不变。
        self.app._m2_view_reader.cancel()
        self.withdraw()

    # ------------------------------------------------------------------ 刷新
    def refresh(self) -> None:
        if not self.winfo_exists():
            return
        ctrl = self.controller
        now = ctrl.last_sample
        self.vars["reading"].set(ctrl.reading_text())
        self.vars["eval"].set(ctrl.evaluation_text())
        if now is not None:
            labels = []
            for status in now.sources:
                state = "正常" if status.ok else "未知"
                if (not status.ok and status.name == "专用显存"
                        and now.snapshot.dedicated_vram.value is not None):
                    # 与门槛判定共用校验结果。保留量异常不等于空闲量不可用。
                    if ctrl.last_eval is not None and ctrl.last_eval.free_vram_bytes is not None:
                        state = "按空闲量判断，保留量不参与"
                    else:
                        state = "部分缺失，无法判断门槛"
                labels.append(status.name + state)
            sources = " · ".join(labels)
            self.vars["source"].set(
                f"采样 {now.captured_at} · {sources} · 归属未知（整机读数；耗时 "
                f"{now.duration_ms:.0f} ms）")
        elif ctrl.last_error:
            self.vars["source"].set(f"采样失败：{ctrl.last_error}；不补 0。")
        else:
            self.vars["source"].set("尚未采样；点“刷新读数（只读）”获取整机读数。")

        s = ctrl.session
        action = s.action if s is not None else None
        self.vars["wait_state"].set(ctrl.state_text())
        self.vars["progress"].set(ctrl.progress_text())
        self.vars["pending"].set(ctrl.pending_text())

        # 门槛输入：不在编辑时跟随控制器；等待中冻结门槛。
        try:
            focused = self.focus_get()
        except Exception:  # noqa: BLE001
            focused = None
        if focused is not self.need_spin:
            self.vars["need"].set(f"{ctrl.need_vram_gb:.1f}")
        self.vars["need_source"].set("估算依据：" + ctrl.need_source)

        rel = ctrl.release
        if rel is None:
            self.vars["release_status"].set("状态：尚无本次任务释放记录")
            self.vars["release_state"].set(
                "开启试用开关并用本地模型启动任务后，任务结束时会在此核对"
                "保存、退出、归属与回收证据；等待演练不计入真实任务。")
            self.vars["release_evidence"].set("释放证据：尚无")
            self.vars["release_result"].set("")
        else:
            self.vars["release_status"].set(
                f"上次任务：{rel.task_label or '未记录名称'} · 状态：{rel.status.value}"
                + (f" · PID {rel.pid}" if rel.pid else ""))
            self.vars["release_state"].set(rel.state_text())
            self.vars["release_evidence"].set(rel.evidence_text())
            self.vars["release_result"].set(rel.result_text())

        in_wait = ctrl.in_wait
        preflight = self.app._m2_prechecking
        sampling = self.app._m2_check_thread is not None
        busy = self.app._m2_busy() or preflight
        self.vars["hide_note"].set(self.app._m2_notice() or "隐藏后可从新任务页重开")
        if preflight:
            self.vars["wait_state"].set("正在预检资源，可取消。")
            self.vars["progress"].set("预检尚未结束，任务未启动。")
        if sampling:
            self.vars["source"].set("正在读取资源。上方已有读数仅供参考。")
        self.buttons["cancel"].configure(text="取消预检" if preflight else "取消等待")
        self.buttons["refresh"].configure(text="读取中…" if sampling else "刷新读数（只读）")
        checking = self.app._m2_view_reader.pending or self.app._m2_result_reader.pending
        self.buttons["view"].configure(text="核对报告中…" if checking else "查看已保存结果（只读）")
        states = {
            "drill": "normal" if (not in_wait and not busy and not ctrl.needs_timer) else "disabled",
            "pause": "normal" if action in (rs.WaitAction.WAIT, rs.WaitAction.CHECKING) else "disabled",
            "resume": "normal" if action is rs.WaitAction.PAUSED else "disabled",
            "manual": "normal" if (action is rs.WaitAction.LIMIT and s is not None
                                   and s.manual_offered and not s.manual_used
                                   and s.active_request is None and not sampling) else "disabled",
            "cancel": "normal" if (in_wait or preflight) else "disabled",
            "direct": "normal" if (in_wait and not busy and ctrl.task_mode is not None) else "disabled",
            "view": "normal" if ctrl.view_available and not checking else "disabled",
            "refresh": "disabled" if (sampling or preflight) else "normal",
            "recalc_need": "normal" if (not in_wait and not busy) else "disabled",
        }
        for key, state in states.items():
            self.buttons[key].configure(state=state)
        direct_state = states["direct"]
        self.buttons["direct"].configure(
            bg=TEAL if direct_state == "normal" else "#9cc7c1",
            activebackground="#075249" if direct_state == "normal" else "#9cc7c1")
        self.need_spin.configure(state="disabled" if (in_wait or busy) else "normal")
