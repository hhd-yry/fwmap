"""R14-M3 项目记录窗口：按输入聚合运行、最后阶段、材料、未完成项与下一步。

只读扫描；查看记录/恢复未完成/另开一次三项操作分开。恢复走现有“继续主机分析”
新归档路径，旧记录不改；导入外部材料仍走现有校验。
"""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from desk.reportreader import ReportReader
from desk.projectrecord import (
    ACTION_LABELS, ProjectRecord, RunRecord, read_run_record,
    PROJECT_LIMIT, report_snapshot, scan_project_window,
)

INK = "#162b40"
MUTED = "#52687b"
TEAL = "#09695e"
LIGHT = "#f0f4f7"
PAPER = "#ffffff"
LINE = "#d8e2e8"


class ProjectPanel(tk.Toplevel):
    def __init__(self, app, roots) -> None:
        super().__init__(app)
        self.app = app
        self.roots = list(roots)
        self.projects: list[ProjectRecord] = []
        self.project_by_iid: dict[str, ProjectRecord] = {}
        self.run_by_iid: dict[str, RunRecord] = {}
        self.title("项目记录（只读）")
        self.configure(bg=LIGHT)
        self.scale = max(1.0, self.winfo_fpixels("1i") / 96.0)
        width = min(round(1120 * self.scale), self.winfo_screenwidth() - 40)
        height = min(round(780 * self.scale), self.winfo_screenheight() - 80)
        self.geometry(f"{width}x{height}")
        self.minsize(min(width, 900), min(height, 620))
        self.ui = "Microsoft YaHei UI" if app.tk.call("tk", "windowingsystem") == "win32" else "sans-serif"
        self.buttons: dict[str, ttk.Button] = {}
        self.vars: dict[str, tk.StringVar] = {}
        self._shown_project_key = ""
        # 只在第一次列出项目时默认选首行，列表暂时为空也不重置该选择历史。
        self._last_project_key = None
        self._report_reader = ReportReader(self)
        self._displayed_run = None
        self._report_snapshot = None
        self._build()
        self.refresh()

    def _card(self, parent):
        return tk.Frame(parent, bg=PAPER, highlightbackground=LINE,
                        highlightthickness=1, padx=12, pady=10)

    def _label(self, parent, text="", *, size=9, weight="normal", color=MUTED,
               variable=None, wrap=False, width=None):
        options = dict(bg=PAPER, fg=color, font=(self.ui, size, weight),
                       anchor="w", justify="left")
        if variable is not None:
            options["textvariable"] = variable
        if wrap:
            options["wraplength"] = max(420, self.winfo_width() - 500)
        if width:
            options["width"] = width
        return tk.Label(parent, text=text, **options)

    def _build(self) -> None:
        header = tk.Frame(self, bg=LIGHT)
        header.pack(fill="x", padx=16, pady=(12, 4))
        tk.Label(header, text="项目记录（只读）", bg=LIGHT, fg=INK,
                 font=(self.ui, 14, "bold")).pack(side="left")
        tk.Label(header, text="同项目多次运行分开保留；查看/恢复/另开一次互不覆盖",
                 bg=LIGHT, fg=MUTED, font=(self.ui, 9)).pack(side="left", padx=(10, 0))
        ttk.Button(header, text="刷新", command=self.refresh).pack(side="right")
        self.vars["scope"] = tk.StringVar(self)
        tk.Label(self, textvariable=self.vars["scope"], bg=LIGHT, fg=MUTED,
                 font=(self.ui, 9), justify="left").pack(anchor="w", padx=20)

        body = tk.Frame(self, bg=LIGHT)
        body.pack(fill="both", expand=True, padx=16, pady=(6, 8))

        left = self._card(body)
        left.pack(side="left", fill="y", padx=(0, 10))
        tk.Label(left, text="项目", bg=PAPER, fg=INK,
                 font=(self.ui, 11, "bold")).pack(anchor="w")
        self.project_tree = ttk.Treeview(
            left, columns=("project", "status", "runs"), show="headings", height=18)
        self.project_tree.heading("project", text="项目/输入", anchor="w")
        self.project_tree.heading("status", text="最新状态", anchor="w")
        self.project_tree.heading("runs", text="次数", anchor="w")
        fit = min(self.scale, 1.35)
        self.project_tree.column("project", width=round(185 * fit), stretch=True)
        self.project_tree.column("status", width=round(85 * fit), stretch=False)
        self.project_tree.column("runs", width=round(50 * fit), stretch=False)
        self.project_tree.pack(fill="both", expand=True, pady=(5, 0))
        self.project_tree.bind("<<TreeviewSelect>>", self._project_selected)

        right = self._card(body)
        right.pack(side="left", fill="both", expand=True)
        self.vars["head"] = tk.StringVar(self, "未选择项目")
        self.vars["sub"] = tk.StringVar(self, "")
        self._label(right, variable=self.vars["head"], size=11, weight="bold",
                    color=INK, wrap=True).pack(fill="x")
        self._label(right, variable=self.vars["sub"], size=8, wrap=True).pack(
            fill="x", pady=(2, 0))
        self.run_tree = ttk.Treeview(
            right, columns=("when", "run", "status", "report", "external"),
            show="headings", height=5)
        for col, title, width in (("when", "开始", 150), ("run", "运行号", 165),
                                  ("status", "状态", 95), ("report", "报告", 90),
                                  ("external", "外部材料", 115)):
            self.run_tree.heading(col, text=title, anchor="w")
            self.run_tree.column(col, width=round(width * fit), stretch=False)
        self.run_tree.pack(fill="x", pady=(7, 4))
        self.run_tree.bind("<<TreeviewSelect>>", self._run_selected)

        self.detail = tk.Text(right, height=15, wrap="word", bg=PAPER,
                              fg=INK, font=(self.ui, 9), relief="flat",
                              state="disabled", padx=2, pady=2)
        self.detail.pack(fill="both", expand=True)
        actions = tk.Frame(right, bg=PAPER)
        actions.pack(fill="x", pady=(7, 0))
        for key, label in (("view_record", ACTION_LABELS["view_record"]),
                           ("open_report", ACTION_LABELS["open_report"]),
                           ("recover", ACTION_LABELS["recover"]),
                           ("new_run", ACTION_LABELS["new_run"]),
                           ("import_external", ACTION_LABELS["import_external"])):
            self.buttons[key] = ttk.Button(
                actions, text=label, command=getattr(self, "_" + key))
            self.buttons[key].pack(side="left", padx=(0, 6))
        tk.Label(right, text="恢复操作会新建归档；旧记录与报告不改。错误归属/重复导入由导入层校验，"
                             "不替换当前结果。",
                 bg=PAPER, fg=MUTED, font=(self.ui, 8),
                 justify="left").pack(anchor="w", pady=(6, 0))

    # ------------------------------------------------------------------ 扫描/选择
    def refresh(self) -> None:
        old_project = self._selected_project()
        old_run = self._selected_run()
        previous_key = old_project.input_key if old_project is not None else self._last_project_key
        failed = None
        try:
            window = scan_project_window(self.roots)
            self.projects = window.projects
            shown = sum(project.run_count for project in self.projects)
            scope = f"已列出 {len(self.projects)} 个项目、{shown} 条可读记录。"
            if window.skipped:
                scope += f"复读时跳过 {window.skipped} 条。"
            if window.has_older:
                scope += f"仅取最近 {PROJECT_LIMIT} 条。更早记录请到「报告记录」→「打开已有归档…」。"
            else:
                scope += "不可读的清单不列出。"
            self.vars["scope"].set(scope)
        except Exception as exc:  # noqa: BLE001
            failed = exc
            self.vars["scope"].set("无法核对列表范围，请稍后刷新。")
            self.projects = []
        self.project_by_iid.clear()
        self.project_tree.delete(*self.project_tree.get_children())
        for index, project in enumerate(self.projects):
            iid = f"p{index}"
            self.project_by_iid[iid] = project
            self.project_tree.insert("", "end", iid=iid, values=(
                project.label, project.status_text(), project.run_count))
        if not self.projects:
            self._shown_project_key = ""
            if failed is not None:
                self.vars["head"].set("项目记录读取失败")
                self.vars["sub"].set(
                    f"{type(failed).__name__}: {failed}；未改动任何记录。")
            else:
                self.vars["head"].set("没有可读项目记录")
                self.vars["sub"].set(
                    "输出目录中未找到可读 run.json（缺失、损坏、超大、符号链接或"
                    "非归档目录不列出）；未推断、未改动任何文件。")
            self._clear_runs()
            self._set_detail("")
            self._update_buttons(None)
            return
        if previous_key is None:
            choose = self.project_tree.get_children()[0]
        else:
            choose = next((iid for iid, item in self.project_by_iid.items()
                           if item.input_key == previous_key), None)
            if choose is None:
                self._shown_project_key = ""
                self._clear_runs()
                self.vars["head"].set("请重新选择项目")
                self._invalidate_selection()
                return
        self.project_tree.selection_set(choose)
        self.project_tree.focus(choose)
        self._show_project(self.project_by_iid[choose], old_run,
                           refreshing=previous_key is not None)

    def _selected_project(self):
        if not hasattr(self, "project_tree"):
            return None
        selection = self.project_tree.selection()
        return self.project_by_iid.get(selection[0]) if selection else None

    def _selected_run(self):
        if not hasattr(self, "run_tree"):
            return None
        selection = self.run_tree.selection()
        return self.run_by_iid.get(selection[0]) if selection else None

    def _busy(self) -> bool:
        return bool(getattr(self.app, "proc", None)
                    or getattr(getattr(self.app, "workspace", None), "running", False))

    def _project_selected(self, _event=None) -> None:
        project = self._selected_project()
        # 程序化 selection_set 也会触发事件；同一项目已显示时不要重置当前运行选择。
        if project is not None and project.input_key != self._shown_project_key:
            self._show_project(project)

    def _show_project(self, project: ProjectRecord, previous: RunRecord | None = None,
                      *, refreshing: bool = False) -> None:
        self._shown_project_key = project.input_key
        self._last_project_key = project.input_key
        self.vars["head"].set(f"{project.label}　·　{project.project_id}　·　"
                              f"{project.run_count} 次运行")
        self.vars["sub"].set(project.summary())
        self.run_tree.delete(*self.run_tree.get_children())
        self.run_by_iid.clear()
        choose = ""
        for index, run in enumerate(project.runs):
            run_iid = f"r{index}"
            self.run_by_iid[run_iid] = run
            report = "可读" if run.report_readable else "未记录/不可读"
            external = {"none": "未导出", "waiting": "等待导入",
                        "received": "已收到",
                        "publish_failed": "已接收/发布失败"}.get(
                            run.external.status, "未记录")
            self.run_tree.insert("", "end", iid=run_iid, values=(
                run.started_at or "未记录", run.run_id or "未记录",
                run.status_text, report, external))
            # 目录、编号、清单摘要和可用材料均须与显示时一致。
            if run == previous:
                choose = run_iid
        if refreshing and not choose:
            self._invalidate_selection()
            return
        if not choose and project.runs:
            choose = "r0"
        if choose:
            self.run_tree.selection_set(choose)
            self.run_tree.focus(choose)
            self._show_run(self.run_by_iid[choose])
        else:
            self._set_detail("")
            self._update_buttons(None)

    def _run_selected(self, _event=None) -> None:
        run = self._selected_run()
        if run is not None:
            project = self._selected_project()
            if project is not None:
                self.vars["sub"].set(project.summary())
            self._show_run(run)
        else:
            self._set_detail("")
            self._update_buttons(None)

    def _clear_runs(self) -> None:
        self.run_tree.delete(*self.run_tree.get_children())
        self.run_by_iid.clear()

    def _set_detail(self, text: str) -> None:
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if text:
            self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def _show_run(self, run: RunRecord) -> None:
        # 只给选中的行计算摘要。程序化的重复选中事件不能重新认可已替换的正文。
        if self._displayed_run is not run:
            self._displayed_run = run
            self._report_snapshot = None

            def selected(current):
                if self._displayed_run is run and self._selected_run() is run:
                    if current and current.run_sha256 == run.run_sha256:
                        self._report_snapshot = current
                    self._update_buttons(run)

            self._report_reader.read(run.folder, run.report, selected, small=report_snapshot)
        lines = [
            f"运行号：{run.run_id or '未记录'}　状态：{run.status_text}　类型：{run.kind}",
            f"记录目录：{run.folder.name}",
            f"开始：{run.started_at or '未记录'}　结束：{run.finished_at or '未记录'}",
            f"输入：{run.input_label}（{'仍可用' if run.input_available else '已移动/不可用'}）",
            "",
            f"阶段：{run.stage_text()}",
            f"最后确认完成：{run.last_stage or '未记录'}",
            f"已保存材料：{run.material_text()}",
            f"未完成项：{'、'.join(run.unfinished) if run.unfinished else '无记录'}",
            f"外部材料：{run.external.status_text}",
        ]
        for note in run.notes:
            lines.append(f"说明：{note}")
        lines.extend(["", f"可选下一步：{run.next_action_text()}"])
        self._set_detail("\n".join(lines))
        self._update_buttons(run)

    def _update_buttons(self, run: RunRecord | None) -> None:
        if run is None:
            self._report_reader.cancel()
            self._displayed_run = None
            self._report_snapshot = None
        actions = set(run.next_actions) if run else set()
        if not self._report_snapshot or self._report_reader.pending:
            actions.discard("open_report")
        self.buttons["open_report"].configure(
            text="核对报告中…" if self._report_reader.pending else ACTION_LABELS["open_report"])
        for key, button in self.buttons.items():
            button.configure(state="normal" if key in actions else "disabled")
        import_button = self.buttons.get("import_external")
        if import_button is not None:
            label = ("重试导入…" if run is not None
                     and run.external.status == "publish_failed"
                     else "导入外部结果…")
            import_button.configure(text=label)

    # ------------------------------------------------------------------ 操作
    def _invalidate_selection(self) -> None:
        self.run_tree.selection_remove(*self.run_tree.selection())
        self.run_tree.focus("")
        self._set_detail("")
        self._update_buttons(None)
        note = "原记录已变化、不可读或不再可用。已停止操作，请重新选择。"
        self.vars["sub"].set(note)
        self.app.status.set(note)

    def _checked_run(self, action: str) -> RunRecord | None:
        selected = self._selected_run()
        project = self._selected_project()
        if selected is None:
            return None
        if (project is None or project.input_key != self._shown_project_key
                or action not in selected.next_actions
                or read_run_record(selected.folder) != selected):
            self.refresh()
            self._invalidate_selection()
            return None
        return selected

    def _activate(self, run: RunRecord, action: str) -> bool:
        if not self.app._use_archive(str(run.folder)):
            self._invalidate_selection()
            return False
        # 主窗口读取期间清单也可能被替换。只允许当前选中的原记录继续。
        return self._checked_run(action) == run

    def _view_record(self) -> None:
        if self._busy():
            self.app.status.set("任务运行中；先等结束再切换记录，原记录未改。")
            return
        run = self._checked_run("view_record")
        if run is None:
            return
        try:
            if not self._activate(run, "view_record"):
                return
            self.app.workspace.show("history")
        except Exception as exc:  # noqa: BLE001
            self.app.status.set(f"打开记录失败：{type(exc).__name__}: {exc}；未改动归档。")
            return
        self.destroy()

    def _open_report(self) -> None:
        run = self._checked_run("open_report")
        if run is None or not run.report_readable or not run.report:
            return
        if self._report_reader.pending:
            return
        original = self._report_snapshot
        if run is not self._displayed_run or original is None:
            self._invalidate_selection()
            return

        def checked(current):
            if self._displayed_run is not run or self._selected_run() is not run:
                return
            if current != original:
                self._invalidate_selection()
                return
            if self._checked_run("open_report") is run:
                self._update_buttons(run)
                self.app._open_path(run.report)

        self._report_reader.read(run.folder, run.report, checked, small=report_snapshot)
        if self._report_reader.pending:
            self._update_buttons(run)

    def _recover(self) -> None:
        if self._busy():
            self.app.status.set("任务运行中；先等结束再恢复，原记录未改。")
            return
        run = self._checked_run("recover")
        if run is None or not run.recovery_candidates:
            return
        try:
            if not self._activate(run, "recover"):
                return
            self.destroy()
            self.app._recover()
        except Exception as exc:  # noqa: BLE001
            self.app.status.set(f"恢复入口打开失败：{type(exc).__name__}: {exc}；原记录未改。")

    def _new_run(self) -> None:
        if self._busy():
            self.app.status.set("任务运行中；先等结束再另开任务，原记录未改。")
            return
        run = self._checked_run("new_run")
        if run is None or not run.input_available:
            return
        self.app.target.set(run.input)
        self.app.workspace.show("new")
        self.app.status.set(f"已填入项目输入：{run.input_label}；未自动开始。")
        self.destroy()

    def _import_external(self) -> None:
        if self._busy():
            self.app.status.set("任务运行中；先等结束再导入，原记录未改。")
            return
        run = self._checked_run("import_external")
        if run is None or run.external.status not in ("waiting", "publish_failed"):
            return
        try:
            if not self._activate(run, "import_external"):
                return
            self.app._import_observation()
        except Exception as exc:  # noqa: BLE001
            self.app.status.set(f"打开导入入口失败：{type(exc).__name__}: {exc}；原记录未改。")
            return
