"""图形界面 —— 给不想记命令的人用。

设计只有一句话：**选一个目录，按一个按钮。**

其余的事（挑哪个二进制、跑不跑 Ghidra、查不查 CVE、动不动 qemu）都由流水线
自己决定，界面上不出现。要调参的才去命令行。

两个按钮对应两种交付物：
- 「一键分析」= `auto`：解包 + 四层分析 + 逐项裁决 + 运行检查 + 一页报告（镜像与目录同一流程；`autopilot` 仍可从命令行用）；
- 「完整报告」= `triage`：四层全跑，出一份能贴进报告的 HTML。

只用标准库（tkinter），不装任何东西。子进程一律带 PYTHONUTF8=1 ——
Windows 上不带的话，子进程按 GBK 输出，中文会变成一串问号（这个坑踩过）。
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "out"

# 子进程环境：和 plugins.py 同一个教训，UTF-8 必须显式给
def child_env(model: str = "") -> dict:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    if model:
        env["FWMAP_LLM_MODEL"] = model
    return env


def build_cmd(mode: str, target: str, outdir: str, *, binary: str = "",
              port: int = 8080, llm: bool = False, limit: int | None = None,
              model: str = "", dyn: bool = False,
              host_only: bool = False) -> list[str]:
    """把界面上的几个选项翻译成一条命令。

    抽成纯函数是为了能测 —— GUI 里的东西没法断言，命令拼错了却一定会出事。
    模型走环境变量 FWMAP_LLM_MODEL（triage 和 autopilot 都认），
    autopilot 另外还有 --llm-model，两处都给上，省得某个模式漏掉。
    """
    py = sys.executable
    if mode == "vm":
        return [py, "-m", "fwmap", "auto", target, "-o", outdir, "--vm-only"]
    if mode == "doctor":
        cmd = [py, "-m", "fwmap", "doctor"]
        if llm:
            cmd.append("--agent")
        return cmd
    # 镜像与已解包目录走同一条「一键分析」：解包 + 四层分析 + 裁决 + 运行检查 + 报告。
    # （autopilot 仍可从命令行使用，但 GUI 只保留一条主线，避免两个入口讲不同的故事。）
    if os.path.isfile(target) or mode == "auto":
        cmd = [py, "-m", "fwmap", "auto", target, "-o", outdir]
        if llm:
            cmd.append("--llm")
            if model:
                cmd += ["--llm-model", model]
        if binary:
            cmd += ["--binaries", binary]
        if host_only:
            cmd.append("--host-only")
        return cmd
    if mode == "report":
        cmd = [py, "-m", "fwmap", "triage", target, "-o", outdir]
        if llm:
            cmd.append("--agent")
        if dyn:
            cmd += ["--dyn", "--dyn-check", "/tmp/pwned"]
        if limit:
            cmd += ["--limit", str(limit)]
        return cmd
    raise ValueError(f"未知模式：{mode}")


def looks_like_model(path: str) -> tuple[bool, str]:
    """模型目录至少要有 config.json；顺便提醒一下它得是完整下载的。"""
    p = Path(path)
    if not p.exists():
        return False, "这个目录不存在"
    if p.is_file():
        return False, "选的是文件，要选模型目录"
    if not (p / "config.json").exists():
        return False, "目录里没有 config.json —— 这不是 HuggingFace 格式的模型"
    big = [f for f in p.glob("*.safetensors")] or [f for f in p.glob("*.bin")]
    if not big:
        return False, "目录里没有 *.safetensors / *.bin —— 权重没下载完？"
    try:
        size = sum(f.stat().st_size for f in big) / (1 << 30)
    except OSError:
        size = 0
    if size < 0.2:
        return False, f"权重只有 {size:.1f} GB —— 太小，八成没下完"
    return True, f"{p.name}（{size:.1f} GB）"


# 上次选的模型记在这儿，下次打开不用再选
CFG_FILE = ROOT / "config.json"


def load_config() -> dict:
    try:
        with open(CFG_FILE, encoding="utf-8-sig") as fh:
            raw = fh.read()
        return json.loads(raw) if raw.strip() else {}
    except (OSError, ValueError):
        return {}


def save_config(cfg: dict) -> None:
    """记不住就算了 —— 存配置失败不能挡住主流程。"""
    try:
        with open(CFG_FILE, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, ensure_ascii=False, indent=2)
            fh.write("\n")            # 统一以换行结尾，避免 git 工作区无谓变脏
    except OSError:
        pass


def build_resume_cmd(parent: str, candidate, outdir: str) -> list[str]:
    """把「继续主机分析」翻译成 CLI；与手工命令走同一条路径。"""
    return [sys.executable, "-m", "fwmap", "resume-unpack", parent,
            "--candidate", str(candidate), "-o", outdir]


def read_recovery(outdir: str) -> dict:
    """读归档的解包诊断；读不到就返回空，不猜。"""
    if not outdir or not os.path.isdir(outdir):
        return {}
    try:
        from . import recover
        return recover.load_diagnosis(outdir)
    except Exception:                                      # noqa: BLE001
        return {}


def looks_like_rootfs(path: str) -> tuple[bool, str]:
    """选的东西能不能直接开跑：**原始固件镜像**或已解包目录都算合法。

    早期版本只认解包目录，把"选压缩包"当错误 —— 对第一次用的人来说，
    他手里只有那个 .bin。现在镜像会自动解包（`fwmap auto`），所以这里放行。
    """
    p = Path(path)
    if not p.exists():
        return False, "路径不存在"
    if p.is_file():
        if p.suffix.lower() in FIRMWARE_SUFFIXES:
            return True, ""
        return False, ("这是一个文件，但不像固件镜像（.bin/.img/.trx/.chk）。"
                       "也可以选解包后的目录。")
    names = {x.name for x in p.iterdir()}
    if {"bin", "etc"} & names or {"usr", "lib"} <= names:
        return True, ""
    return False, "这个目录里没有 bin/ 或 etc/，看起来不是解包后的 rootfs"


FIRMWARE_SUFFIXES = {".zip", ".bin", ".img", ".trx", ".chk", ".sqfs", ".squashfs"}


def target_kind(path: str) -> str:
    """目标属于哪一类：none / image / dir / bad_file / missing。"""
    t = str(path or "").strip()
    if not t:
        return "none"
    p = Path(t)
    if p.is_file():
        return "image" if p.suffix.lower() in FIRMWARE_SUFFIXES else "bad_file"
    return "dir" if p.is_dir() else "missing"


def capability(kind: str) -> dict:
    """当前目标能做什么、不能做什么 —— 开跑前就要说清。

    `image` 这一条是关键：原始镜像入口不接动态检查。以前那个勾选框能勾上、
    点了却被忽略，等于界面在撒谎。这里让它禁用并就地解释。
    """
    if kind == "image":
        return {
            "cap": "镜像分析包含静态分析、组件识别，以及已登记固件的网页服务健康检查。"
                   "也可以勾选「仅生成主机报告」，跳过本机 VM，导出观察包到离线 VM 运行。"
                   "漏洞触发验证未接入此入口。",
            "buttons": "「一键分析」和「完整报告」走同一条入口；"
                       "需要离线动态观察时勾选「仅生成主机报告」，再用「导出观察包」。",
            "dyn": "disabled", "dyn_text": "动态验证（原始镜像入口不做）",
        }
    if kind == "dir":
        return {
            "cap": "本次可做静态分析和组件识别；「完整报告」还可带动态检查"
                   "（需要 Linux + qemu）。也可以勾选「仅生成主机报告」，"
                   "导出观察包到离线 VM 运行。",
            "buttons": "一键分析：静态四层 + 结论摘要；"
                       "完整报告：同一批分析 + 逐条技术详情。",
            "dyn": "normal", "dyn_text": "动态验证（只在「完整报告」生效）",
        }
    if kind == "none":
        return {
            "cap": "选择固件文件或已解包目录后显示检查范围。",
            "buttons": "", "dyn": "disabled", "dyn_text": "动态验证（要 Linux）",
        }
    return {
        "cap": "这个路径还不能直接分析。",
        "buttons": "", "dyn": "disabled", "dyn_text": "动态验证（要 Linux）",
    }


def find_run_report(outdir: str, started_at: float = 0.0) -> str:
    """定位**本次运行**的首页：只认输出目录顶层的固定文件名，绝不递归。

    固件自带的网页（`rootfs/www/index.html`）也在同一棵树里，
    递归取第一个 HTML 会打开固件自己的页面；这里只在顶层找，
    并用 mtime 挡住复用目录时的旧文件。
    """
    if not outdir or not os.path.isdir(outdir):
        return ""
    for name in ("体检报告.html", "report.html"):
        p = os.path.join(outdir, name)
        if not os.path.isfile(p):
            continue
        try:
            if started_at and os.path.getmtime(p) < started_at - 2:
                continue
        except OSError:
            continue
        return p
    return ""


def read_run_status(outdir: str) -> str:
    """读 run.json 的状态；没有这个文件就返回空串（旧目录，不猜）。"""
    if not outdir:
        return ""
    try:
        with open(os.path.join(outdir, "run.json"), encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return ""
    st = str(data.get("status") or "")
    return {"completed": "已完成", "partial": "部分完成",
            "failed": "未完成"}.get(st, st)


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("fwmap · 固件攻击面地图")
        self.geometry("1000x700")
        self.minsize(860, 560)
        self.q: queue.Queue = queue.Queue()
        self.proc: subprocess.Popen | None = None
        self.started_at = 0.0
        self.last_outdir = ""
        self.last_mode = ""
        self.last_run_id = ""
        self.recover_context: dict | None = None
        self.pack_context: dict | None = None
        self._build()
        self._prefill_model()
        self._prefill_special()
        self._tidy_out()
        self._validate()          # 初始状态：还没选目标时也要显示检查范围提示

    def _prefill_model(self) -> None:
        """上次选的 → 环境变量 → 包内 tools/models → 常见缓存，尽量别让人重选。"""
        m = (load_config().get("model") or os.environ.get("FWMAP_LLM_MODEL") or "").strip()
        if not m or not Path(m).is_dir():
            try:
                from .agent.llm import find_model

                cand = find_model()
                m = cand if cand and Path(cand).is_dir() else ""
                # 同一目录下如果还有 7B，优先 7B：1.5B 只够跑通，判断质量差一截。
                # （config.json / 环境变量给的值在上一步就返回了，这里只管自动找。）
                if m:
                    with_7b = [p for p in Path(m).parent.glob("*7B*") if p.is_dir()]
                    if with_7b and "7B" not in Path(m).name:
                        m = str(sorted(with_7b)[0])
            except Exception:                                   # noqa: BLE001
                m = ""
        if m:
            self.model.set(m)
        self._validate_model(quiet=True)

    def _prefill_special(self) -> None:
        """专项复核的基座/适配器路径单独记在 config.json，不跟普通复核混用。"""
        cfg = load_config()
        base = (cfg.get("special_base") or "").strip()
        if not base:
            base = self.model.get().strip()      # 默认同一基座，适配器另选
        if base:
            self.special_base.set(base)
        adapter = (cfg.get("special_adapter") or "").strip()
        if adapter:
            self.special_adapter.set(adapter)
        self._sync_special_buttons()

    # ---------------------------------------------------------------- 界面
    def _build(self) -> None:
        ui = "Microsoft YaHei UI" if os.name == "nt" else "sans-serif"
        style = ttk.Style(self)
        try:
            style.configure("Big.TButton", font=(ui, 11, "bold"), padding=(14, 8))
        except tk.TclError:
            pass

        pad = ttk.Frame(self, padding=(16, 12))
        pad.pack(fill="both", expand=True)

        ttk.Label(pad, text="① 选固件镜像（.bin/.img），或已解包的目录",
                  font=(ui, 11, "bold")).pack(anchor="w")
        row = ttk.Frame(pad)
        row.pack(fill="x", pady=(6, 2))
        self.target = tk.StringVar()
        ttk.Entry(row, textvariable=self.target, font=(ui, 10)).pack(
            side="left", fill="x", expand=True)
        ttk.Button(row, text="选目录…", command=self._choose).pack(side="left", padx=(8, 0))
        ttk.Button(row, text="选固件文件…", command=self._choose_file).pack(side="left", padx=(6, 0))

        self.hint = ttk.Label(pad, text="", foreground="#b42318", font=(ui, 9))
        self.hint.pack(anchor="w")
        # 「当前操作支持什么」：开跑前就要说清，不能等跑完才解释。
        self.cap = ttk.Label(pad, text="", foreground="#475467", font=(ui, 9),
                             wraplength=940, justify="left")
        self.cap.pack(anchor="w", pady=(2, 0))
        self.target.trace_add("write", lambda *_: self._validate())

        opts = ttk.Frame(pad)
        opts.pack(fill="x", pady=(10, 4))
        ttk.Label(opts, text="② 选项（一般不用改）", font=(ui, 11, "bold")).pack(side="left")
        self.llm = tk.BooleanVar(value=False)
        ttk.Checkbutton(opts, text="用本地模型复核（整轮约 12 分钟起）",
                        variable=self.llm).pack(side="left", padx=(12, 0))
        self.dyn = tk.BooleanVar(value=False)
        self.chk_dyn = ttk.Checkbutton(opts, text="动态验证（要 Linux）",
                                       variable=self.dyn)
        self.chk_dyn.pack(side="left", padx=(10, 0))
        self.host_only = tk.BooleanVar(value=False)
        ttk.Checkbutton(opts, text="仅生成主机报告（稍后到 VM 运行）",
                        variable=self.host_only).pack(side="left", padx=(10, 0))
        ttk.Label(opts, text="  端口").pack(side="left")
        self.port = tk.IntVar(value=80)          # 和命令行默认值保持一致
        ttk.Spinbox(opts, from_=80, to=65535, width=7, textvariable=self.port).pack(side="left")
        ttk.Label(opts, text="  目标二进制").pack(side="left")
        self.binary = tk.StringVar()
        ttk.Entry(opts, textvariable=self.binary, width=16).pack(side="left")
        ttk.Label(opts, text="（留空=自动挑）", foreground="#667085").pack(side="left")

        mrow = ttk.Frame(pad)
        mrow.pack(fill="x", pady=(6, 0))
        ttk.Label(mrow, text="模型目录（可选）").pack(side="left")
        self.model = tk.StringVar()
        ttk.Entry(mrow, textvariable=self.model, width=64).pack(side="left", padx=(6, 6))
        ttk.Button(mrow, text="选择…", command=self._choose_model).pack(side="left")
        self.model_hint = ttk.Label(mrow, text="", foreground="#667085", font=(ui, 9))
        self.model_hint.pack(side="left", padx=(8, 0))
        self.model.trace_add("write", lambda *_: self._validate_model(quiet=True))

        # 专项复核：单独配置基座与适配器；只对“已打开的归档”生效。
        srow = ttk.Frame(pad)
        srow.pack(fill="x", pady=(6, 0))
        ttk.Label(srow, text="专项复核：基座").pack(side="left")
        self.special_base = tk.StringVar()
        ttk.Entry(srow, textvariable=self.special_base, width=34).pack(
            side="left", padx=(4, 4))
        ttk.Button(srow, text="选择…", command=self._choose_special_base).pack(side="left")
        ttk.Label(srow, text="  适配器").pack(side="left")
        self.special_adapter = tk.StringVar()
        ttk.Entry(srow, textvariable=self.special_adapter, width=34).pack(
            side="left", padx=(4, 4))
        ttk.Button(srow, text="选择…", command=self._choose_special_adapter).pack(side="left")

        sbtn = ttk.Frame(pad)
        sbtn.pack(fill="x", pady=(2, 0))
        self.b_special = ttk.Button(sbtn, text="用专项模型复核",
                                    command=self._special_review, state="disabled")
        self.b_special.pack(side="left")
        self.b_special_list = ttk.Button(sbtn, text="查看复核记录…",
                                         command=self._show_special_reviews,
                                         state="disabled")
        self.b_special_list.pack(side="left", padx=6)
        self.special_hint = ttk.Label(
            sbtn, text="先「打开已有归档」，再选基座与适配器；只读，最多读 3 条材料",
            foreground="#667085", font=(ui, 9))
        self.special_hint.pack(side="left", padx=(8, 0))

        ttk.Separator(pad).pack(fill="x", pady=10)

        btns = ttk.Frame(pad)
        btns.pack(fill="x")
        self.b_auto = ttk.Button(btns, text="③ 一键分析", style="Big.TButton",
                                 command=lambda: self._start("auto"))
        self.b_auto.pack(side="left")
        self.b_report = ttk.Button(btns, text="完整报告（HTML）", style="Big.TButton",
                                   command=lambda: self._start("report"))
        self.b_report.pack(side="left", padx=8)
        self.b_doctor = ttk.Button(btns, text="检查环境", command=lambda: self._start("doctor"))
        self.b_doctor.pack(side="left")
        self.b_vm = ttk.Button(btns, text="固件运行检查", command=lambda: self._start("vm"))
        self.b_vm.pack(side="left", padx=6)
        self.b_archive = ttk.Button(btns, text="打开已有归档…", command=self._open_archive)
        self.b_archive.pack(side="left", padx=6)
        self.b_stop = ttk.Button(btns, text="停止", command=self._stop, state="disabled")
        self.b_stop.pack(side="left", padx=8)
        self.b_recover = ttk.Button(btns, text="继续主机分析…", command=self._recover,
                                    state="disabled")
        self.b_recover.pack(side="right", padx=(8, 0))
        self.b_report_open = ttk.Button(btns, text="打开报告", command=self._open_report,
                                        state="disabled")
        self.b_report_open.pack(side="right", padx=(8, 0))
        self.b_open = ttk.Button(btns, text="打开输出目录", command=self._open_out,
                                 state="disabled")
        self.b_open.pack(side="right")

        offline = ttk.Frame(pad)
        offline.pack(fill="x", pady=(8, 0))
        ttk.Label(offline, text="离线动态观察：",
                  foreground="#475467", font=(ui, 9)).pack(side="left")
        self.b_pack = ttk.Button(offline, text="导出观察包",
                                 command=self._export_observation)
        self.b_pack.pack(side="left", padx=(6, 0))
        self.b_attach = ttk.Button(offline, text="导入观察结果",
                                   command=self._import_observation)
        self.b_attach.pack(side="left", padx=(6, 0))
        self.b_share = ttk.Button(offline, text="导出可分享报告",
                                  command=self._share_observation)
        self.b_share.pack(side="left", padx=(6, 0))
        self.b_pack_ref = ttk.Button(offline, text="创建 RV64 参考板包",
                                     command=self._pack_reference)
        self.b_pack_ref.pack(side="left", padx=(6, 0))
        ttk.Label(offline, text="导出/建包后复制到离线 VM，运行 ./run.sh，再把结果包导回来",
                  foreground="#667085", font=(ui, 9)).pack(side="left", padx=(8, 0))

        # 两个分析按钮对当前目标各做什么：按钮下面就地写一行
        self.btn_hint = ttk.Label(pad, text="", foreground="#667085", font=(ui, 9),
                                  wraplength=940, justify="left")
        self.btn_hint.pack(anchor="w", pady=(4, 0))

        self.pb = ttk.Progressbar(pad, mode="indeterminate")
        self.pb.pack(fill="x", pady=(12, 6))
        self.pb.pack_forget()          # 空闲时不显示，免得看起来像一直在转

        logbox = ttk.Frame(pad)
        logbox.pack(fill="both", expand=True)
        self.log = tk.Text(logbox, wrap="none", font=("Consolas", 9), background="#0f172a",
                           foreground="#e2e8f0", insertbackground="#e2e8f0")
        ys = ttk.Scrollbar(logbox, orient="vertical", command=self.log.yview)
        xs = ttk.Scrollbar(logbox, orient="horizontal", command=self.log.xview)
        self.log.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self.log.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        logbox.rowconfigure(0, weight=1)
        logbox.columnconfigure(0, weight=1)
        self.log.tag_configure("err", foreground="#fca5a5")
        self.log.tag_configure("ok", foreground="#86efac")
        self.log.tag_configure("info", foreground="#93c5fd")
        self.log.tag_configure("dim", foreground="#94a3b8")
        self.log.configure(state="disabled")

        self.status = tk.StringVar(value="选厂商的固件镜像（或已解包的目录），然后按「一键分析」。")
        ttk.Label(pad, textvariable=self.status, font=(ui, 9),
                  foreground="#475467").pack(anchor="w", pady=(8, 0))

    # ---------------------------------------------------------------- 交互
    def _choose(self) -> None:
        p = filedialog.askdirectory(title="选已解包的固件目录（想直接给镜像就用右边的按钮）")
        if p:
            self.target.set(p)
            self._validate()

    def _choose_file(self) -> None:
        """选**原始固件镜像**：程序会自己解包，用户不需要先准备 rootfs。"""
        p = filedialog.askopenfilename(
            title="选固件镜像（会自动解包）",
            filetypes=[("固件镜像", "*.bin *.img *.trx *.chk *.zip *.sqfs *.squashfs"),
                       ("所有文件", "*.*")])
        if p:
            self.target.set(p)
            self._validate()

    def _choose_model(self) -> None:
        p = filedialog.askdirectory(title="选模型目录（含 config.json 和 *.safetensors）")
        if p:
            self.model.set(p)
            self._validate_model()
            self._save_cfg()
            if self.llm.get():
                self.llm.set(True)           # 已经勾上了，保持勾上

    def _validate_model(self, quiet: bool = False) -> bool:
        path = self.model.get().strip()
        if not path:
            self.model_hint.configure(text="不填 = 只出静态报告，没有本次模型判词",
                                      foreground="#667085")
            return True
        ok, msg = looks_like_model(path)
        if ok:
            note, colour = "", "#027a48"
            try:
                from .agent.llm import fit_model

                fits, why, alt = fit_model(path)
                if not fits:
                    note = f" · 用不了：{why}"
                    if alt:
                        note += f"，可改用 {Path(alt).name}"
                    colour = "#b42318"
                elif "偏紧" in why:
                    note = " · 内存偏紧，崩了就重试一次或先关掉别的程序"
                    colour = "#b45309"
            except Exception:                               # noqa: BLE001
                pass
            self.model_hint.configure(
                text=f"可以：{msg}{note} · 要用就勾上「用本地模型复核」", foreground=colour)
        else:
            self.model_hint.configure(text=msg, foreground="#b42318")
        if not ok and not quiet:
            messagebox.showwarning("模型目录不对", msg)
        return ok

    def _save_cfg(self) -> bool:
        cfg = load_config()
        cfg["model"] = self.model.get().strip()
        if self.special_base.get().strip():
            cfg["special_base"] = self.special_base.get().strip()
        if self.special_adapter.get().strip():
            cfg["special_adapter"] = self.special_adapter.get().strip()
        save_config(cfg)
        return True

    # ---------------------------------------------------------- 专项模型复核
    def _choose_special_base(self) -> None:
        p = filedialog.askdirectory(title="选专项适配器对应的基座模型目录")
        if p:
            self.special_base.set(p)
            self._save_cfg()

    def _choose_special_adapter(self) -> None:
        p = filedialog.askdirectory(title="选本轮适配器目录（含 adapter_config.json）")
        if p:
            self.special_adapter.set(p)
            self._save_cfg()

    def _archive_dir(self) -> str:
        d = self.last_outdir
        if d and os.path.isfile(os.path.join(d, "run.json")):
            return d
        return ""

    def _sync_special_buttons(self) -> None:
        archive = self._archive_dir()
        running = bool(self.proc)
        self.b_special.configure(
            state="normal" if archive and not running else "disabled")
        has = False
        if archive:
            try:
                from . import special_review
                has = bool(special_review.load_reviews(archive))
            except Exception:                                # noqa: BLE001
                has = False
        self.b_special_list.configure(state="normal" if has else "disabled")

    def _special_review(self) -> None:
        """用专项适配器复核当前归档：后台子进程 + 只读归档。"""
        if self.proc:
            messagebox.showinfo("还在运行", "先等当前任务跑完。")
            return
        archive = self._archive_dir()
        if not archive:
            messagebox.showwarning(
                "先打开归档", "专项复核只对已有归档使用：先点「打开已有归档…」选一次分析目录。")
            return
        base = self.special_base.get().strip()
        adapter = self.special_adapter.get().strip()
        if not base or not os.path.isdir(base):
            messagebox.showwarning(
                "基座路径不对", "专项复核要单独配置基座模型目录（含 config.json）。")
            return
        if not adapter or not os.path.isdir(adapter):
            messagebox.showwarning(
                "适配器路径不对", "选本轮训练出的适配器目录（含 adapter_config.json 与权重）。")
            return
        if not self._save_cfg():
            return
        cmd = [sys.executable, "-m", "fwmap", "special-review", archive,
               "--base", base, "--adapter", adapter]
        self._log_clear()
        self._run_offline(cmd, "专项模型复核", mode="special")

    def _latest_review(self) -> dict | None:
        archive = self._archive_dir()
        if not archive:
            return None
        try:
            from . import special_review
            reviews = special_review.load_reviews(archive)
        except Exception:                                    # noqa: BLE001
            return None
        return reviews[-1] if reviews else None

    def _after_special(self, code: int) -> None:
        self._sync_special_buttons()
        review = self._latest_review()
        if review is None:
            messagebox.showerror(
                "专项复核失败", "没有生成复核记录；看日志窗口里的最后几行。")
            return
        status = review.get("status")
        claim = (review.get("final") or {}).get("claim")
        if status == "submitted":
            self.status.set(f"专项复核完成：{claim}（只读，未改动原判词）")
            self._log(f"[+] 专项复核完成：{claim}\n", "ok")
            self._show_review(review)
        else:
            reason = review.get("failure_reason") or "未知原因"
            self.status.set("专项复核未完成：归档原报告仍可打开")
            self._log(f"[!] 专项复核未完成：{reason}\n", "err")
            messagebox.showwarning(
                "专项复核未完成",
                f"原因：{reason}\n\n原归档与判词没有被改动，仍可打开报告查看。")
            self._show_review(review)

    def _open_path(self, path: str) -> None:
        if not path or not os.path.exists(path):
            messagebox.showinfo("打不开", f"路径不存在：{path}")
            return
        try:
            os.startfile(path)                               # type: ignore[attr-defined]
        except AttributeError:
            subprocess.run(["xdg-open", path])
        except Exception as exc:                             # noqa: BLE001
            messagebox.showinfo("打不开", f"{path}\n\n{exc}")

    def _show_special_reviews(self) -> None:
        archive = self._archive_dir()
        if not archive:
            messagebox.showwarning("先打开归档", "先点「打开已有归档…」。")
            return
        try:
            from . import special_review
            reviews = special_review.load_reviews(archive)
        except Exception as exc:                             # noqa: BLE001
            messagebox.showerror("读取失败", str(exc))
            return
        if not reviews:
            messagebox.showinfo("还没有复核记录", "这个归档还没有「专项模型复核」记录。")
            return
        top = tk.Toplevel(self)
        top.title("专项复核记录")
        top.transient(self)
        top.geometry("880x420")
        ttk.Label(top, text="选择一条复核记录查看（只读；每次复核生成新编号）",
                  font=("Microsoft YaHei UI", 10)).pack(anchor="w", padx=12,
                                                        pady=(10, 4))
        box = ttk.Frame(top)
        box.pack(fill="both", expand=True, padx=12, pady=6)
        cols = ("time", "status", "claim", "reads", "review")
        tree = ttk.Treeview(box, columns=cols, show="headings", height=10)
        for col, title, width in (("time", "时间", 150), ("status", "状态", 80),
                                  ("claim", "结论", 230), ("reads", "读取", 70),
                                  ("review", "复核编号", 300)):
            tree.heading(col, text=title)
            tree.column(col, width=width, anchor="w")
        ys = ttk.Scrollbar(box, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=ys.set)
        tree.pack(side="left", fill="both", expand=True)
        ys.pack(side="right", fill="y")
        for i, r in enumerate(reviews):
            final = r.get("final") or {}
            tree.insert("", "end", iid=str(i), values=(
                r.get("created_at") or "", r.get("status") or "",
                final.get("claim") or (r.get("failure_reason") or ""),
                len(r.get("read_ids") or []), r.get("review_id") or ""))

        def pick() -> dict | None:
            sel = tree.selection()
            return reviews[int(sel[0])] if sel else None

        def open_detail() -> None:
            r = pick()
            if r:
                self._show_review(r)

        tree.bind("<Double-1>", lambda _e: open_detail())
        bar = ttk.Frame(top)
        bar.pack(fill="x", padx=12, pady=(4, 12))
        ttk.Button(bar, text="查看详情", command=open_detail).pack(side="left")
        ttk.Button(bar, text="关闭", command=top.destroy).pack(side="right")
        top.grab_set()

    def _show_review(self, review: dict) -> None:
        """展示一条复核记录：结论、读取轨迹、引用依据、模型身份。"""
        top = tk.Toplevel(self)
        top.title("专项模型复核 · " + str(review.get("review_id") or ""))
        top.transient(self)
        top.geometry("920x700")
        frame = ttk.Frame(top, padding=(12, 10))
        frame.pack(fill="both", expand=True)
        from . import special_review
        final = review.get("final") or {}
        status = review.get("status")
        archive = self._archive_dir() or (review.get("archive") or {}).get("path") or ""
        identity = review.get("identity") or {}
        identity_rebuilt = False
        if archive and (status == "submitted" or not identity):
            try:
                from . import special_review as _sr
                identity = _sr.identity_for_archive(archive, review) or {}
                identity_rebuilt = bool(identity)
            except Exception:                            # noqa: BLE001
                identity = {}
        identity_txt = "无法重建（缺身份字段）"
        if identity:
            identity_txt = {"match": "匹配", "mismatch": "不匹配",
                            "unverified": "未核对"}.get(
                                str(identity.get("status")),
                                str(identity.get("status") or "未记录"))
            if identity.get("method"):
                identity_txt += f"（{identity['method']}）"
            if identity_rebuilt:
                identity_txt += "，按当前副本核对"
        head = (f"状态：{status}　归档：{archive}\n"
                f"运行号：{(review.get('archive') or {}).get('run_id')}　"
                f"来源核对：{identity_txt}　"
                f"原判词：{(review.get('baseline') or {}).get('verdict_items')} 条　"
                f"归档复核前后一致："
                f"{'是' if review.get('archive_unchanged') else '否'}")
        ttk.Label(frame, text=head, foreground="#475467").pack(anchor="w")
        body = tk.Text(frame, wrap="word", font=("Microsoft YaHei UI", 10),
                       height=27)
        ys = ttk.Scrollbar(frame, orient="vertical", command=body.yview)
        body.configure(yscrollcommand=ys.set)
        body.pack(side="left", fill="both", expand=True, pady=(8, 8))
        ys.pack(side="right", fill="y", pady=(8, 8))
        lines = []
        if status == "submitted":
            lines.append("结论：" + str(final.get("claim")))
            lines.append("引用：" + "、".join(final.get("citations") or []))
            lines.append("理由：" + str(final.get("reason")))
            explanation = review.get("interpretation") or special_review.review_interpretation(
                final, review.get("materials") or [])
            if explanation:
                lines.append("对外说明：" + explanation)
        else:
            lines.append("未完成原因：" + str(review.get("failure_reason") or "未知"))
        lines.append("")
        lines.append("读取轨迹：")
        mats = {m["id"]: m for m in review.get("materials") or []}
        for r in review.get("reads") or []:
            m = mats.get(r["id"]) or {}
            lines.append(f"  {r.get('attempt')}. {r['id']}（{m.get('type', '')}）"
                         + ("　[重复]" if r.get("duplicate") else ""))
        lines.append("")
        lines.append("引用依据（点下方“依据 rN”看具体字段/摘录）：")
        for cid in final.get("citations") or []:
            m = mats.get(cid) or {}
            lines.append(f"  {cid} · {m.get('type', '')}：{m.get('text', '')}")
            try:
                from . import special_review as _sr
                located = _sr.locate_citation(m, archive) if archive else {}
            except Exception as exc:                        # noqa: BLE001
                located = {"status": "error", "reason": str(exc), "fields": []}
            first = (located.get("fields") or [{}])[0]
            loc_txt = located.get("status") or "未定位"
            if located.get("reason"):
                loc_txt += "：" + str(located.get("reason"))
            lines.append(f"      定位：{loc_txt}")
            if first.get("file"):
                pos = str(first["file"])
                if first.get("json_path"):
                    pos += " · " + str(first["json_path"])
                if first.get("line"):
                    pos += f" · 第 {first['line']} 行"
                lines.append(f"      首先位置：{pos}")
                if first.get("excerpt"):
                    lines.append(f"      值/摘录：{first['excerpt']}")
        if review.get("missing_materials"):
            lines.append("")
            lines.append("材料缺项：" + "、".join(
                str(x) for x in review["missing_materials"])
                + "（归档没有记录这些字段，结论只覆盖已有材料）")
        model = review.get("model") or {}
        lines.append("")
        lines.append("模型身份：")
        lines.append(f"  基座：{model.get('base')}")
        lines.append(f"  基座 config SHA-256：{model.get('loaded_base_config_sha256')}")
        lines.append(f"  适配器：{model.get('adapter')}")
        lines.append(f"  适配器权重 SHA-256：{model.get('loaded_adapter_sha256')}")
        lines.append(f"  量化/解码：4-bit NF4 / FP16 / 贪心；读取预算 "
                     f"{review.get('read_budget')}；"
                     f"耗时 {review.get('timings', {}).get('total_s')} s")
        body.insert("1.0", "\n".join(lines))
        body.configure(state="disabled")
        bar = ttk.Frame(frame)
        bar.pack(fill="x")
        ttk.Button(
            bar, text="打开复核页面",
            command=lambda r=review, a=archive: self._open_review_html(r, a)
        ).pack(side="left")
        report = self._find_report()
        if report:
            ttk.Button(bar, text="打开原归档报告",
                       command=lambda: self._open_path(report)).pack(side="left", padx=6)
        for cid in final.get("citations") or []:
            ttk.Button(
                bar, text=f"依据 {cid}",
                command=lambda c=cid, r=review, a=archive:
                    self._show_evidence(r, c, a)
            ).pack(side="left", padx=4)
        ttk.Button(bar, text="关闭", command=top.destroy).pack(side="right")
        top.grab_set()

    def _open_review_html(self, review: dict, archive: str) -> None:
        """重建复核页面与 evidence 页后打开（旧记录也能按当前副本定位）。"""
        rid = str(review.get("review_id") or "")
        if archive and rid:
            try:
                from . import special_review
                path = special_review.refresh_review_html(archive, rid)
                self._open_path(path)
                return
            except Exception as exc:                         # noqa: BLE001
                self._log(f"[!] 重建复核页面失败：{exc}\n", "err")
        paths = review.get("paths") or {}
        fallback = paths.get("review_html") or ""
        if not fallback and review.get("_path"):
            fallback = os.path.join(os.path.dirname(review["_path"]),
                                    "review.html")
        if fallback:
            self._open_path(fallback)
        else:
            messagebox.showinfo("没有复核页面", "这条记录没有可打开的复核页面。")

    def _show_evidence(self, review: dict, material_id: str, archive: str) -> None:
        """点开一条引用：显示可核对的字段路径/值或文本行号与上下文。"""
        materials = {m["id"]: m for m in review.get("materials") or []}
        material = materials.get(material_id)
        if not material:
            messagebox.showinfo("没有材料", f"复核记录里没有 {material_id}。")
            return
        try:
            from . import special_review
            located = special_review.locate_citation(material, archive) \
                if archive else {"status": "no_archive", "reason": "没有打开归档",
                                 "fields": []}
        except Exception as exc:                             # noqa: BLE001
            located = {"status": "error", "reason": str(exc), "fields": []}
        top = tk.Toplevel(self)
        top.title(f"引用依据 {material_id} · {material.get('type') or ''}")
        top.transient(self)
        top.geometry("880x560")
        frame = ttk.Frame(top, padding=(12, 10))
        frame.pack(fill="both", expand=True)
        status = located.get("status")
        status_txt = {"ok": "可核对（源文件摘要一致）",
                      "source_changed": "源文件摘要已变化",
                      "field_missing": "登记字段找不到",
                      "unverified": "字段已定位，登记摘要未核对",
                      "no_location": "没有可解析定位",
                      "no_archive": "没有打开归档"}.get(status, str(status))
        ttk.Label(frame, text=f"状态：{status_txt}"
                             + (f"　原因：{located.get('reason')}"
                                if located.get("reason") else ""),
                  foreground="#475467").pack(anchor="w")
        body = tk.Text(frame, wrap="word", font=("Microsoft YaHei UI", 10),
                       height=22)
        ys = ttk.Scrollbar(frame, orient="vertical", command=body.yview)
        body.configure(yscrollcommand=ys.set)
        body.pack(side="left", fill="both", expand=True, pady=(8, 8))
        ys.pack(side="right", fill="y", pady=(8, 8))
        lines = [f"材料：{material_id} · {material.get('type') or ''}",
                 str(material.get("text") or ""), "", "可核对位置："]
        dig = located.get("source_digest") or {}
        dig_txt = "未登记"
        if dig.get("checked"):
            dig_txt = ("一致" if dig.get("match") else "不一致（来源已变）")
        if dig.get("file"):
            lines.append(f"源文件摘要核对：{dig.get('file')}：登记 "
                         f"{str(dig.get('registered_sha256'))[:16]}… / 当前 "
                         f"{str(dig.get('current_sha256'))[:16]}… → {dig_txt}")
            lines.append("")
        for f in located.get("fields") or []:
            pos = str(f.get("file") or "")
            if f.get("json_path"):
                pos += " · " + str(f["json_path"])
            if f.get("line"):
                pos += f" · 第 {f['line']} 行"
            lines.append(f"  - {pos}")
            lines.append(f"      值/摘录：{f.get('excerpt') or f.get('value_text') or '（无）'}")
            lines.append(f"      字段状态：{f.get('status')}"
                         + (f"（{f.get('reason')}）" if f.get("reason") else ""))
        if not located.get("fields"):
            lines.append("  （没有可解析的定位字段）")
        if located.get("rebuilt_from_saved_material"):
            lines.append("")
            lines.append("说明：这是旧复核记录，定位按当前归档的对应字段重建。")
        body.insert("1.0", "\n".join(lines))
        body.configure(state="disabled")
        bar = ttk.Frame(frame)
        bar.pack(fill="x")
        src = material.get("source") or {}
        target = special_review.archive_file(archive, src.get("file")) if archive else None
        if target:
            ttk.Button(bar, text="打开来源文件",
                       command=lambda p=target: self._open_path(p)).pack(side="left")
        ttk.Button(bar, text="打开复核页面",
                   command=lambda r=review, a=archive:
                       self._open_review_html(r, a)).pack(side="left", padx=6)
        ttk.Button(bar, text="关闭", command=top.destroy).pack(side="right")
        top.grab_set()

    def _validate(self) -> bool:
        t = self.target.get().strip()
        ok, why = looks_like_rootfs(t) if t else (False, "")
        self.hint.configure(text="" if ok else why)
        self._sync_capability()
        return ok

    def _target_kind(self) -> str:
        return target_kind(self.target.get())

    # ---------------------------------------------------------- 解包失败后的恢复
    def _refresh_recover_state(self) -> dict:
        """从本次归档读候选；按钮只对这份诊断和这个运行号生效。"""
        self.recover_context = None
        if not self.last_outdir or not os.path.isdir(self.last_outdir):
            self.b_recover.configure(state="disabled")
            return {}
        diag = read_recovery(self.last_outdir)
        candidates = diag.get("candidates") or []
        unpack = diag.get("unpack") or {}
        if not candidates or unpack.get("ok"):
            self.b_recover.configure(state="disabled")
            return {}
        run_id = str(diag.get("run_id") or "")
        self.recover_context = {
            "parent": self.last_outdir,
            "run_id": run_id,
            "candidates": candidates,
            "diag": diag,
        }
        self.last_run_id = run_id
        self.b_recover.configure(state="normal")
        total = sum(int(c.get("file_count") or 0) for c in candidates)
        self.status.set(f"解包未完成：已保留 {total} 个文件、"
                        f"{len(candidates)} 个候选目录，点「继续主机分析…」选择")
        self._log(f"[i] 已保留 {len(candidates)} 个候选目录；"
                  "点「继续主机分析…」选一个目录继续。\n", "info")
        return self.recover_context

    def _open_archive(self) -> None:
        """打开已有归档：不重跑，只恢复报告入口和候选选择。"""
        if self.proc:
            messagebox.showinfo("还在运行", "先等当前任务跑完。")
            return
        p = filedialog.askdirectory(title="选一次一键分析的归档目录（含 run.json）")
        if not p:
            return
        if not os.path.isfile(os.path.join(p, "run.json")):
            messagebox.showerror("不是归档", "这个目录里没有 run.json，不是一次分析的归档。")
            return
        self._log_clear()
        self.last_outdir = p
        self.last_mode = "archive"
        self.started_at = 0.0
        try:
            with open(os.path.join(p, "run.json"), encoding="utf-8-sig") as fh:
                self.last_run_id = str(json.load(fh).get("run_id") or "")
        except (OSError, ValueError):
            self.last_run_id = ""
        report = self._find_report()
        self.b_report_open.configure(state="normal" if report else "disabled")
        self.b_open.configure(state="normal")
        self._log(f"归档：{p}\n", "dim")
        ctx = self._refresh_recover_state()
        if ctx:
            self._log(f"[i] 这个归档有 {len(ctx['candidates'])} 个候选目录，"
                      "可以继续主机分析。\n", "ok")
        else:
            self.status.set("归档已打开" if report else "归档里没有可打开的报告")
            if report:
                self._log(f"[+] 报告：{report}\n", "ok")
        self._sync_special_buttons()

    def _recover(self) -> None:
        if self.proc:
            return
        expected = self.last_run_id
        ctx = self._refresh_recover_state()
        if not ctx:
            messagebox.showinfo("没有候选", "当前归档没有可选择的候选目录。")
            return
        if expected and ctx.get("run_id") != expected:
            messagebox.showwarning("归档已变化",
                                   "这个归档的运行号和刚才读到的不一致，已重新刷新。")
            return
        self._show_candidate_dialog(ctx)

    def _show_candidate_dialog(self, ctx: dict) -> None:
        top = tk.Toplevel(self)
        top.title("选择继续分析的目录")
        top.transient(self)
        top.geometry("860x420")
        ttk.Label(top, text="工具已经提取到文件，但没有识别出唯一根目录。"
                           "选一个候选目录继续主机分析。",
                  font=("Microsoft YaHei UI", 10)).pack(anchor="w", padx=12, pady=(10, 4))
        box = ttk.Frame(top)
        box.pack(fill="both", expand=True, padx=12, pady=6)
        cols = ("id", "tool", "files", "path", "why")
        tree = ttk.Treeview(box, columns=cols, show="headings", height=10)
        for col, title, width in (("id", "编号", 50), ("tool", "工具", 80),
                                  ("files", "文件数", 70), ("path", "相对路径", 330),
                                  ("why", "说明", 260)):
            tree.heading(col, text=title)
            tree.column(col, width=width, anchor="w")
        ys = ttk.Scrollbar(box, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=ys.set)
        tree.pack(side="left", fill="both", expand=True)
        ys.pack(side="right", fill="y")
        for c in ctx["candidates"]:
            tree.insert("", "end", iid=str(c.get("id")), values=(
                c.get("id"), c.get("tool") or "", c.get("file_count", 0),
                c.get("relpath") or "", c.get("reason") or ""))
        first = ctx["candidates"][0].get("id")
        if first is not None:
            tree.selection_set(str(first))
            tree.focus(str(first))
        hint = ttk.Label(top, text="", foreground="#475467")
        hint.pack(anchor="w", padx=12)

        def pick_id() -> str:
            sel = tree.selection()
            return sel[0] if sel else ""

        def open_dir() -> None:
            cid = pick_id()
            if not cid:
                return
            try:
                from . import recover
                _cand, path, _diag = recover.resolve_candidate(ctx["parent"], cid)
            except Exception as exc:                        # noqa: BLE001
                hint.configure(text=str(exc), foreground="#b42318")
                return
            try:
                os.startfile(path)                          # type: ignore[attr-defined]
            except AttributeError:
                subprocess.run(["xdg-open", path])
            except Exception:                               # noqa: BLE001
                hint.configure(text=path, foreground="#475467")

        def go() -> None:
            cid = pick_id()
            if not cid:
                hint.configure(text="先选一个候选目录。", foreground="#b42318")
                return
            top.destroy()
            self._start_recovery(ctx, cid)

        tree.bind("<Double-1>", lambda _e: go())
        tree.bind("<<TreeviewSelect>>", lambda _e: hint.configure(text="", foreground="#475467"))
        bar = ttk.Frame(top)
        bar.pack(fill="x", padx=12, pady=(4, 12))
        ttk.Button(bar, text="打开目录", command=open_dir).pack(side="left")
        ttk.Button(bar, text="取消", command=top.destroy).pack(side="right")
        ttk.Button(bar, text="用此目录继续主机分析", command=go).pack(side="right", padx=8)
        top.grab_set()

    def _start_recovery(self, ctx: dict, candidate) -> None:
        if self.proc:
            return
        parent = ctx["parent"]
        stamp = time.strftime("%Y%m%d-%H%M%S")
        base = OUT_DIR / f"{Path(parent).name}-recovered-{stamp}"
        outdir = base
        n = 1
        while outdir.exists():
            outdir = base.with_name(base.name + f"-{n}")
            n += 1
        try:
            from . import recover
            recover.resolve_candidate(parent, candidate)
        except Exception as exc:                            # noqa: BLE001
            messagebox.showerror("候选不可用", str(exc))
            return
        old = self.last_outdir
        self.pack_context = {"old": old, "new": str(outdir), "kind": "resume"}
        self.last_outdir = str(outdir)
        self.last_mode = "resume"
        self.last_run_id = ""
        self._busy(True)
        self.status.set("正在用候选目录继续主机分析…")
        self._run_offline(
            build_resume_cmd(parent, candidate, str(outdir)),
            "用所选目录继续主机分析", mode="resume")

    def _sync_capability(self) -> None:
        """按当前目标刷新能力提示；动态勾选框随之启用或禁用。"""
        cap = capability(self._target_kind())
        self.cap.configure(text=cap["cap"])
        self.btn_hint.configure(text=cap["buttons"])
        if cap["dyn"] != "normal" and self.dyn.get():
            self.dyn.set(False)          # 旧勾选不能留成一次没生效的承诺
        self.chk_dyn.configure(state=cap["dyn"], text=cap["dyn_text"])

    def _start(self, mode: str) -> None:
        if self.proc:
            return
        target = self.target.get().strip()
        if mode != "doctor":
            if not target:
                messagebox.showwarning("还没选目标", "先选固件镜像文件，或已解包的目录。")
                return
            if not self._validate():
                if not messagebox.askyesno("看起来不对", self.hint.cget("text") + "\n\n还是要试吗？"):
                    return

        model = self.model.get().strip()
        if mode != "vm" and self.llm.get():
            if not model:
                messagebox.showwarning(
                    "没选模型", "勾了「用本地模型复核」，但上面没选模型目录。\n\n"
                              "要么选一个（含 config.json 的目录），要么取消勾选 —— "
                              "不勾也能生成静态报告，只是没有本次模型判词。")
                return
            if not self._validate_model():
                return
            self._save_cfg()

        # 检查环境不产出任何文件，别为它建空目录（以前每点一次就留一个空壳）
        if mode == "doctor":
            self.last_outdir = ""
            self.last_mode = mode
        else:
            stamp = time.strftime("%Y%m%d-%H%M%S")
            name = Path(target).name if target else "env"
            outdir = OUT_DIR / f"{name}-{mode}-{stamp}"
            try:
                outdir.mkdir(parents=True, exist_ok=1)
            except OSError:
                # 装在 Program Files 之类不可写的位置时，退到用户目录，别直接崩
                outdir = Path.home() / "fwmap-out" / f"{name}-{mode}-{stamp}"
                outdir.mkdir(parents=True, exist_ok=1)
            self.last_outdir = str(outdir)
            self.last_mode = mode

        cmd = build_cmd(mode, target, self.last_outdir or "", binary=self.binary.get().strip(),
                        port=int(self.port.get() or 8080), llm=bool(self.llm.get()),
                        model=model, dyn=bool(self.dyn.get()),
                        host_only=bool(self.host_only.get()))
        self._log_clear()
        self._log(f"$ {' '.join(cmd)}\n", "dim")
        if self.last_outdir:
            self._log(f"输出目录：{self.last_outdir}\n\n", "dim")
        if model:
            self._log(f"模型：{model}\n\n", "dim")
        self.started_at = time.time()
        self._busy(True)

        def work() -> None:
            try:
                p = subprocess.Popen(cmd, cwd=str(ROOT), env=child_env(model),
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, encoding="utf-8", errors="replace",
                                     bufsize=1)
                self.proc = p
                for line in p.stdout:                       # type: ignore[union-attr]
                    self.q.put(("line", line))
                code = p.wait()
                self.q.put(("done", code))
            except Exception as e:                          # noqa: BLE001
                self.q.put(("line", f"[!] 起不来：{e}\n"))
                self.q.put(("done", -1))

        threading.Thread(target=work, daemon=True).start()
        self.after(80, self._poll)

    def _offline_dir(self) -> str:
        if self.last_outdir and os.path.isdir(self.last_outdir):
            return self.last_outdir
        p = filedialog.askdirectory(title="选一次一键分析的输出目录")
        if p:
            self.last_outdir = p
        return p or ""

    def _run_offline(self, cmd: list[str], label: str, mode: str = "offline") -> None:
        if self.proc:
            messagebox.showinfo("还在运行", "先等当前分析或导出/导入跑完。")
            return
        self._log_clear()
        self._log(f"$ {' '.join(cmd)}\n\n", "dim")
        self.last_mode = mode
        self.offline_label = label
        self.started_at = time.time()
        self._busy(True)
        try:
            p = subprocess.Popen(
                cmd, cwd=str(ROOT), env=child_env(),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace", bufsize=1)
        except Exception as exc:                            # noqa: BLE001
            self._log(f"[!] 起不来：{exc}\n", "err")
            ctx = getattr(self, "pack_context", None)
            if ctx:
                self.last_outdir = str(ctx.get("old") or "")
                self.pack_context = None
            self._busy(False)
            self.pb.stop()
            self.pb.pack_forget()
            self.b_report_open.configure(state="normal" if self._find_report() else "disabled")
            messagebox.showerror(label + "失败", str(exc))
            return
        # Popen 在登记后才启动读线程：这样停止按钮从第一刻起就能拿到进程。
        self.proc = p

        def work() -> None:
            try:
                for line in p.stdout:                       # type: ignore[union-attr]
                    self.q.put(("line", line))
                self.q.put(("offline_done", p.wait()))
            except Exception as exc:                        # noqa: BLE001
                self.q.put(("line", f"[!] 读取输出失败：{exc}\n"))
                self.q.put(("offline_done", -1))

        threading.Thread(target=work, daemon=True).start()
        self.after(80, self._poll)

    def _finish_offline(self, code: int) -> None:
        self.proc = None
        if getattr(self, "last_mode", "") == "special":
            self._busy(False)
            self.pb.stop()
            self.pb.pack_forget()
            secs = time.time() - getattr(self, "started_at", time.time())
            if code == 0:
                self._log(f"\n[+] 专项模型复核完成，用时 {secs:.0f} 秒\n", "ok")
            else:
                self._log(f"\n[!] 专项模型复核未完成（退出码 {code}），"
                          f"用时 {secs:.0f} 秒\n", "err")
            self._after_special(code)
            return
        ctx = getattr(self, "pack_context", None)
        keep_child = bool(ctx and code != 0 and ctx.get("kind") == "resume"
                          and os.path.isfile(os.path.join(str(ctx.get("new") or ""),
                                                         "run.json")))
        if ctx and code != 0 and not keep_child:
            # 建包/恢复失败：回到上一份可用归档。
            self.last_outdir = str(ctx.get("old") or "")
            self.last_mode = "archive"
            self.pack_context = None
            ctx = None
        self._busy(False)
        self.pb.stop()
        self.pb.pack_forget()
        label = getattr(self, "offline_label", "离线操作")
        secs = time.time() - getattr(self, "started_at", time.time())
        self.b_report_open.configure(state="normal" if self._find_report() else "disabled")
        if code == 0:
            self._log(f"\n[+] {label}完成，用时 {secs:.0f} 秒\n", "ok")
            self.status.set(f"{label}完成：{self.last_outdir}")
            self.b_open.configure(state="normal")
            if ctx and ctx.get("kind") != "resume":
                bundle = None
                try:
                    found = sorted(Path(str(ctx.get("new") or "")).glob("rv64-*.tar.gz"))
                    bundle = found[0] if found else None
                except OSError:
                    bundle = None
                if bundle:
                    self._log(f"[+] 参考板包：{bundle}\n", "ok")
                    self._log("    复制到 Ubuntu VM，解包后运行："
                              "sh run.sh --temu <temu路径> --out ../result.tar.gz；"
                              "再回到这里点「导入观察结果」。\n", "dim")
                    self.status.set(f"等待 VM 回传：{bundle.name}")
                    try:
                        self.clipboard_clear()
                        self.clipboard_append(str(bundle))
                    except tk.TclError:
                        pass
            self.pack_context = None
        else:
            self._log(f"\n[!] {label}失败（退出码 {code}），用时 {secs:.0f} 秒\n", "err")
            if keep_child:
                self.status.set(f"{label}未完全完成：子归档已保留，可打开报告查看")
                self.pack_context = None
                messagebox.showwarning(label + "未完全完成",
                                       "主机分析没有全部完成，但子归档已保留；"
                                       "可以打开报告查看已产出的部分。")
            else:
                self.status.set(f"{label}失败：看上面的日志")
                messagebox.showerror(label + "失败", "看日志窗口里的最后几行。")
                self.pack_context = None
        # 子归档没有候选；回到父归档失败时重新启用父归档的候选按钮。
        self._refresh_recover_state()

    def _pack_reference(self) -> None:
        """为 TinyEMU RV64 参考板建包；复用离线任务、停止、导入和分享控件。"""
        if self.proc:
            messagebox.showinfo("还在运行", "先等当前分析或导出/导入跑完。")
            return
        assets = filedialog.askopenfilename(
            title="选择 diskimage-linux-riscv-2018-09-23.tar.gz",
            filetypes=[("TinyEMU 磁盘镜像", "*.tar.gz"), ("所有文件", "*.*")])
        if not assets:
            return
        parent = filedialog.askdirectory(title="选择 RV64 参考板输出父目录")
        if not parent:
            return
        base = Path(parent) / ("rv64-ref-" + time.strftime("%Y%m%d-%H%M%S"))
        outdir = base
        n = 1
        while outdir.exists():
            outdir = base.with_name(base.name + f"-{n}")
            n += 1
        old = self.last_outdir
        self.pack_context = {"old": old, "new": str(outdir)}
        self.last_outdir = str(outdir)
        self.status.set("正在创建 RV64 参考板包…")
        self._run_offline(
            [sys.executable, "-m", "fwmap", "observation", "pack-reference",
             assets, str(outdir)],
            "创建 RV64 参考板包")

    def _export_observation(self) -> None:
        outdir = self._offline_dir()
        if not outdir:
            return
        default = os.path.join(outdir, "observation-bundle.tar.gz")
        path = filedialog.asksaveasfilename(
            title="保存离线动态观察包",
            defaultextension=".tar.gz",
            initialdir=outdir, initialfile=os.path.basename(default),
            filetypes=[("tar.gz", "*.tar.gz"), ("所有文件", "*.*")])
        if not path:
            return
        self._run_offline(
            [sys.executable, "-m", "fwmap", "observation", "pack",
             outdir, "-o", path],
            "导出观察包")

    def _share_observation(self) -> None:
        outdir = self._offline_dir()
        if not outdir:
            return
        default = os.path.join(outdir, "share.zip")
        path = filedialog.asksaveasfilename(
            title="保存可分享报告",
            defaultextension=".zip",
            initialdir=outdir, initialfile=os.path.basename(default),
            filetypes=[("ZIP", "*.zip"), ("所有文件", "*.*")])
        if not path:
            return
        self._run_offline(
            [sys.executable, "-m", "fwmap", "observation", "share",
             outdir, "-o", path],
            "导出可分享报告")

    def _import_observation(self) -> None:
        outdir = self._offline_dir()
        if not outdir:
            return
        path = filedialog.askopenfilename(
            title="选择 VM 回传的 observation-result-*.tar.gz",
            initialdir=outdir,
            filetypes=[("tar.gz", "*.tar.gz"), ("所有文件", "*.*")])
        if not path:
            return
        self._run_offline(
            [sys.executable, "-m", "fwmap", "observation", "attach",
             outdir, path],
            "导入观察结果")

    def _stop(self) -> None:
        p = self.proc
        if not p:
            return
        self._log("\n[!] 正在停止…\n", "err")
        try:
            if os.name == "nt":
                # 只杀这一棵进程树：Ghidra 会再起 java 子进程，光 terminate 杀不干净
                subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"],
                               capture_output=True)
            else:
                p.terminate()
        except Exception:                                   # noqa: BLE001
            pass

    def _poll(self) -> None:
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "line":
                    tag = "dim"
                    if payload.startswith(("[!]", "[x]", "Traceback", "ERROR")):
                        tag = "err"
                    elif payload.startswith("[+]"):
                        tag = "ok"
                    elif payload.startswith("[*]"):
                        tag = "info"
                    self._log(payload, tag)
                    self.status.set(payload.strip()[:120] or self.status.get())
                elif kind == "offline_done":
                    self._finish_offline(int(payload))
                    return
                else:
                    self._finish(payload)
                    return
        except queue.Empty:
            pass
        self.after(120, self._poll)

    def _finish(self, code: int) -> None:
        self.proc = None
        self._busy(False)
        self.pb.stop()
        self.pb.pack_forget()
        secs = time.time() - self.started_at
        report = self._find_report()
        # 记下本次归档的运行号：之后打开候选/恢复前会比较，避免拿到别的运行的候选。
        try:
            with open(os.path.join(self.last_outdir or "", "run.json"),
                      encoding="utf-8-sig") as fh:
                self.last_run_id = str(json.load(fh).get("run_id") or "")
        except (OSError, ValueError):
            self.last_run_id = ""
        # doctor 的退出码 1 表示「有缺项」，不是失败 —— 别把红色警告当成程序崩了
        missing = self.last_mode == "doctor" and code == 1
        # 部分完成也会返回非零，但报告是有的：按「部分完成」说，别只说退出码
        partial = (code != 0 and not missing and bool(report)
                   and self._run_status() == "部分完成")
        if code == 0 or missing or partial:
            if partial:
                tail = "（部分完成：有的阶段没跑完，报告里已标出）"
            else:
                tail = "（有缺项，看上面的 [MISS] 行）" if missing else ""
            where = f"。输出在 {self.last_outdir}" if self.last_outdir else ""
            self.status.set(
                f"{'部分完成' if partial else '完成'}，用时 {secs:.0f} 秒{tail}{where}")
            self._log(f"\n[+] {'部分完成' if partial else '完成'}，"
                      f"用时 {secs:.0f} 秒{tail}\n",
                      "err" if (missing or partial) else "ok")
            if report:
                self._log(f"[+] 报告：{report}\n", "ok")
        else:
            self.status.set(f"退出码 {code}，用时 {secs:.0f} 秒 —— 看上面的日志")
            self._log(f"\n[!] 退出码 {code}\n", "err")
            # Windows 上原生崩溃的退出码，光看数字没法猜。最常见的那个其实是内存不够：
            # 加载大模型时 PyTorch/bitsandbytes 不抛异常，直接访问违例杀掉进程。
            hint = {
                3221225477: ("0xC0000005 访问违例。加载大模型时内存不足最常见 —— "
                             "换小一点的模型（同目录的 1.5B），或者不勾「用本地模型复核」。"),
                3221225725: "0xC00000FD 栈溢出。",
                3221225781: "0xC0000135 找不到 DLL —— agent 依赖没装好（torch/bitsandbytes）。",
            }.get(code)
            if hint:
                self._log(f"    {hint}\n", "err")
        self.b_report_open.configure(state="normal" if report else "disabled")

        # 解包失败但保留了候选：把下一步直接放在状态栏，不让用户猜。
        ctx = self._refresh_recover_state()
        if ctx:
            total = sum(int(c.get("file_count") or 0) for c in ctx["candidates"])
            self._log(f"\n[i] 解包未完成，但已保留 {total} 个文件、"
                      f"{len(ctx['candidates'])} 个候选目录。点「继续主机分析…」选一个。\n",
                      "info")
            self.status.set(f"解包未完成：已保留 {len(ctx['candidates'])} 个候选目录，"
                            "点「继续主机分析…」选择")
        elif self.last_mode in ("auto", "report") and report:
            self.b_recover.configure(state="disabled")

        # 跑完给一个明确的结束点：以前只出 survey.json，屏幕上就几行滚动的字，
        # 新手不知道已经好了。
        if self.last_mode == "auto" and report:
            self._show_summary()
        if code != 0 and not partial:
            self._cleanup_empty_run()

    def _cleanup_empty_run(self) -> None:
        """这次什么都没产出（崩了/秒退），别留一个空目录占着位置。"""
        if not self.last_outdir:
            return
        try:
            p = Path(self.last_outdir)
            if p.is_dir() and not any(p.rglob("*")):
                p.rmdir()
                self._log(f"[i] 这次没有产出文件，空目录已删除：{p.name}\n", "dim")
                self.last_outdir = ""
        except OSError:
            pass

    def _tidy_out(self, hours: int = 1) -> None:
        """清掉老的空目录（只删空的、且创建超过 N 小时的）。

        为什么要按时间筛：正在跑的分析会先建目录、最后才写文件，
        这时候它看起来就是空的 —— 不能顺手删掉。
        """
        removed = 0
        try:
            for p in OUT_DIR.iterdir() if OUT_DIR.is_dir() else []:
                if not p.is_dir():
                    continue
                try:
                    age_h = (time.time() - p.stat().st_mtime) / 3600
                except OSError:
                    continue
                if age_h < hours:
                    continue
                try:
                    if not any(p.rglob("*")):
                        p.rmdir()
                        removed += 1
                except OSError:
                    pass
        except OSError:
            return
        if removed:
            self._log(f"[i] 清掉了 {removed} 个历史空目录\n", "dim")

    def _summary_text(self) -> str:
        """从 survey.json 取结论，拼成能直接读的一段话。"""
        path = Path(self.last_outdir) / "survey.json" if self.last_outdir else None
        if not path or not path.exists():
            return ""
        try:
            with open(path, encoding="utf-8-sig") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return ""
        lines = [str(x) for x in (data.get("lines") or [])]
        if not lines:
            return ""
        return ("\n".join("· " + x for x in lines)
                + "\n\n（「打开报告」能看这一页；逐条链的明细用「完整报告」。）")

    def _completion_text(self) -> tuple[str, str]:
        """跑完说什么：完成与部分完成分开，不写死首页节号。"""
        data: dict = {}
        if self.last_outdir:
            try:
                with open(Path(self.last_outdir) / "run.json", encoding="utf-8-sig") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                data = {}
        status = str(data.get("status") or "")
        if status == "completed":
            return ("分析完成",
                    "报告已经生成。\n\n"
                    "点右下角「打开报告」打开体检首页；想结束这次体检，"
                    "把整个输出目录保存下来就行。")
        if status in ("partial", "failed"):
            label = {"unpack": "解包", "triage": "静态分析",
                     "components": "组件识别", "summary": "体检首页"}
            stages = data.get("stages") or []
            done = [label.get(str(s.get("name")), str(s.get("name")))
                    for s in stages if s.get("ok")]
            miss = [label.get(str(s.get("name")), str(s.get("name")))
                    for s in stages if not s.get("ok")]
            text = "本次没有全部完成。\n\n"
            if done:
                text += "已产出：" + "、".join(done) + "。\n"
            if miss:
                text += "未完成：" + "、".join(miss) + "。\n"
            text += "\n已经生成的部分仍可打开；未完成的阶段没有结果，不代表没有问题。"
            return ("部分完成", text)
        return ("分析结束", "")

    def _show_summary(self) -> None:
        text = self._summary_text()
        title = "分析完成"
        if not text:
            title, text = self._completion_text()
        if not text:
            return
        self._log("\n" + text + "\n", "ok")
        try:
            messagebox.showinfo(title, text)
        except tk.TclError:
            pass

    def _find_report(self) -> str:
        """只认**本次运行**在输出目录顶层写出的首页（不递归，见模块级函数）。"""
        # 离线/打开归档/恢复处理已有归档，导出和重复导入都可能保留原首页的修改时间。
        archived = getattr(self, "last_mode", "") in ("offline", "archive", "resume")
        return find_run_report(self.last_outdir, 0.0 if archived else getattr(self, "started_at", 0.0))

    def _run_status(self) -> str:
        return read_run_status(self.last_outdir)

    def _busy(self, running: bool) -> None:
        state = "disabled" if running else "normal"
        for b in (self.b_auto, self.b_report, self.b_doctor, self.b_vm,
                  self.b_pack, self.b_attach, self.b_share, self.b_pack_ref,
                  self.b_archive, self.b_recover):
            b.configure(state=state)
        self.b_stop.configure(state="normal" if running else "disabled")
        self.b_open.configure(state="normal" if self.last_outdir else "disabled")
        if running:
            self.b_report_open.configure(state="disabled")
            self.pb.pack(fill="x", pady=(12, 6), before=self.log.master)
            self.pb.start(12)
        elif getattr(self, "recover_context", None):
            self.b_recover.configure(state="normal")
        self._sync_special_buttons()

    def _open_out(self) -> None:
        if not self.last_outdir or not os.path.isdir(self.last_outdir):
            return
        try:
            os.startfile(self.last_outdir)                  # type: ignore[attr-defined]
        except AttributeError:
            subprocess.run(["xdg-open", self.last_outdir])
        except Exception:                                   # noqa: BLE001
            messagebox.showinfo("输出目录", self.last_outdir)

    def _open_report(self) -> None:
        path = self._find_report()
        if not path:
            return
        try:
            os.startfile(path)                              # type: ignore[attr-defined]
        except AttributeError:
            subprocess.run(["xdg-open", path])
        except Exception:                                   # noqa: BLE001
            messagebox.showinfo("报告路径", path)

    # ---------------------------------------------------------------- 日志
    def _log(self, text: str, tag: str = "") -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text, tag)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _log_clear(self) -> None:
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")


def run(argv=None) -> int:
    try:
        app = App()
    except tk.TclError as e:
        print(f"[!] 打不开窗口（{e}）。没有图形环境时请用命令行：python -m fwmap autopilot <rootfs>")
        return 2
    if argv:
        app.target.set(str(argv[0]))
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(run(sys.argv[1:]))
