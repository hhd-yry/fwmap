"""R14-M3 项目记录与中断恢复：只读聚合输出目录，不写归档。

- 按输入把同项目的多次运行分组；每次运行保留独立 run_id，旧记录不被覆盖。
- 从 run.json 的 stages/status/files 与解包诊断推导“最后确认完成的阶段、已保存材料、
  未完成项、可选下一步”；读不到就写“未记录”，不猜。
- 外部材料状态来自 run.json 的 offline_export/offline_import 与 executions 收据：
  等待导入、已收到、执行次数；重复导入不增加执行收据，错误归属由导入层拒绝。
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Iterable

MAX_RUN_BYTES = 2 * 1024 * 1024
MAX_REPORT_BYTES = 64 * 1024 * 1024

STATUS_TEXT = {
    "completed": "已完成", "partial": "部分完成", "failed": "失败",
    "pending": "待处理", "running": "运行中", "cancelled": "已取消",
    "canceled": "已取消", "stopped": "已停止",
}
STAGE_TITLES = {
    "unpack": "解包", "static": "静态分析", "vm": "运行观察",
    "web": "网页服务", "report": "报告", "model": "模型复核",
    "summary": "结论", "doctor": "环境检查", "offline": "离线观察",
}
ACTION_LABELS = {
    "view_record": "查看本次记录",
    "open_report": "打开报告（只读）",
    "recover": "继续主机分析（新归档）",
    "new_run": "另开一次任务",
    "import_external": "导入外部结果…",
}
REPORT_NAMES = ("体检报告.html", "report.html")


def classify_import_text(text: str, code: int = 0) -> dict:
    """把 observation attach 的控制台输出归成用户能行动的提示。

    只做提示分类，不改变导入结果；真正的归属/重复校验在导入层。
    识别不了时返回 unknown，不按猜测显示“成功/失败”。
    """
    # 跳过 `$ 命令…` 回显行：参数里可能带目录名/结果包名，不能当输出判断。
    content = "\n".join(
        line for line in str(text or "").splitlines()
        if not line.lstrip().startswith("$ "))
    low = content.lower()
    duplicate_markers = ("已经导入过", "未重复写入", "duplicate",
                         "未重复计数")
    ownership_markers = ("另一次运行", "拒绝覆盖", "执行记录冲突",
                         "摘要已变化", "不属于当前", "归属不符",
                         "导出清单属于", "执行编号对应了不同结果",
                         "目标程序摘要已变化")
    publish_markers = ("结果已接收，但首页发布失败", "首页发布失败")
    if any(marker in content for marker in publish_markers):
        return {
            "kind": "publish_failed",
            "tag": "err",
            "text": ("已接收外部结果，但首页发布失败：外部材料已写入当前运行，"
                     "首页尚未更新；修复后重试同一结果包即可续传。不要当作"
                     "重复导入或完全成功。"),
        }
    if any(marker in content or marker in low for marker in ownership_markers):
        return {
            "kind": "ownership",
            "tag": "err",
            "text": ("归属不符/执行记录冲突：导入层已拒绝；当前结果未变，"
                     "原报告仍可打开。请核对运行号/导出清单/结果包。"),
        }
    if code != 0:
        return {
            "kind": "error",
            "tag": "err",
            "text": ("导入未完成（退出码非 0）：请查看运行日志；"
                     "未自动替换已有结果。"),
        }
    if any(marker in content or marker in low for marker in duplicate_markers):
        return {
            "kind": "duplicate",
            "tag": "info",
            "text": ("重复导入：这次结果已经导入过，未重复写入；"
                     "执行收据与当前结果未变，原报告仍可打开。"),
        }
    received_markers = ("已导入离线观察结果", "已补发布", "已收到外部结果")
    if any(marker in content for marker in received_markers):
        return {
            "kind": "received",
            "tag": "ok",
            "text": ("已收到外部材料：当前报告已补充；"
                     "初次阶段记录与后续观察同时保留。"),
        }
    return {"kind": "unknown", "tag": "dim", "text": ""}


@dataclass(frozen=True)
class ExternalMaterials:
    status: str = "none"          # none / waiting / received / publish_failed
    status_text: str = "未导出外部材料"
    bundle_id: str = ""
    exported_at: str = ""
    execution_id: str = ""
    imported_at: str = ""
    executions: int | None = None
    observations: int | None = None


@dataclass
class RunRecord:
    folder: Path
    run_id: str
    input: str
    input_label: str
    input_available: bool
    kind: str
    started_at: str
    finished_at: str
    status: str
    status_text: str
    stages: list[dict] = field(default_factory=list)
    last_stage: str = "未记录"
    unfinished: list[str] = field(default_factory=list)
    report: str = ""
    report_readable: bool = False
    materials: list[str] = field(default_factory=list)
    missing_materials: list[str] = field(default_factory=list)
    recovery_candidates: int = 0
    external: ExternalMaterials = field(default_factory=ExternalMaterials)
    next_actions: list[str] = field(default_factory=list)
    run_sha256: str = ""
    unpack_sha256: str = ""
    notes: list[str] = field(default_factory=list)

    def stage_text(self) -> str:
        return " · ".join(
            f"{STAGE_TITLES.get(str(s.get('name')), str(s.get('name')))}"
            f"{_stage_result(s)}"
            for s in self.stages if isinstance(s, dict)
        ) or "未记录"

    def material_text(self) -> str:
        if not self.materials and not self.missing_materials:
            return "未记录"
        present = "、".join(self.materials) if self.materials else "无"
        if self.missing_materials:
            return present + "；缺：" + "、".join(self.missing_materials)
        return present

    def external_text(self) -> str:
        return self.external.status_text

    def state_line(self) -> str:
        return (f"运行号：{self.run_id or '未记录'}　状态：{self.status_text}　"
                f"开始：{self.started_at or '未记录'}　最后完成阶段：{self.last_stage or '未记录'}")

    def next_action_text(self) -> str:
        return "、".join(ACTION_LABELS.get(key, key) for key in self.next_actions) or "无"


@dataclass
class ProjectRecord:
    label: str
    input_key: str
    input: str
    runs: list[RunRecord] = field(default_factory=list)

    @property
    def latest(self) -> RunRecord | None:
        return self.runs[0] if self.runs else None

    @property
    def run_count(self) -> int:
        return len(self.runs)

    @property
    def project_id(self) -> str:
        """稳定、不可逆的项目号；不暴露本机绝对路径。"""
        digest = hashlib.sha1(self.input_key.encode("utf-8")).hexdigest()[:8].upper()
        return "P-" + digest

    def status_text(self) -> str:
        latest = self.latest
        if latest is None:
            return "未记录"
        return latest.status_text

    def summary(self) -> str:
        latest = self.latest
        if latest is None:
            return "没有可读运行记录"
        return (f"{self.run_count} 次运行 · 最新 {latest.started_at or '未记录'} · "
                f"{latest.status_text} · 最后完成：{latest.last_stage}")


def _plain_file(path: Path, limit: int) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    return stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit


def _read_run(folder: Path) -> tuple[dict, str]:
    path = folder / "run.json"
    if not _plain_file(path, MAX_RUN_BYTES):
        return {}, ""
    try:
        data = path.read_bytes()
        parsed = json.loads(data.decode("utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return {}, ""
    if not isinstance(parsed, dict):
        return {}, ""
    return parsed, hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class ReportSnapshot:
    """仅在内存中保留选中报告的路径和内容摘要。"""

    path: str
    sha256: str
    run_sha256: str


def report_snapshot(folder: Path, report: str, *, cancelled=None) -> ReportSnapshot | None:
    """分块读取选中的顶层文件，读取后再核对文件状态和运行清单。"""
    from desk.workspace_ui import _safe_dir
    if not report or not folder:
        return None
    try:
        folder = Path(folder).absolute()
        path = Path(report).absolute()
        if (path.parent != folder or path.name not in REPORT_NAMES or not _safe_dir(folder)
                or not _plain_file(path, MAX_REPORT_BYTES)):
            return None
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            before = os.fstat(handle.fileno())
            remaining = before.st_size
            if not stat.S_ISREG(before.st_mode) or not 0 < remaining <= MAX_REPORT_BYTES:
                return None
            while remaining:
                if cancelled is not None and cancelled():
                    return None
                block = handle.read(min(remaining, 256 * 1024))
                if not block:
                    return None
                digest.update(block)
                remaining -= len(block)
            after = path.lstat()
            if (handle.read(1) or not os.path.samestat(before, after)
                    or (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns)):
                return None
        # 清单在读取正文期间也可能被更新。快照与选择时的清单一并比较。
        _, run_sha = _read_run(folder)
        return ReportSnapshot(str(path), digest.hexdigest(), run_sha) if run_sha else None
    except (OSError, ValueError, TypeError, OverflowError):
        return None


def readable_report(folder: Path) -> str:
    """手动浏览记录时共用的顶层报告选择顺序。不用于按任务时间过滤。"""
    for name in REPORT_NAMES:
        path = folder / name
        if _plain_file(path, MAX_REPORT_BYTES):
            try:
                with open(path, "rb") as handle:
                    if handle.read(1):
                        return str(path)
            except OSError:
                continue
    return ""


def _label(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return "未命名"
    tail = text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return "".join(ch for ch in tail if ch >= " ")[:120] or "未命名"


def _canonical_input(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return os.path.normcase(os.path.normpath(os.path.abspath(text)))
    except (OSError, ValueError):
        return text


def _execution_count(folder: Path) -> int | None:
    from desk.workspace_ui import _safe_dir
    execution = folder / "offline" / "executions"
    try:
        if not _safe_dir(execution):
            return None
        return sum(1 for path in execution.iterdir()
                   if path.suffix == ".json" and _plain_file(path, MAX_RUN_BYTES))
    except OSError:
        return None


def _external(folder: Path, run: dict) -> ExternalMaterials:
    exported = run.get("offline_export") if isinstance(run.get("offline_export"), dict) else {}
    imported = run.get("offline_import") if isinstance(run.get("offline_import"), dict) else {}
    exports = _execution_count(folder)
    if imported.get("execution_id"):
        observations = run.get("offline_observations")
        observations = len(observations) if isinstance(observations, list) else None
        obs_text = f"{observations} 条" if observations is not None else "未记录"
        receipt_text = f"{exports} 份" if exports is not None else "无法核对"
        if str(run.get("observation_status") or "") == "publish_failed":
            detail = (f"已接收外部结果，但首页发布失败（执行编号 "
                      f"{imported.get('execution_id')}；观察 {obs_text}；"
                      f"执行收据 {receipt_text}；修复后可重试同一结果包续传）")
            return ExternalMaterials(
                status="publish_failed", status_text=detail,
                bundle_id=str(imported.get("bundle_id") or exported.get("bundle_id") or ""),
                exported_at=str(exported.get("exported_at") or ""),
                execution_id=str(imported.get("execution_id") or ""),
                imported_at=str(imported.get("imported_at") or ""),
                executions=exports, observations=observations)
        detail = (f"已收到外部结果（执行编号 {imported.get('execution_id')}，"
                  f"导入于 {imported.get('imported_at') or '未记录'}；"
                  f"观察 {obs_text}；执行收据 {receipt_text}）")
        return ExternalMaterials(
            status="received", status_text=detail,
            bundle_id=str(imported.get("bundle_id") or exported.get("bundle_id") or ""),
            exported_at=str(exported.get("exported_at") or ""),
            execution_id=str(imported.get("execution_id") or ""),
            imported_at=str(imported.get("imported_at") or ""),
            executions=exports, observations=observations)
    if exported.get("bundle_id"):
        detail = (f"等待外部结果（已导出观察包 {exported.get('bundle_id')}，"
                  f"导出于 {exported.get('exported_at') or '未记录'}；尚未导入回传件）")
        return ExternalMaterials(
            status="waiting", status_text=detail,
            bundle_id=str(exported.get("bundle_id") or ""),
            exported_at=str(exported.get("exported_at") or ""),
            executions=exports)
    return ExternalMaterials()


def _stage_result(stage: dict) -> str:
    ok = stage.get("ok")
    if not isinstance(ok, bool):
        return "无法核对"
    return "完成" if ok else "未完成"


INVALID_DIRECTORIES = "候选目录清单不完整或目录不可用，已停用恢复。仍可查看记录。"


def _valid_directory_list(folder: Path, items: object) -> bool:
    """整份清单须可显示且能定位到归档内实际存在的目录。"""
    from desk.workspace_ui import _safe_dir
    if not isinstance(items, list):
        return False
    seen = set()
    for item in items:
        if not isinstance(item, dict):
            return False
        key, rel = item.get("id"), item.get("relpath")
        if type(key) not in (str, int) or not isinstance(rel, str):
            return False
        key = str(key)
        if (not key or key != key.strip() or not key.isprintable() or key in seen
                or not rel or rel != rel.strip() or not rel.isprintable()):
            return False
        seen.add(key)
        count = item.get("file_count", 0)
        if type(count) is not int or count < 0:
            return False
        if any(not isinstance(item.get(k) or "", str) for k in ("tool", "reason")):
            return False
        parts = rel.replace("\\", "/").split("/")
        if any(p in ("", ".", "..") or ":" in p for p in parts):
            return False
        if not _safe_dir(folder.joinpath(*parts)):
            return False
    return True


def directory_list(folder: Path, run: dict) -> tuple[list, str, str]:
    """返回可用列表、独立清单摘要和提示。独立清单损坏时禁止退回过期内嵌值。"""
    sidecar = folder / "unpack.json"
    digest = ""
    try:
        try:
            sidecar.lstat()
        except FileNotFoundError:
            unpack = run.get("unpack", {})
        else:
            if not _plain_file(sidecar, MAX_RUN_BYTES):
                return [], "", INVALID_DIRECTORIES
            raw = sidecar.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            unpack = json.loads(raw.decode("utf-8-sig"))
        if not isinstance(unpack, dict):
            return [], digest, INVALID_DIRECTORIES
        if unpack.get("ok") is True or "candidates" not in unpack:
            return [], digest, ""
        items = unpack["candidates"]
        if unpack.get("ok") is False and _valid_directory_list(folder, items):
            return items, digest, ""
    except (OSError, ValueError, RecursionError, OverflowError):
        pass
    return [], digest, INVALID_DIRECTORIES


def _status_of(run: dict) -> tuple[str, str]:
    raw = run.get("status")
    raw = raw if isinstance(raw, str) else ""
    return raw, STATUS_TEXT.get(raw, raw or "未记录")


def _is_unfinished_status(raw: str) -> bool:
    return raw in ("running", "partial", "failed", "pending", "cancelled",
                   "canceled", "stopped")


def _build_run(folder: Path, run: dict, run_sha: str) -> RunRecord:
    raw_status, status_text = _status_of(run)
    raw_stages = run.get("stages")
    stages = ([s for s in raw_stages if isinstance(s, dict)]
              if isinstance(raw_stages, list) else [])
    last_stage = "未记录"
    for stage in stages:
        if stage.get("ok") is True:
            last_stage = STAGE_TITLES.get(str(stage.get("name")),
                                          str(stage.get("name") or "未记录"))
    unfinished: list[str] = []
    for stage in stages:
        if stage.get("ok") is False:
            unfinished.append(STAGE_TITLES.get(str(stage.get("name")),
                                               str(stage.get("name") or "未记录")))
    if raw_status == "running":
        unfinished.append("清单仍为运行中（可能仍在运行，或上次未正常收尾）")
    elif _is_unfinished_status(raw_status) and not unfinished:
        unfinished.append(status_text)
    report = readable_report(folder)
    report_ok = bool(report)
    materials: list[str] = []
    missing: list[str] = []
    optional = (
        ("解包诊断", folder / "unpack.json"),
        ("离线导出清单", folder / "offline" / "export.json"),
        ("外部结果", folder / "offline" / "result.json"),
    )
    if (folder / "run.json").is_file():
        materials.append("运行清单")
    else:
        missing.append("运行清单")
    report_present = any((folder / name).is_file() for name in REPORT_NAMES)
    if report_ok:
        materials.append("报告")
    elif report_present:
        materials.append("报告（不可读）")
    else:
        missing.append("报告")
    for name, path in optional:
        if path.is_file():
            materials.append(name)
    reviews = folder / "reviews"
    if reviews.is_dir():
        materials.append("专项复核记录")
    entries, unpack_sha, warning = directory_list(folder, run)
    external = _external(folder, run)
    input_path = str(run.get("input") or "")
    input_available = bool(input_path) and os.path.exists(input_path)
    next_actions = ["view_record"]
    if report_ok:
        next_actions.append("open_report")
    if entries:
        next_actions.append("recover")
    if input_available:
        next_actions.append("new_run")
    if external.status in ("waiting", "publish_failed"):
        next_actions.append("import_external")
    kind = "分析报告"
    if run.get("mode") == "rv64-reference":
        kind = "RV64 参考板"
    elif run.get("mode") == "vm-only":
        kind = "运行检查"
    elif run.get("host_only") is True:
        kind = "主机报告"
    elif run.get("host_only") is False or run.get("mode") == "auto":
        kind = "分析报告"
    notes: list[str] = [warning] if warning else []
    if external.status == "waiting":
        notes.append("等待外部材料：回传后导入，初始阶段结果保留。")
    elif external.status == "received":
        notes.append("外部材料已补充：初次阶段记录和后续观察应同时可见。")
    elif external.status == "publish_failed":
        notes.append("外部结果已接收，但首页发布失败；修复后可重试同一结果包续传，"
                     "初次阶段记录保留。")
    if not report_ok:
        notes.append("当前没有可读报告；可查看已有材料或另开一次任务。")
    return RunRecord(
        folder=folder, run_id=str(run.get("run_id") or ""),
        input=input_path, input_label=_label(run.get("input")),
        input_available=input_available, kind=kind,
        started_at=str(run.get("started_at") or ""),
        finished_at=str(run.get("finished_at") or ""),
        status=raw_status, status_text=status_text,
        stages=stages, last_stage=last_stage, unfinished=unfinished,
        report=report, report_readable=report_ok,
        materials=materials, missing_materials=missing,
        recovery_candidates=len(entries), unpack_sha256=unpack_sha,
        external=external,
        next_actions=next_actions, run_sha256=run_sha, notes=notes)


def read_run_record(folder: Path) -> RunRecord | None:
    """重新核对所选目录，不用可能重复或缺失的运行号反查目录。"""
    from desk.workspace_ui import _safe_dir
    try:
        folder = folder.absolute()
        if not _safe_dir(folder):
            return None
        run, digest = _read_run(folder)
        return _build_run(folder, run, digest) if run else None
    except (OSError, ValueError, RecursionError):
        return None


PROJECT_LIMIT = 200


@dataclass(frozen=True)
class ProjectWindow:
    projects: list[ProjectRecord]
    has_older: bool = False
    skipped: int = 0


def scan_projects(roots: Iterable, *, limit: int = PROJECT_LIMIT) -> list[ProjectRecord]:
    """保留只需要项目列表的调用方式。"""
    return scan_project_window(roots, limit=limit).projects


def scan_project_window(roots: Iterable, *, limit: int = PROJECT_LIMIT) -> ProjectWindow:
    """只多取一行判断是否截断。上限针对运行记录，先截取再按输入分组。"""
    if limit <= 0:
        return ProjectWindow([])
    from desk.workspace_ui import recent_records
    rows = recent_records(list(roots), limit=limit + 1)
    skipped = 0
    groups: dict[str, ProjectRecord] = {}
    for row in rows[:limit]:
        record = read_run_record(Path(row["path"]))
        if record is None:
            skipped += 1
            continue
        folder = record.folder
        key = _canonical_input(record.input) or f"unknown:{folder}"
        project = groups.get(key)
        if project is None:
            project = ProjectRecord(
                label=record.input_label, input_key=key, input=record.input)
            groups[key] = project
        project.runs.append(record)
        if record.input_label != "未命名" and project.label == "未命名":
            project.label = record.input_label
    # recent_records 已按实际时间戳降序排列，保留首次出现的项目顺序。
    # 再按带时区的原始字符串排序会改变最新一次运行。
    return ProjectWindow(list(groups.values()), len(rows) > limit, skipped)
