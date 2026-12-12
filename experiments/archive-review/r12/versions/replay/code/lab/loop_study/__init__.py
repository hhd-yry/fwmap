# -*- coding: utf-8 -*-
"""lab.loop_study —— R6 可回放工具包（历史回放 + 实时宿主运行 + 评分 + 对照页）。

模块划分：
- cases     统一用例（R5 离线题库 / 真实归档冻结 / 新24 / 固定证据）
- prompts   逐字复用 R5 协议常量（round5_prompts.py），并冻结 B+ 复核提示
- backends  Qwen(adapter-r5) / Ouro(depth=2/4，占位) / Fake(自测)
- run       宿主会话、恢复键、原子写、manifest 冻结、pairs.csv、显存
- score     独立评分（R5 历史口径可复算 / R6 严格口径）
- compare   离线 compare.html（双栏按题号对齐、证据弹层、筛选）
- replay    历史回放（R5 acceptance/runs + scores.json + gate.json），生成
            out/loop-study/replay-r5/compare.html 与 replay-check.json

本包只写 lab/loop_study/ 与 out/loop-study/replay*；不改 fwmap/ 产品代码。
所有大文件读写都显式 UTF-8，并给出清晰报错。
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

__version__ = "0.1.0"
SCHEMA = 1

# 本机固定路径（PLAN.md 冻结）
REPO_DIR = Path(r"C:\deepseek\fwmap-tool")
R5_DEFAULT = Path(os.environ.get("LOOP_STUDY_R5_DIR",
                                 r"C:\deepseek\qwen7b-round5-20261209"))
R3_DEFAULT = Path(os.environ.get("LOOP_STUDY_R3_DIR",
                                 r"C:\deepseek\qwen7b-round3-20261208"))
R6_WORK = Path(r"C:\deepseek\work\r6")
QWEN_BASE_DEFAULT = Path(r"C:\deepseek\tools\models\Qwen2.5-Coder-7B-Instruct")
QWEN_ADAPTER_DEFAULT = R5_DEFAULT / "training" / "adapter-r5"
NEW24_DEFAULT = R6_WORK / "accept" / "new24-cases.jsonl"
NEW24_KEYS_DEFAULT = R6_WORK / "accept" / "new24-keys.json"
FIXED_DEFAULT = R6_WORK / "accept" / "fixed-evidence-cases.json"
FIXED_KEYS_DEFAULT = R6_WORK / "accept" / "fixed-evidence-keys.json"
OURO_BACKEND_MD = R6_WORK / "ouro" / "BACKEND.md"
# Ouro 本机快照/适配器约定（PLAN 3.2；冻结 manifest 记录这些路径与期望 SHA，
# 文件暂缺不阻塞冻结，运行到 O2/O4 时才校验并写 blocked_conditions）
OURO_ROOT = Path(r"C:\deepseek\fwmap-loop-r6")
OURO_SNAPSHOT_DEFAULT = OURO_ROOT / "models" / "Ouro-2.6B-1ed04250"
OURO_REVISION_DEFAULT = "1ed04250da1a9936042725d302e81c8fa2ab5abd"
OURO_ADAPTER_DEFAULT = OURO_ROOT / "adapters" / "ouro-r6-lora"
OURO_TEMPLATE_DEFAULT = R6_WORK / "ouro" / "ouro_template.py"
OUT_REPLAY_DEFAULT = REPO_DIR / "out" / "loop-study" / "replay-r5"

HISTORY_BANNER = "历史记录（2026-12-09 第五轮集中验收）"


class LoopStudyError(RuntimeError):
    """本工具的可读错误（带阶段与路径）。"""

    def __init__(self, message: str, stage: str = "", paths=None):
        self.stage = stage
        self.paths = [str(p) for p in (paths or [])]
        detail = message
        if self.paths:
            detail += "；路径：" + "；".join(self.paths)
        super().__init__(detail)

    def as_dict(self) -> dict:
        return {"error": str(self), "stage": self.stage, "paths": self.paths}


# ---------------------------------------------------------------- 编码/IO
def configure_stdio() -> None:
    """Windows 控制台/重定向默认 cp936，统一改 UTF-8，避免中文报错。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_json(obj) -> str:
    payload = json.dumps(obj, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"))
    return sha256_text(payload)


def sha256_file(path) -> str | None:
    p = Path(path)
    if not p.is_file():
        return None
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def file_meta(path) -> dict:
    p = Path(path)
    return {"path": str(p.resolve()) if p.exists() else str(p),
            "exists": p.is_file(),
            "bytes": p.stat().st_size if p.is_file() else None,
            "sha256": sha256_file(p)}


def load_json(path) -> dict:
    p = Path(path)
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except FileNotFoundError as exc:
        raise LoopStudyError(f"文件不存在：{p}", stage="read", paths=[p]) from exc
    except json.JSONDecodeError as exc:
        raise LoopStudyError(
            f"JSON 解析失败：{p}（第 {exc.lineno} 行第 {exc.colno} 列：{exc.msg}）",
            stage="read", paths=[p]) from exc
    except UnicodeDecodeError as exc:
        raise LoopStudyError(
            f"不是 UTF-8 文本：{p}（{exc.reason}）", stage="read", paths=[p]) from exc
    except OSError as exc:
        raise LoopStudyError(f"读取失败：{p}（{exc}）", stage="read",
                             paths=[p]) from exc


def load_jsonl(path) -> list:
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8-sig")
    except FileNotFoundError as exc:
        raise LoopStudyError(f"文件不存在：{p}", stage="read", paths=[p]) from exc
    except UnicodeDecodeError as exc:
        raise LoopStudyError(f"不是 UTF-8 文本：{p}（{exc.reason}）",
                             stage="read", paths=[p]) from exc
    except OSError as exc:
        raise LoopStudyError(f"读取失败：{p}（{exc}）", stage="read",
                             paths=[p]) from exc
    rows, bad = [], []
    for n, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            bad.append(f"第 {n} 行：{exc.msg}")
    if bad:
        raise LoopStudyError(f"JSONL 解析失败：{p}", stage="read",
                             paths=[p]) from ValueError("; ".join(bad[:5]))
    return rows


def dump_json_atomic(path, obj, *, indent: int = 1) -> Path:
    """写临时文件后原子替换（同目录），UTF-8，带清晰报错。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, ensure_ascii=False, indent=indent) + "\n"
    fd, tmp = tempfile.mkstemp(prefix="." + target.name + ".",
                               suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except OSError as exc:
        raise LoopStudyError(f"写入失败：{target}（{exc}）", stage="write",
                             paths=[target]) from exc
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return target


def write_text_atomic(path, text: str) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + target.name + ".",
                               suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except OSError as exc:
        raise LoopStudyError(f"写入失败：{target}（{exc}）", stage="write",
                             paths=[target]) from exc
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return target


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def git_state(repo_dir=None) -> dict:
    repo = Path(repo_dir or REPO_DIR)
    out = {"repo": str(repo), "commit": None, "branch": None, "dirty": None,
           "status_short": None, "error": None}
    try:
        def run(*args):
            return subprocess.run(["git", *args], cwd=str(repo),
                                  capture_output=True, text=True,
                                  encoding="utf-8", errors="replace",
                                  timeout=30)
        head = run("rev-parse", "HEAD")
        st = run("status", "--short", "--branch")
        if head.returncode == 0:
            out["commit"] = head.stdout.strip()
        if st.returncode == 0:
            lines = [ln for ln in st.stdout.splitlines() if ln.strip()]
            if lines:
                out["branch"] = lines[0].replace("## ", "").strip()
                out["status_short"] = lines[1:]
                out["dirty"] = bool(lines[1:])
            else:
                out["dirty"] = False
        if head.returncode != 0:
            out["error"] = (head.stderr or "").strip()[:400]
    except (OSError, subprocess.SubprocessError) as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


def pkg_version(name: str) -> str | None:
    try:
        from importlib import metadata
        return metadata.version(name)
    except Exception:                                            # noqa: BLE001
        return None


def safe_id(text: str, limit: int = 64) -> str:
    keep = []
    for ch in str(text):
        if ch.isalnum() or ch in "-_.":
            keep.append(ch)
        else:
            keep.append("-")
    out = "".join(keep).strip("-")
    while "--" in out:
        out = out.replace("--", "-")
    return out[:limit] or "case"


def quantile(values, q: float) -> float | None:
    """线性插值分位数（q 取 0..1），空列表返回 None。"""
    vals = sorted(float(v) for v in values if v is not None)
    if not vals:
        return None
    if len(vals) == 1:
        return round(vals[0], 3)
    pos = (len(vals) - 1) * q
    lo, hi = int(pos), min(int(pos) + 1, len(vals) - 1)
    frac = pos - lo
    return round(vals[lo] * (1 - frac) + vals[hi] * frac, 3)


def median(values) -> float | None:
    return quantile(values, 0.5)


def ensure_repo_on_path() -> None:
    root = str(REPO_DIR)
    if root not in sys.path:
        sys.path.insert(0, root)


def short_path(path, limit: int = 120) -> str:
    s = str(path)
    return s if len(s) <= limit else "…" + s[-limit:]
