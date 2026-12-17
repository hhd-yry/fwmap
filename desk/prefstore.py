"""简洁版本机偏好：校验、原子保存、已验证可用依据与回退。

只处理 `desk/preferences.json` 与 `desk/preferences.known-good.json`：
- 不读写原版 `config.json`，不加载模型或虚拟机；
- “已保存”和“已验证可用”分开：只有记录了依据的配置才允许回退；
- 回退依据按 schema 1 核对版本、三项路径键与类型、依据类型、说明和记录时间，
  显式留空的路径合法，缺失字段不会补成空串；
- 路径检查只写路径检查结果，不把保存成功或目录存在当成实际加载成功。
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
import time
import uuid
from pathlib import Path

PREFS_FILE = Path(__file__).with_name("preferences.json")
KNOWN_GOOD_FILE = Path(__file__).with_name("preferences.known-good.json")
CONFIG_KEYS = ("model", "special_base", "special_adapter")
_BASIS_KINDS = ("user-confirmed", "simulated", "actual-run")
KNOWN_GOOD_SCHEMA = 1
_CONFIG_LABELS = {"model": "普通模型", "special_base": "专项基座",
                  "special_adapter": "专项适配器"}


def clean_config(value) -> dict:
    """只保留三个路径字段，统一去首尾空白；其他键不进入偏好文件。"""
    source = value if isinstance(value, dict) else {}
    return {key: (str(source.get(key) or "").strip()) for key in CONFIG_KEYS}


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None


# 本机偏好只保存三条路径和一份简短依据。读写使用同一字节上限。
_MAX_SETTINGS_BYTES = 1024 * 1024


def _unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("字段重复")
    return obj


def _settings_json(path, label):
    path = Path(path)
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            return None, "invalid", f"{label}路径为目录或非常规文件"
        if info.st_size > _MAX_SETTINGS_BYTES:
            return None, "invalid", f"{label}过大（超过 1 MiB）"
        with path.open("rb") as handle:
            data = handle.read(_MAX_SETTINGS_BYTES + 1)
        if len(data) > _MAX_SETTINGS_BYTES:
            return None, "invalid", f"{label}过大（超过 1 MiB）"
        raw = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique_fields)
    except FileNotFoundError:
        return None, "missing", f"{label}不存在"
    except PermissionError:
        return None, "unreadable", f"{label}无法读取（请检查读取权限或文件占用）"
    except OSError:
        return None, "unreadable", f"{label}无法读取（请检查目录和存储设备）"
    except (ValueError, RecursionError):
        return None, "unreadable", f"{label}无法读取（不是有效 JSON、字段重复或嵌套过深）"
    return raw, "", ""


def _valid_text(text):
    # JSON 可包含转义的空字符与孤立代理项，不能直接交给路径函数和 Tk。
    try:
        text.encode("utf8")
        return "\x00" not in text
    except UnicodeError:
        return False


def _config_problem(config, label):
    if not isinstance(config, dict):
        return f"{label}格式异常（顶层不是对象）"
    missing = [_CONFIG_LABELS[k] for k in CONFIG_KEYS if k not in config]
    if missing:
        return f"{label}缺少字段：" + "、".join(missing)
    invalid = [_CONFIG_LABELS[k] for k in CONFIG_KEYS if not isinstance(config[k], str)]
    if invalid:
        return f"{label}字段不是字符串：" + "、".join(invalid)
    if not all(_valid_text(config[k]) for k in CONFIG_KEYS):
        return f"{label}包含不可用字符"
    return ""


def load_preferences_detailed(path) -> tuple[dict | None, str, str]:
    """启动、取消编辑和设置提示共用，整份有效才应用，显式空串合法。"""
    raw, state, reason = _settings_json(path, "偏好文件")
    if state:
        return None, state, reason
    problem = _config_problem(raw, "偏好文件")
    if problem:
        return None, "invalid", problem
    return clean_config(raw), "", ""


def load_preferences(path) -> tuple[dict | None, str]:
    values, state, _ = load_preferences_detailed(path)
    return values, state


def _write_problem(exc):
    if isinstance(exc, PermissionError) or exc.errno == errno.EROFS:
        return "请检查文件或目录是否只读、无写入权限或被其他程序占用"
    if exc.errno == errno.ENOSPC:
        return "存储空间不足，请释放空间后重试"
    if isinstance(exc, (IsADirectoryError, NotADirectoryError, FileExistsError)):
        return "路径已占用，请检查文件与目录"
    return f"{type(exc).__name__}: {exc}"


def _atomic_write(path, text: str) -> tuple[bool, str]:
    path = Path(path)
    created = False
    try:
        if len(text.encode("utf8")) > _MAX_SETTINGS_BYTES:
            return False, "设置文件过大（超过 1 MiB）"
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_dir():
            return False, "目标位置是目录，请检查设置文件路径"
        # 中断重开可能复用旧进程号。独占创建，失败时仅清理本次新建的文件。
        tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
        with open(tmp, "x", encoding="utf-8", newline="\n") as fh:
            created = True
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(path)
        return True, ""
    except OSError as exc:
        why = _write_problem(exc)
        if created:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                why += "。临时文件未清理，重开时会忽略它"
        return False, why


def save_preferences(path, config) -> tuple[bool, str]:
    """原子写入三条路径；失败时旧文件保持完整并清理临时文件。"""
    values = clean_config(config)
    problem = _config_problem(values, "偏好文件")
    if problem:
        return False, problem
    payload = json.dumps(values, ensure_ascii=False, indent=2) + "\n"
    return _atomic_write(path, payload)


def _same_path(left: str, right: str) -> bool:
    return (os.path.normcase(os.path.abspath(os.path.expanduser(left)))
            == os.path.normcase(os.path.abspath(os.path.expanduser(right))))


def sha256_file(path, chunk: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()


def _default_model_check(path: str) -> tuple[bool, str]:
    from fwmap.app import looks_like_model
    return looks_like_model(path)


def _check_adapter(adapter: str, base: str, *, hash_func, ledger,
                   errors: list, warnings: list) -> None:
    def err(message):
        errors.append({"field": "special_adapter", "message": message})

    folder = Path(adapter)
    if not folder.is_dir():
        err("专项复核适配器：这个目录不存在")
        return
    config_path = folder / "adapter_config.json"
    if not config_path.is_file():
        err("专项复核适配器：缺少 adapter_config.json，不能核对基座与任务")
        return
    raw = _read_json(config_path)
    if not isinstance(raw, dict):
        err("专项复核适配器：adapter_config.json 无法读取或不是对象")
        return
    recorded = raw.get("base_model_name_or_path")
    if not isinstance(recorded, str) or not recorded.strip():
        err("专项复核适配器：adapter_config.json 未记录 base_model_name_or_path，不能核对基座")
    elif base and not _same_path(recorded, base):
        err(f"专项复核适配器与基座不匹配：适配器记录的是 {recorded}，当前基座是 {base}")
    weight = None
    for name in ("adapter_model.safetensors", "adapter_model.bin"):
        candidate = folder / name
        if candidate.is_file():
            weight = candidate
            break
    if weight is None:
        err("专项复核适配器：缺少 adapter_model.safetensors / adapter_model.bin")
        return
    try:
        digest = hash_func(weight)
    except OSError as exc:
        err(f"专项复核适配器权重无法读取：{exc}")
        return
    if not digest:
        err("专项复核适配器权重摘要无法计算")
        return
    digest = str(digest).lower()
    r5 = str((ledger.get("r5") or {}).get("weight_sha256") or "").lower()
    r9 = str((ledger.get("r9") or {}).get("weight_sha256") or "").lower()
    if r9 and digest == r9:
        err("专项复核适配器任务不匹配：该权重属于 R9（归档选读/证据不足处理），"
            "不接日志专项复核")
    elif r5 and digest == r5:
        return
    else:
        warnings.append("专项复核适配器权重未在台账登记：任务是否匹配无法核对")


def validate_config(config, *, model_check=None, hash_func=None,
                    ledger=None) -> dict:
    """校验三条路径。返回 errors/warnings 与规范化配置，不写盘。"""
    cfg = clean_config(config)
    errors, warnings = [], []
    if model_check is None:
        model_check = _default_model_check
    if hash_func is None:
        hash_func = sha256_file
    if ledger is None:
        from fwmap import modelidentity
        ledger = modelidentity.LEDGER

    model = cfg["model"]
    if model:
        try:
            ok, reason = model_check(model)
        except Exception as exc:                              # noqa: BLE001
            ok, reason = False, f"无法检查模型目录：{type(exc).__name__}: {exc}"
        if not ok:
            errors.append({"field": "model", "message": f"普通复核模型：{reason}"})
    else:
        warnings.append("普通复核模型未填写：保存后只出静态报告，不使用模型")

    base, adapter = cfg["special_base"], cfg["special_adapter"]
    if bool(base) != bool(adapter):
        missing = "适配器" if base else "基座"
        errors.append({"field": "special",
                       "message": f"专项复核需同时配置基座和适配器（当前缺少{missing}）"})
    if base:
        try:
            ok, reason = model_check(base)
        except Exception as exc:                              # noqa: BLE001
            ok, reason = False, f"无法检查基座目录：{type(exc).__name__}: {exc}"
        if not ok:
            errors.append({"field": "special_base",
                           "message": f"专项复核基座：{reason}"})
    if adapter:
        _check_adapter(adapter, base, hash_func=hash_func, ledger=ledger,
                       errors=errors, warnings=warnings)
    elif not base:
        warnings.append("日志专项复核未配置：基座和适配器均为空")

    return {"ok": not errors, "errors": errors, "warnings": warnings,
            "config": cfg}


def describe(result: dict, *, field: str | None = None) -> str:
    messages = [e["message"] for e in (result.get("errors") or [])
                if field is None or e.get("field") == field]
    return "；".join(messages)


def describe_warnings(result: dict) -> str:
    return "；".join(str(w) for w in (result.get("warnings") or []))


def _known_good_problem(raw) -> str:
    """核对回退依据原始结构；返回空串表示可以继续做路径校验。

    三项路径字段必须都存在且为字符串，明确留空的字段合法；不能用
    clean_config 先把缺失字段补成空串，否则无法区分“关闭”与“文件缺字段”。
    """
    if not isinstance(raw, dict):
        return "回退依据文件格式异常（顶层不是对象）"
    if "schema" not in raw:
        return "回退依据文件缺少版本（schema），格式不受支持"
    schema = raw.get("schema")
    if type(schema) is not int or schema != KNOWN_GOOD_SCHEMA:
        return f"回退依据文件版本不受支持（需为 {KNOWN_GOOD_SCHEMA}）"
    config = raw.get("config")
    if not isinstance(config, dict):
        return "回退依据文件缺少配置对象"
    problem = _config_problem(config, "回退依据配置")
    if problem:
        return problem
    basis = raw.get("basis")
    if not isinstance(basis, dict):
        return "回退依据文件缺少依据信息"
    kind = basis.get("kind")
    if not isinstance(kind, str) or kind.strip() not in _BASIS_KINDS:
        return "回退依据类型异常（需为 user-confirmed、simulated 或 actual-run）"
    text = basis.get("text")
    if not isinstance(text, str) or not text.strip():
        return "回退依据说明为空"
    recorded_at = basis.get("recorded_at")
    if not isinstance(recorded_at, str) or not recorded_at.strip():
        return "回退记录时间不完整"
    if not _valid_text(text) or not _valid_text(recorded_at):
        return "回退依据包含不可用字符"
    return ""


def load_known_good_detailed(path) -> tuple[dict | None, str, str]:
    """读取并核对回退依据结构。

    返回 (快照, 状态, 具体原因)。状态："" 成功、missing 尚无记录、
    unreadable 文件无法解析、invalid 版本/字段/依据信息不完整。
    只有结构核对通过才返回快照；缺失的路径字段不会补为空串。
    """
    raw, state, reason = _settings_json(path, "回退依据文件")
    if state == "missing":
        return None, state, "尚未记录已验证可用的配置"
    if state:
        return None, state, reason
    problem = _known_good_problem(raw)
    if problem:
        return None, "invalid", problem
    config = raw["config"]
    basis = raw["basis"]
    return {
        "schema": KNOWN_GOOD_SCHEMA,
        "config": {key: config[key].strip() for key in CONFIG_KEYS},
        "basis": {
            "kind": basis["kind"].strip(),
            "text": basis["text"].strip(),
            "recorded_at": basis["recorded_at"].strip(),
        },
    }, "", ""


def load_known_good(path) -> tuple[dict | None, str]:
    """兼容接口：只返回 (快照, 状态)；具体原因见 load_known_good_detailed。"""
    snapshot, state, _ = load_known_good_detailed(path)
    return snapshot, state


def save_known_good(path, config, *, basis_kind="user-confirmed",
                    basis_text="") -> tuple[bool, str]:
    """原子记录回退依据；失败保留旧依据。"""
    if not isinstance(basis_kind, str) or basis_kind.strip() not in _BASIS_KINDS:
        return False, "依据类型异常（需为 user-confirmed、simulated 或 actual-run）"
    if not isinstance(basis_text, str) or not basis_text.strip():
        return False, "缺少回退依据说明"
    payload = {
        "schema": KNOWN_GOOD_SCHEMA,
        "config": clean_config(config),
        "basis": {
            "kind": basis_kind.strip(),
            "text": basis_text.strip(),
            "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        },
    }
    problem = _known_good_problem(payload)
    if problem:
        return False, problem
    return _atomic_write(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
