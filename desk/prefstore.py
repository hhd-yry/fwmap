"""简洁版本机偏好：校验、原子保存、已验证可用依据与回退。

只处理 `desk/preferences.json` 与 `desk/preferences.known-good.json`：
- 不读写原版 `config.json`，不加载模型或虚拟机；
- “已保存”和“已验证可用”分开：只有记录了依据的配置才允许回退；
- 路径检查只写路径检查结果，不把保存成功或目录存在当成实际加载成功。
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

PREFS_FILE = Path(__file__).with_name("preferences.json")
KNOWN_GOOD_FILE = Path(__file__).with_name("preferences.known-good.json")
CONFIG_KEYS = ("model", "special_base", "special_adapter")
_BASIS_KINDS = ("user-confirmed", "simulated", "actual-run")


def clean_config(value) -> dict:
    """只保留三个路径字段，统一去首尾空白；其他键不进入偏好文件。"""
    source = value if isinstance(value, dict) else {}
    return {key: (str(source.get(key) or "").strip()) for key in CONFIG_KEYS}


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None


def load_preferences(path) -> tuple[dict | None, str]:
    """返回 (配置, 状态)。状态："" 成功、missing 尚无文件、unreadable/invalid 无法读取。"""
    path = Path(path)
    if not path.is_file():
        return None, "missing"
    raw = _read_json(path)
    if raw is None:
        return None, "unreadable"
    if not isinstance(raw, dict):
        return None, "invalid"
    return clean_config(raw), ""


def _atomic_write(path, text: str) -> tuple[bool, str]:
    path = Path(path)
    tmp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(path)
        return True, ""
    except OSError as exc:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
        return False, f"{type(exc).__name__}: {exc}"


def save_preferences(path, config) -> tuple[bool, str]:
    """原子写入三条路径；失败时旧文件保持完整并清理临时文件。"""
    payload = json.dumps(clean_config(config), ensure_ascii=False, indent=2) + "\n"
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


def load_known_good(path) -> tuple[dict | None, str]:
    """读取回退依据。错误原因为 missing / unreadable / invalid。"""
    path = Path(path)
    if not path.is_file():
        return None, "missing"
    raw = _read_json(path)
    if raw is None:
        return None, "unreadable"
    if not isinstance(raw, dict):
        return None, "invalid"
    config = raw.get("config")
    basis = raw.get("basis")
    if not isinstance(config, dict) or not isinstance(basis, dict):
        return None, "invalid"
    text = basis.get("text")
    if not isinstance(text, str) or not text.strip():
        return None, "invalid"
    return {
        "schema": 1,
        "config": clean_config(config),
        "basis": {
            "kind": str(basis.get("kind") or "未记录"),
            "text": text.strip(),
            "recorded_at": str(basis.get("recorded_at") or "未记录"),
        },
    }, ""


def save_known_good(path, config, *, basis_kind="user-confirmed",
                    basis_text="") -> tuple[bool, str]:
    """原子记录回退依据；失败保留旧依据。"""
    if not isinstance(basis_text, str) or not basis_text.strip():
        return False, "缺少回退依据说明"
    payload = {
        "schema": 1,
        "config": clean_config(config),
        "basis": {
            "kind": basis_kind if basis_kind in _BASIS_KINDS else "未记录",
            "text": basis_text.strip(),
            "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        },
    }
    return _atomic_write(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
