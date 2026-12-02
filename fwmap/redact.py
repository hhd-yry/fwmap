"""材料页的可分享脱敏视图。

裁决卡片里的摘录已经脱敏；但点开材料页仍会逐行显示原文（日志、要求 JSON）。
这里提供统一的逐行变换：保留行号锚点，只替换敏感值。

原则：
- 本次观察用的标记值本身无敏感含义，但仍替换成占位，避免被误当成真实值；
- 已知遮盖写法（`***`、`[redacted]` 等）保留原样，方便核对「确实遮盖了」；
- 其它 `password=` / `psk=` 等值一律隐去，只留长度；
- 不做语义推断，只按明确的字段名和分隔符处理。
"""
from __future__ import annotations

import re

SENSITIVE = ("password", "passwd", "pwd", "passphrase", "psk", "secret", "token")
SENSITIVE_NAME = (r"(?:[A-Za-z_]\w*(?:password|passwd|passphrase|_pass|psk|secret"
                  r"|token|_key)|"
                  r"\b(?:password|passwd|passphrase|psk|secret|token|pwd|pass|key)\b)")
MASK_WORDS = ("redacted", "redact", "masked", "hidden", "removed", "filtered",
              "suppressed", "omitted", "not shown")

_FIELD = (r'(?:"(?:' + SENSITIVE_NAME + r')"|'
          r"'(?:" + SENSITIVE_NAME + r")'|" + SENSITIVE_NAME + r")")
_VALUE = re.compile(
    r"(?i)(" + _FIELD + r")\s*([=:])\s*(\"[^\"]*\"|'[^']*'|\S+)")
_PROBE = re.compile(r'"probe"\s*:\s*"[^"]*"')


def _masked(value: str) -> bool:
    v = value.strip().strip('"\'')
    if len(v) >= 3 and set(v) <= set("*#xX.-"):
        return True
    low = v.lower()
    if low in MASK_WORDS:
        return True
    if re.fullmatch(r"[\[\(<{].*[\]\)>}]", v):
        inner = low[1:-1]
        return any(w in inner for w in MASK_WORDS)
    return False


def line(text: str, probe: str = "") -> str:
    """一行日志/文本的脱敏；行号不变。"""
    out = str(text)
    if probe:
        out = out.replace(probe, "〈本次观察标记值〉")

    def repl(m):
        value = m.group(3)
        bare = value.strip('"\'')
        if bare.startswith("〈") or _masked(value):
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}〈值已隐去，{len(bare)} 字符〉"

    return _VALUE.sub(repl, out)


def requirement(text: str) -> str:
    """要求 JSON 的脱敏：probe 值替换成占位，其余保留。"""
    return _PROBE.sub('"probe": "〈本次观察标记值〉"', str(text))


def material(name: str, requirement_obj: dict | None = None):
    """给 materials.render 用的逐行变换；不认识的 archived 文件不处理。"""
    req = requirement_obj or {}
    probe = str(req.get("probe") or "")
    if name.endswith(".json"):
        return requirement
    if name.endswith(".log"):
        return lambda text: line(text, probe)
    return None
