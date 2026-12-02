"""运行观察：做一次正常操作，再看指定系统日志里留下了什么。

这一层不依赖模型、反编译或静态告警，只回答四件事：
- 操作有没有完成（以请求结果为依据，不把 HTTP 200 当成操作效果）；
- 本次采的是哪个日志，采集窗口是什么；
- 日志里有没有能归到这次操作的事件；
- 事件里被检查字段是没出现、被遮盖、出现了与标记一致的明文，还是值无法核对。

结果是一份独立的「观察记录」，不改变任何安全判词，也不增加「已排除」计数。
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OBS_DIR = os.path.join(ROOT, "data", "observations")


def _digest(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load(folder: str | None = None) -> list[dict]:
    out = []
    for path in sorted(glob.glob(os.path.join(folder or OBS_DIR, "*.json"))):
        try:
            with open(path, encoding="utf-8-sig") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("id") and data.get("profile"):
            data["_path"] = path
            out.append(data)
    return out


def _find(rootfs: str, obs: dict) -> tuple[str, str]:
    rel = str(obs.get("binary") or "").replace("\\", "/").lstrip("/")
    if not rel or ".." in rel.split("/"):
        return "", "目标程序路径不合法"
    path = os.path.join(rootfs, *rel.split("/"))
    if not os.path.isfile(path):
        return "", f"这份固件里没有 `{rel}`"
    sha = _digest(path)
    expected = str(obs.get("sha256") or "")
    if expected and sha != expected:
        return "", "程序摘要不符（不是登记的那一份构建）"
    return path, sha


def _masked(value: str) -> bool:
    v = value.strip().strip('"\'')
    if len(v) >= 3 and set(v) <= set("*#xX.-"):
        return True
    low = v.lower()
    return (low in ("redacted", "masked", "hidden", "removed", "filtered",
                    "suppressed", "omitted")
            or (low.startswith("[") and "redact" in low))


def _field_value(line: str, field: str) -> str:
    import re
    m = re.search(rf"(?<![\w]){re.escape(field)}\s*[=:]\s*(\S+)", line)
    return m.group(1).strip('"\'') if m else ""


def _classify(lines: list[str], probe: str, fields: list[str],
              markers: list[str]) -> dict:
    """返回 {kind, line, excerpt, text, related_events}。"""
    numbered = list(enumerate(lines, 1))
    app = [(i, line) for i, line in numbered
           if line.strip() and not any(m in line for m in markers)]
    if not app:
        return {"kind": "no_event", "line": 0, "excerpt": "",
                "text": "本次在指定系统日志中未观察到该操作的记录",
                "related_events": 0}

    for i, line in app:
        if probe and probe in line:
            return {"kind": "plaintext", "line": i, "excerpt": line,
                    "text": ("出现与本次无敏感标记完全一致的明文；"
                             "只支持本次操作和该日志源"),
                    "related_events": 1}

    field_hits = [(i, line) for i, line in app
                  if any(f in line for f in fields)]
    if field_hits:
        for i, line in field_hits:
            value = ""
            for field in fields:
                value = _field_value(line, field)
                if value:
                    break
            if _masked(value):
                return {"kind": "masked", "line": i, "excerpt": line,
                        "text": "字段按已知约定遮盖；这只描述这条事件",
                        "related_events": 1}
            if value:
                return {"kind": "unverified", "line": i, "excerpt": line,
                        "text": "字段出现了，但值无法核对",
                        "related_events": 1}
        i, line = field_hits[0]
        return {"kind": "field_missing", "line": i, "excerpt": line,
                "text": "有可归到本次操作的事件，但事件里没有出现被检查字段",
                "related_events": 1}

    # 有应用日志，但既没有字段也没有可归属的关键词：不硬算成本次事件
    keywords = ("login", "auth", "httpd", "passwd", "password")
    for i, line in app:
        if any(k in line.lower() for k in keywords):
            return {"kind": "field_missing", "line": i, "excerpt": line,
                    "text": "有可归到本次操作的事件，但事件里没有出现被检查字段",
                    "related_events": 1}
    return {"kind": "no_event", "line": 0, "excerpt": "",
            "text": "本次在指定系统日志中未观察到该操作的记录",
            "related_events": 0}


def _window_text(window: dict, lines: int) -> str:
    start = window.get("started")
    end = window.get("finished")
    if not isinstance(start, (int, float)):
        return "本次运行内（时间未记录）"
    fmt = lambda v: time.strftime("%H:%M:%S", time.localtime(v))  # noqa: E731
    if isinstance(end, (int, float)) and end >= start:
        return f"{fmt(start)}–{fmt(end)}（来宾时钟，本次运行内）"
    return f"{fmt(start)} 起（本次运行内）"


def _incomplete(obs: dict, result: dict, reason: str, run_id: str = "") -> dict:
    return {
        "schema": 1,
        "id": obs.get("id"),
        "run": run_id,
        "title": obs.get("title") or "运行观察",
        "binary": obs.get("binary") or "",
        "program_sha256": "",
        "operation": {"kind": (obs.get("operation") or {}).get("kind") or "",
                      "path": (obs.get("operation") or {}).get("path") or "",
                      "confirmed": False, "basis": reason},
        "log": {"source": (obs.get("log") or {}).get("source") or "",
                "collected": False, "bytes": 0, "lines": 0, "app_lines": 0,
                "window": {}},
        "result": {"kind": "incomplete", "text": f"观察未完成：{reason}",
                   "line": 0, "excerpt": ""},
        "related_events": 0,
        "coverage": obs.get("coverage") or "",
        "evidence": {},
        "error": reason,
    }


def collect(rootfs: str, outdir: str, run_id: str = "", cfg: dict | None = None,
            runner=None, observations: list[dict] | None = None,
            log=print) -> list[dict]:
    """对适用的观察逐条执行；返回记录列表（写 JSON 与脱敏日志页）。"""
    from . import redact, verdict, webcheck

    observations = load() if observations is None else observations
    records = []
    for obs in observations:
        path, sha = _find(rootfs, obs)
        if not path:
            continue
        profile = str(obs.get("profile") or "")
        result = webcheck.check(rootfs, profile, cfg=cfg, runner=runner)
        auth = result.get("auth") or {}
        op = obs.get("operation") or {}
        log_cfg = obs.get("log") or {}
        source = str(log_cfg.get("source") or "")
        collected = result.get("collected") or {}
        meta = (result.get("collected_meta") or {}).get(source) or {}
        text = str(collected.get(source) or "")
        extras = result.get("extras") or []
        collector = extras[0] if extras else {}
        if not collector or collector.get("error"):
            records.append(_incomplete(
                obs, result,
                (collector.get("error") and f"日志采集器未启动：{collector['error']}")
                or "日志采集器未启动", run_id))
            log(f"[!] 观察 {obs.get('id')} 未完成：日志采集器未启动")
            continue

        if result.get("outcome") in ("not_run", "failed") or not result.get("complete"):
            records.append(_incomplete(obs, result,
                                       result.get("reason") or "服务观察未完成",
                                       run_id))
            log(f"[!] 观察 {obs.get('id')} 未完成：{result.get('reason') or '服务观察未完成'}")
            continue
        if not auth.get("requested"):
            records.append(_incomplete(obs, result, "没有执行登录操作", run_id))
            log(f"[!] 观察 {obs.get('id')} 未完成：没有执行登录操作")
            continue
        if auth.get("stage") not in ("post", "verify") or auth.get("status") is None:
            records.append(_incomplete(obs, result,
                                       f"登录请求未完成（{auth.get('stage') or '未记录'}）",
                                       run_id))
            log(f"[!] 观察 {obs.get('id')} 未完成：登录请求未完成")
            continue
        if not meta.get("exists"):
            records.append(_incomplete(obs, result,
                                       f"日志源未就绪（{source} 未生成）", run_id))
            log(f"[!] 观察 {obs.get('id')} 未完成：{source} 未生成")
            continue

        lines = text.splitlines()
        probe = str(op.get("probe") or "")
        fields = [str(x) for x in (log_cfg.get("fields") or [])]
        markers = [str(x) for x in (log_cfg.get("collector_markers") or [])]
        core = _classify(lines, probe, fields, markers)
        if core["kind"] == "no_event":
            core["text"] = f"本次在 {source} 未观察到该操作的记录"
        core["excerpt"] = redact.line(core.get("excerpt") or "", probe)

        ok = bool(auth.get("ok"))
        basis = (f"登录成功（响应里出现 {op.get('success_marker') or '成功标记'}）"
                 if ok else
                 f"收到 HTTP {auth.get('status')}（{auth.get('bytes') or 0} 字节）；"
                 f"响应里没有成功标记 {op.get('success_marker') or 'index.asp'}，"
                 "不能据此认定登录成功。HTTP 200 只证明请求被处理，"
                 "不能证明认证逻辑执行到了写日志的代码。")

        base = os.path.join(outdir, "observations", str(obs.get("id")))
        os.makedirs(base, exist_ok=True)
        safe = "\n".join(redact.line(line, probe) for line in lines)
        with open(os.path.join(base, "log.txt"), "w", encoding="utf-8") as fh:
            fh.write(safe + ("\n" if safe else ""))
        evidence = {"path": f"observations/{obs.get('id')}/log.html", "line": core["line"]}
        try:
            verdict.render_material(os.path.join(base, "log.txt"),
                                    os.path.join(base, "log.html"),
                                    title=f"{obs.get('id')} · 脱敏日志")
        except Exception:                                     # noqa: BLE001
            evidence = {}

        record = {
            "schema": 1,
            "id": obs.get("id"),
            "run": run_id,
            "title": obs.get("title") or "运行观察",
            "binary": obs.get("binary") or "",
            "program_sha256": sha,
            "operation": {"kind": op.get("kind") or "", "path": op.get("path") or "",
                          "confirmed": True, "basis": basis},
            "log": {
                "source": source,
                "collected": True,
                "bytes": len(text.encode("utf-8", "replace")),
                "lines": len(lines),
                "app_lines": len([line for line in lines
                                  if line.strip()
                                  and not any(m in line for m in markers)]),
                "window": result.get("window") or {},
                "window_text": _window_text(result.get("window") or {}, len(lines)),
                "collector": {"cmd": collector.get("cmd") or "",
                              "exit": collector.get("exit"),
                              "alive": collector.get("alive")},
            },
            "result": core,
            "related_events": core.get("related_events", 0),
            "location": ({"path": str(obs.get("binary") or ""),
                          "function": "未定位写入点"}
                         if core.get("related_events") else {}),
            "coverage": obs.get("coverage") or "",
            "evidence": evidence,
        }
        with open(os.path.join(base, "observation.json"), "w", encoding="utf-8") as fh:
            json.dump(record, fh, ensure_ascii=False, indent=1)
        records.append(record)
        log(f"[+] 观察 {obs.get('id')}：{core['text']}")
    return records
