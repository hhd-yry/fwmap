"""运行观察：做一次正常操作，再看指定系统日志里留下了什么。

这一层不依赖模型、反编译或静态告警，只回答四件事：
- 操作有没有完成（以请求结果为依据，不把 HTTP 200 当成认证成功）；
- 本次采的是哪个日志、采集通道有没有自检、操作窗口是什么；
- 日志里有没有能归到这次操作的事件；
- 事件里被检查字段是没出现、被遮盖、出现了与独立标记一致的明文，还是值无法核对。

结果是一份独立的「观察记录」，不改变任何安全判词，也不增加「已排除」计数。
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OBS_DIR = os.path.join(ROOT, "data", "observations")

KIND_LABEL = {
    "no_event": "未观察到",
    "plaintext": "明文与标记一致",
    "masked": "字段按约定遮盖",
    "unverified": "字段值无法核对",
    "field_missing": "字段没有出现",
    "unattributed": "新增行无法归属",
    "channel_unverified": "采集通道未核实",
    "window_partial": "操作窗口不完整",
    "incomplete": "观察未完成",
}

# 字段名后必须跟 = 或 :，值可以是双引号、单引号或裸串。
_VALUE = r'(?P<value>"[^"]*"|\'[^\']*\'|\S+)'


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
    """整值就是约定遮盖，而不是「包含几个星号」。"""
    v = value.strip().strip('"\'')
    if not v:
        return False
    if len(v) >= 3 and set(v) <= set("*#xX.-"):
        return True
    low = v.lower()
    if low in ("redacted", "masked", "hidden", "removed", "filtered",
               "suppressed", "omitted", "not shown"):
        return True
    if re.fullmatch(r"[\[\(<{].*[\]\)>}]", v):
        return any(word in low[1:-1] for word in
                   ("redact", "mask", "hidden", "removed", "filtered"))
    return False


def _field_value(line: str, field: str) -> str | None:
    """返回字段的完整值；字段没出现返回 None，字段出现但值为空返回 ""。"""
    pattern = re.compile(
        r'(?<![\w])["\']?' + re.escape(field) + r'["\']?\s*[=:]\s*' + _VALUE,
        re.IGNORECASE)
    match = pattern.search(line)
    if not match:
        return None
    return match.group("value").strip().strip('"\'')


def _first_field(line: str, fields: list[str]) -> tuple[str, str] | tuple[None, None]:
    for field in fields:
        value = _field_value(line, field)
        if value is not None:
            return field, value
    return None, None


def _selfcheck_markers(channel: dict | None) -> list[str]:
    channel = channel or {}
    return [str(x) for x in (channel.get("pre_marker"),
                             channel.get("post_marker")) if x]


def _classify(lines: list[str], probe: str, fields: list[str], markers: list[str],
              *, source: str = "", window_line: int = 1,
              channel: dict | None = None, channel_ok: bool = True,
              window_complete: bool = True,
              window_reason: str = "", bytes_total: int = 0) -> dict:
    """只看本次操作窗口内的新增行，先归属，再判断字段。"""
    self_markers = _selfcheck_markers(channel)
    app: list[tuple[int, str]] = []
    for offset, line in enumerate(lines):
        if not line.strip():
            continue
        if any(marker and marker in line for marker in markers):
            continue
        # 采集器启动行和本次控制记录不是应用事件；控制记录还必须在材料页可见。
        if any(marker and marker in line for marker in self_markers):
            continue
        if "FWCHECK-CH-" in line:
            continue
        app.append((window_line + offset, line))

    def _base(kind: str, text: str) -> dict:
        return {"kind": kind, "line": 0, "excerpt": "", "text": text,
                "related_events": 0, "unattributed": 0,
                "unattributed_events": [], "events": [],
                "app_lines": len(app), "channel_ok": channel_ok,
                "window_complete": window_complete}

    # 先归属：没有本次独立标记的行，不能因为出现 httpd/login 这类通用词就算成本次事件。
    attributed = [(line_no, line) for line_no, line in app
                  if probe and not probe.startswith("{") and probe in line]
    unattributed = [(line_no, line) for line_no, line in app
                    if not (probe and not probe.startswith("{") and probe in line)]

    if not attributed:
        if not channel_ok:
            reason = str((channel or {}).get("reason") or "").strip()
            text = (f"本次读取日志 {bytes_total} 字节，但采集通道有效性未核实"
                    + (f"（{reason}）" if reason else "")
                    + "；无法判断这次是真的没有记录，还是工具没有采到。")
            out = _base("channel_unverified", text)
            out["unattributed"] = len(unattributed)
            out["unattributed_events"] = [
                {"line": line_no, "excerpt": line}
                for line_no, line in unattributed[:20]]
            return out
        if not window_complete:
            text = ("本次只读取到操作窗口的部分内容"
                    + (f"（{window_reason}）" if window_reason else "")
                    + "；无法确认窗口内有没有该操作的记录。")
            out = _base("window_partial", text)
            out["unattributed"] = len(unattributed)
            out["unattributed_events"] = [
                {"line": line_no, "excerpt": line}
                for line_no, line in unattributed[:20]]
            return out
        if not app:
            return _base("no_event", f"本次在 {source} 未观察到该操作的记录")
        text = (f"本次操作窗口内有 {len(app)} 行新增日志，"
                "但没有本次独立标记，无法确认属于这次操作")
        out = _base("unattributed", text)
        out["line"] = app[0][0]
        out["excerpt"] = app[0][1]
        out["unattributed"] = len(unattributed)
        out["unattributed_events"] = [
            {"line": line_no, "excerpt": line}
            for line_no, line in unattributed[:20]]
        return out

    events = []
    for line_no, line in attributed:
        field, value = _first_field(line, fields)
        if field is None:
            kind = "field_missing"
            detail = "事件里没有出现被检查字段"
        elif value == "":
            kind = "field_missing"
            detail = "字段出现了，但没有值"
        elif value == probe:
            kind = "plaintext"
            detail = "字段值与该次独立标记完全一致"
        elif _masked(value):
            kind = "masked"
            detail = "字段值按已知约定遮盖"
        else:
            kind = "unverified"
            detail = "字段值无法核对"
        events.append({"line": line_no, "field": field or "",
                       "kind": kind, "detail": detail,
                       "excerpt": line, "value_state": kind})

    counts = {kind: sum(1 for e in events if e["kind"] == kind)
              for kind in ("plaintext", "masked", "unverified", "field_missing")}
    kind = next(k for k in ("plaintext", "masked", "unverified", "field_missing")
                if counts[k])
    first = next(e for e in events if e["kind"] == kind) if kind != "plaintext" \
        else next(e for e in events if e["kind"] == "plaintext")
    if kind == "plaintext":
        text = (f"有 {len(events)} 条可归到本次操作的事件，其中 "
                f"{counts['plaintext']} 条出现与本次独立标记完全一致的明文；"
                "只支持本次操作和该日志源")
    elif kind == "masked":
        text = (f"有 {len(events)} 条可归到本次操作的事件，其中 "
                f"{counts['masked']} 条字段按已知约定遮盖；"
                "这只描述这些事件")
    elif kind == "unverified":
        text = (f"有 {len(events)} 条可归到本次操作的事件，其中 "
                f"{counts['unverified']} 条字段值无法核对")
    else:
        text = (f"有 {len(events)} 条可归到本次操作的事件，"
                "但事件里没有出现被检查字段")
    if not channel_ok:
        text += "；采集通道自检未通过，可能还有未采到的记录"
    if not window_complete:
        text += "；操作窗口读取不完整，可能还有未读到的记录"
    out = _base(kind, text)
    out.update(line=first["line"], excerpt=first["excerpt"],
               related_events=len(events), events=events,
               unattributed=len(unattributed),
               unattributed_events=[{"line": line_no, "excerpt": line}
                                    for line_no, line in unattributed[:20]])
    return out


def _window_text(window: dict) -> str:
    start = window.get("requested_at") or window.get("started")
    end = window.get("finished")
    if not isinstance(start, (int, float)):
        return "本次运行内（时间未记录）"
    fmt = lambda v: time.strftime("%H:%M:%S", time.localtime(v))  # noqa: E731
    if isinstance(end, (int, float)) and end >= start:
        return f"{fmt(start)}–{fmt(end)}（来宾时钟，本次运行内）"
    return f"{fmt(start)} 起（本次运行内）"


def _incomplete(obs: dict, reason: str, run_id: str = "",
                source: str = "", meta: dict | None = None) -> dict:
    meta = meta or {}
    return {
        "schema": 2,
        "id": obs.get("id"),
        "version": int(obs.get("version") or obs.get("schema") or 1),
        "run": run_id,
        "title": obs.get("title") or "运行观察",
        "binary": obs.get("binary") or "",
        "program_sha256": "",
        "observation_ok": False,
        "operation": {"kind": (obs.get("operation") or {}).get("kind") or "",
                      "path": (obs.get("operation") or {}).get("path") or "",
                      "confirmed": False, "basis": reason,
                      "request": {}},
        "log": {"source": source or (obs.get("log") or {}).get("source") or "",
                "collected": bool(meta.get("exists")),
                "bytes": meta.get("size", 0), "lines": 0, "app_lines": 0,
                "read_bytes": meta.get("read_bytes", 0),
                "read_full": bool(meta.get("read_full")),
                "truncated": bool(meta.get("truncated")),
                "window": meta.get("window") or {},
                "channel": meta.get("selfcheck") or {},
                "window_text": "", "collector": {}},
        "result": {"kind": "incomplete", "text": f"观察未完成：{reason}",
                   "line": 0, "excerpt": "", "related_events": 0,
                   "unattributed": 0, "unattributed_events": [], "events": [],
                   "app_lines": 0, "channel_ok": False,
                   "window_complete": False},
        "related_events": 0,
        "unattributed_events": 0,
        "events": [],
        "coverage": obs.get("coverage") or "",
        "evidence": {},
        "error": reason,
    }


def record_from_result(rootfs: str, outdir: str, run_id: str, obs: dict,
                       result: dict, *, sha: str = "",
                       evidence_prefix: str = "observations",
                       execution_id: str = "",
                       log=print) -> dict:
    """把一次来宾执行结果解释成观察记录。

    直跑（`collect`）和离线回传（`observation attach`）都走这里，
    保证两种入口用同一套归属、脱敏和首页口径。
    """
    if obs.get("kind") == "resource" or obs.get("checks"):
        from . import resourceobserve
        return resourceobserve.record_from_result(
            rootfs, outdir, run_id, obs, result, sha=sha,
            evidence_prefix=evidence_prefix, execution_id=execution_id, log=log)

    from . import redact, verdict

    auth = result.get("auth") or {}
    op = obs.get("operation") or {}
    log_cfg = obs.get("log") or {}
    source = str(log_cfg.get("source") or "")
    collected = result.get("collected") or {}
    window_map = result.get("collected_window") or {}
    meta_all = result.get("collected_meta") or {}
    meta = meta_all.get(source) or {}
    text = str(collected.get(source) or "")
    extras = result.get("extras") or []
    collector = extras[0] if extras else {}
    complete = result.get("complete")
    if complete is None:
        complete = result.get("outcome") not in ("not_run", "failed")
    # 先看执行器自己的失败原因（超时/启动失败），再落到采集器细节；
    # 否则 VM 超时会被误写成「日志采集器没启动」。
    if result.get("outcome") in ("not_run", "failed") or not complete:
        reason = result.get("reason") or "服务观察未完成"
        log(f"[!] 观察 {obs.get('id')} 未完成：{reason}")
        return _incomplete(obs, reason, run_id, source, meta)
    if not collector or collector.get("error"):
        reason = ((collector.get("error")
                   and f"日志采集器未启动：{collector['error']}")
                  or "日志采集器未启动")
        log(f"[!] 观察 {obs.get('id')} 未完成：日志采集器未启动")
        return _incomplete(obs, reason, run_id, source, meta)
    if not auth.get("requested"):
        log(f"[!] 观察 {obs.get('id')} 未完成：没有执行登录操作")
        return _incomplete(obs, "没有执行登录操作", run_id, source, meta)
    if auth.get("stage") not in ("post", "verify") or auth.get("status") is None:
        log(f"[!] 观察 {obs.get('id')} 未完成：登录请求未完成")
        return _incomplete(
            obs, f"登录请求未完成（{auth.get('stage') or '未记录'}）",
            run_id, source, meta)
    if not meta.get("exists"):
        log(f"[!] 观察 {obs.get('id')} 未完成：{source} 未生成")
        return _incomplete(obs, f"日志源未就绪（{source} 未生成）",
                           run_id, source, meta)
    if meta.get("read_error"):
        log(f"[!] 观察 {obs.get('id')} 未完成：日志读取失败")
        return _incomplete(
            obs, f"日志读取失败（{meta.get('read_error')}）",
            run_id, source, meta)

    probe = str(result.get("probe") or op.get("probe") or "")
    fields = [str(x) for x in (log_cfg.get("fields") or [])]
    markers = [str(x) for x in (log_cfg.get("collector_markers") or [])]
    channel = meta.get("selfcheck") or {}
    win = meta.get("window") or {}
    # 通道自检和窗口完整性分开：自检通过但窗口没读全，应报「窗口不完整」，
    # 而不是含混地报「通道未核实」。
    channel_ok = bool(channel.get("configured") and channel.get("ok"))
    window_complete = bool(win.get("complete", True))
    lines = str(window_map.get(source) if source in window_map
                else text).splitlines()
    window_line = int(win.get("line") or 1)
    core = _classify(
        lines, probe, fields, markers, source=source,
        window_line=window_line, channel=channel,
        channel_ok=channel_ok, window_complete=window_complete,
        window_reason=str(meta.get("read_error") or ""),
        bytes_total=int(meta.get("size") or 0))
    core["excerpt"] = redact.line(core.get("excerpt") or "", probe)
    for event in core.get("events") or []:
        event["excerpt"] = redact.line(event.get("excerpt") or "", probe)
    for event in core.get("unattributed_events") or []:
        event["excerpt"] = redact.line(event.get("excerpt") or "", probe)

    ok = bool(auth.get("ok"))
    basis = (f"登录成功（响应里出现 {op.get('success_marker') or '成功标记'}）"
             if ok else
             f"收到 HTTP {auth.get('status')}（{auth.get('bytes') or 0} 字节）；"
             f"响应里没有成功标记 {op.get('success_marker') or 'index.asp'}，"
             "不能据此认定登录成功。HTTP 200 只证明请求被处理，"
             "不能证明认证逻辑执行到了写日志的代码。")

    prefix = "/".join(part for part in str(evidence_prefix).split("/") if part)
    base = os.path.join(outdir, *prefix.split("/"), str(obs.get("id"))) \
        if prefix else os.path.join(outdir, str(obs.get("id")))
    os.makedirs(base, exist_ok=True)
    safe = "\n".join(redact.line(line, probe) for line in text.splitlines())
    with open(os.path.join(base, "log.txt"), "w", encoding="utf-8") as fh:
        fh.write(safe + ("\n" if safe else ""))
    evidence = {"path": f"{prefix}/{obs.get('id')}/log.html" if prefix
                else f"{obs.get('id')}/log.html",
                "line": core["line"]}
    try:
        verdict.render_material(os.path.join(base, "log.txt"),
                                os.path.join(base, "log.html"),
                                title=f"{obs.get('id')} · 脱敏日志")
    except Exception:                                     # noqa: BLE001
        evidence = {}

    observation_ok = bool(channel_ok and window_complete
                          and core["kind"] not in
                          ("channel_unverified", "window_partial",
                           "incomplete"))
    record = {
        "schema": 2,
        "id": obs.get("id"),
        "version": int(obs.get("version") or obs.get("schema") or 1),
        "run": run_id,
        "title": obs.get("title") or "运行观察",
        "model": obs.get("model") or "",
        "binary": obs.get("binary") or "",
        "program_sha256": sha or result.get("program_sha256") or "",
        "probe": probe,
        "observation_ok": observation_ok,
        "operation": {
            "kind": op.get("kind") or "",
            "path": op.get("path") or "",
            "confirmed": auth.get("status") is not None,
            "basis": basis,
            "request": {
                "responded": auth.get("status") is not None,
                "status": auth.get("status"),
                "bytes": auth.get("bytes") or 0,
                "authenticated": bool(ok),
                "auth_basis": basis,
            },
        },
        "log": {
            "source": source,
            "collected": True,
            "bytes": int(meta.get("size") or 0),
            "lines": len(text.splitlines()),
            "app_lines": core.get("app_lines", 0),
            "read_bytes": int(meta.get("read_bytes") or 0),
            "read_full": bool(meta.get("read_full")),
            "truncated": bool(meta.get("truncated")),
            "window": win,
            "window_text": _window_text(result.get("window") or {}),
            "channel": channel,
            "created": result.get("created") or [],
            "collector": {"cmd": collector.get("cmd") or "",
                          "exit": collector.get("exit"),
                          "alive": collector.get("alive")},
        },
        "result": core,
        "related_events": core.get("related_events", 0),
        "unattributed_events": core.get("unattributed", 0),
        "events": core.get("events") or [],
        "location": ({"path": str(obs.get("binary") or ""),
                      "function": "未定位写入点"}
                     if core.get("related_events") else {}),
        "coverage": obs.get("coverage") or "",
        "evidence": evidence,
    }
    with open(os.path.join(base, "observation.json"), "w", encoding="utf-8") as fh:
        json.dump(record, fh, ensure_ascii=False, indent=1)
    log(f"[+] 观察 {obs.get('id')}：{core['text']}")
    return record


def collect(rootfs: str, outdir: str, run_id: str = "", cfg: dict | None = None,
            runner=None, observations: list[dict] | None = None,
            log=print) -> list[dict]:
    """对适用的观察逐条执行；返回记录列表（写 JSON 与脱敏日志页）。"""
    from . import webcheck

    observations = load() if observations is None else observations
    records = []
    for obs in observations:
        path, sha = _find(rootfs, obs)
        if not path:
            continue
        profile = str(obs.get("profile") or "")
        result = webcheck.check(rootfs, profile, cfg=cfg, runner=runner)
        records.append(record_from_result(
            rootfs, outdir, run_id, obs, result, sha=sha, log=log))
    return records
