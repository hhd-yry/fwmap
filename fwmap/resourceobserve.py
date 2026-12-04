"""静态资源一致性观察：把服务应答和本次解包文件对上。

这是第二类观察（第一类是系统日志观察）。它只回答：
- 服务有没有正常应答；
- 本次应答的字节数、SHA-256 是否与本次解包文件一致；
- 不一致时是缺失、截断、摘要不符，还是服务没起来。

不判漏洞，不改变任何安全判词。
"""
from __future__ import annotations

import hashlib
import json
import os

from . import webcheck

KIND = "resource"


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _incomplete(obs: dict, reason: str, run_id: str = "",
                evidence_prefix: str = "observations",
                execution_id: str = "") -> dict:
    return {
        "schema": 1,
        "id": obs.get("id"),
        "version": int(obs.get("version") or obs.get("schema") or 1),
        "run": run_id,
        "execution": execution_id,
        "title": obs.get("title") or "静态资源一致性",
        "kind": KIND,
        "model": obs.get("model") or "",
        "binary": obs.get("binary") or "",
        "program_sha256": "",
        "observation_ok": False,
        "checks": [],
        "result": {"kind": "incomplete", "text": f"观察未完成：{reason}"},
        "related_events": 0,
        "coverage": obs.get("coverage") or "",
        "evidence": {},
        "error": reason,
    }


def _check_text(row: dict, expected_bytes, expected_sha: str) -> str:
    outcome = str(row.get("outcome") or "")
    got = row.get("bytes")
    if outcome == "page_ok" and row.get("status") == 404:
        return "根路径已应答（HTTP 404，按档案为正常应答）"
    if outcome == "resource_ok":
        return (f"与固件文件一致（{int(expected_bytes or got or 0):,} 字节，"
                "SHA-256 相同）")
    if outcome == "resource_mismatch":
        return (f"与固件文件**不一致**（应答 {got} / 固件 "
                f"{int(expected_bytes or 0):,} 字节，SHA-256 不同）")
    if outcome == "resource_partial":
        return (f"应答被截断，只取得部分内容（收到 {got} / 固件 "
                f"{int(expected_bytes or 0):,} 字节，未做完整比对）")
    if outcome == "resource_missing":
        return "固件里找不到期望文件，无法比对"
    return str(webcheck.OUTCOME_TEXT.get(outcome) or outcome or "未记录")


def _format_lines(record: dict, run_id: str, execution_id: str) -> list[str]:
    """TXT/HTML 共用格式；直跑、离线 attach、旧归档 share 都走这里。"""
    lines = [f"{record.get('id') or '观察'} · 静态资源一致性",
             f"程序：{record.get('binary') or ''}"]
    if execution_id:
        lines += [f"主机归档号：{run_id}", f"离线执行号：{execution_id}"]
    else:
        lines.append(f"运行号：{run_id}")
    for row in record.get("checks") or []:
        text = str(row.get("text") or "未记录")
        status = row.get("status")
        nbytes = row.get("bytes")
        if status is not None or nbytes is not None:
            text += f"（HTTP {status if status is not None else '未记录'}，"
            text += f"{nbytes if nbytes is not None else '未记录'} 字节）"
        lines.append(f"{row.get('id')}：{text}")
        if row.get("expect_file"):
            lines.append(f"  期望：{row['expect_file']}；"
                         f"SHA-256 {row.get('expect_sha256') or '未记录'}")
    result = record.get("result") or {}
    if result.get("text"):
        lines.append(f"结论：{result['text']}")
    return lines


def render_record(record: dict, dest_dir: str, run_id: str,
                  execution_id: str) -> str:
    """在分享临时目录重建资源证据，不读取或改写原归档。"""
    from . import redact, verdict
    os.makedirs(dest_dir, exist_ok=True)
    lines = _format_lines(record, run_id, execution_id)
    safe = "\n".join(redact.line(line) for line in lines)
    txt = os.path.join(dest_dir, "resource.txt")
    html = os.path.join(dest_dir, "resource.html")
    with open(txt, "w", encoding="utf-8") as fh:
        fh.write(safe + "\n")
    verdict.render_material(txt, html,
                            title=f"{record.get('id') or '观察'} · 静态资源检查")
    return "resource.html"


def record_from_result(rootfs: str, outdir: str, run_id: str, obs: dict,
                       result: dict, *, sha: str = "",
                       evidence_prefix: str = "observations",
                       execution_id: str = "",
                       log=print) -> dict:
    from . import redact, verdict

    checks = result.get("checks") or []
    if result.get("outcome") in ("not_run", "failed") or not result.get(
            "complete", result.get("outcome") not in ("not_run", "failed")):
        reason = result.get("reason") or "服务观察未完成"
        log(f"[!] 观察 {obs.get('id')} 未完成：{reason}")
        return _incomplete(obs, reason, run_id, evidence_prefix, execution_id)
    if not isinstance(checks, list) or not checks:
        log(f"[!] 观察 {obs.get('id')} 未完成：结果里没有检查项")
        return _incomplete(obs, "结果里没有检查项", run_id, evidence_prefix,
                           execution_id)

    wanted = [str(x) for x in (obs.get("checks") or [])]
    by_id = {str(c.get("id") or ""): c for c in checks if isinstance(c, dict)}
    rows = []
    resource_rows = []
    for cid in wanted:
        row = by_id.get(cid)
        if not row:
            rows.append({"id": cid, "outcome": "missing_result",
                         "text": "执行结果里没有这一项"})
            continue
        expect_file = str(row.get("expect_file") or "")
        expected_bytes = row.get("expect_bytes")
        expected_sha = str(row.get("expect_sha256") or "")
        host_sha = ""
        if expect_file:
            path = os.path.join(rootfs, *expect_file.replace("\\", "/").lstrip("/").split("/"))
            if os.path.isfile(path):
                host_sha = _sha256(path)
        resource = bool(expect_file)
        if resource:
            resource_rows.append(row)
        matched = False
        if resource:
            matched = (str(row.get("outcome")) == "resource_ok"
                       and row.get("bytes") == expected_bytes
                       and str(row.get("sha256") or "") == expected_sha
                       and (not host_sha or host_sha == expected_sha))
        effective = str(row.get("outcome") or "")
        text = _check_text(row, expected_bytes, expected_sha or host_sha)
        if resource and effective == "resource_ok" and not matched:
            effective = "resource_mismatch"
            text = "应答与固件文件不一致（长度或 SHA-256 对不上）"
        rows.append({
            "id": cid,
            "outcome": row.get("outcome"),
            "effective": effective,
            "status": row.get("status"),
            "bytes": row.get("bytes"),
            "expect_file": expect_file,
            "expect_bytes": expected_bytes,
            "expect_sha256": expected_sha or "",
            "actual_sha256": str(row.get("sha256") or ""),
            "host_sha256": host_sha,
            "matched": matched,
            "text": text,
        })

    kinds = [str(c.get("effective") or c.get("outcome") or "") for c in rows]
    if any(k in ("not_listening", "refused", "timeout", "not_run", "failed",
                 "missing_result") for k in kinds):
        core = "incomplete"
        text = "观察未完成：服务没有正常应答，无法完成资源比对"
    elif "resource_mismatch" in kinds:
        core = "resource_mismatch"
        text = "服务应答与固件文件不一致"
    elif "resource_partial" in kinds:
        core = "resource_partial"
        text = "应答被截断，无法完成完整资源比对"
    elif "resource_missing" in kinds:
        core = "resource_missing"
        text = "固件里找不到期望文件，无法比对"
    elif resource_rows and all(
            r.get("outcome") == "resource_ok" and
            next((x.get("matched") for x in rows
                  if x.get("id") == r.get("id")), False)
            for r in resource_rows):
        core = "resource_consistent"
        text = "服务提供了固件中的同一份资源；本次只覆盖这些静态读取"
    else:
        core = "incomplete"
        text = "观察未完成：没有可核对的资源检查"

    lines = _format_lines(
        {"id": obs.get("id"), "binary": obs.get("binary") or "",
         "checks": rows, "result": {"text": text}},
        run_id, execution_id)
    prefix = "/".join(part for part in str(evidence_prefix).split("/") if part)
    base = os.path.join(outdir, *prefix.split("/"), str(obs.get("id"))) \
        if prefix else os.path.join(outdir, str(obs.get("id")))
    os.makedirs(base, exist_ok=True)
    safe = "\n".join(redact.line(line) for line in lines)
    with open(os.path.join(base, "resource.txt"), "w", encoding="utf-8") as fh:
        fh.write(safe + "\n")
    evidence = {"path": f"{prefix}/{obs.get('id')}/resource.html" if prefix
                else f"{obs.get('id')}/resource.html", "line": 1}
    try:
        verdict.render_material(os.path.join(base, "resource.txt"),
                                os.path.join(base, "resource.html"),
                                title=f"{obs.get('id')} · 静态资源检查")
    except Exception:                                     # noqa: BLE001
        evidence = {}

    ok = core == "resource_consistent"
    record = {
        "schema": 1,
        "id": obs.get("id"),
        "version": int(obs.get("version") or obs.get("schema") or 1),
        "run": run_id,
        "execution": execution_id,
        "title": obs.get("title") or "静态资源一致性",
        "kind": KIND,
        "model": obs.get("model") or "",
        "binary": obs.get("binary") or "",
        "program_sha256": sha or result.get("program_sha256") or "",
        "observation_ok": ok,
        "checks": rows,
        "result": {"kind": core, "text": text},
        "related_events": 0,
        "coverage": obs.get("coverage") or "",
        "evidence": evidence,
    }
    with open(os.path.join(base, "observation.json"), "w", encoding="utf-8") as fh:
        json.dump(record, fh, ensure_ascii=False, indent=1)
    log(f"[+] 观察 {obs.get('id')}：{text}")
    return record
