"""离线动态观察：主机导出包 → VM 执行 → 主机回传合并。

Phase 1 只覆盖已登记的 DIR-615C2 登录/日志观察。设计约束：
- VM 只执行和取证，不判断漏洞、不写最终判词；
- 动态包只带实际执行的 rootfs、profile、observation、runner；
- 回传结果必须引用主机保存的 bundle/manifest 摘要，错包不动原报告；
- 同一执行编号重复导入只显示一次，不重复计数。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tarfile
import tempfile
import time
from pathlib import Path

from . import __version__
from . import logobserve, webcheck

OFFLINE_DIR = "offline"
RESULT_LIMIT = 8 * 1024 * 1024
PROFILE_PLACEHOLDER = "runner"
RESULT_SCHEMA = 1


def _sha256_path(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_json(path: str | Path) -> dict:
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh)
    return data if isinstance(data, dict) else {}


def _write_json(path: str | Path, data: dict) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)


def _canonical(data: dict) -> bytes:
    return json.dumps(data, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def manifest_digest(manifest: dict) -> str:
    """manifest 自身摘要：排除 manifest_sha256 字段。"""
    clean = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return _sha256_bytes(_canonical(clean))


def _rootfs(outdir: str, run: dict) -> str:
    unpack = run.get("unpack") or {}
    candidates = []
    if unpack.get("rootfs"):
        candidates.append(str(unpack["rootfs"]))
    if run.get("input_kind") == "dir" and run.get("input"):
        candidates.append(str(run["input"]))
    candidates += [os.path.join(outdir, "rootfs"),
                   os.path.join(outdir, "rootfs", "7z")]
    for path in candidates:
        if path and os.path.isdir(path):
            return os.path.abspath(path)
    return ""


def _compact_run_id(run_id: str) -> str:
    digits = re.sub(r"\D", "", str(run_id or ""))
    return (digits or "run")[-14:]


def _obs_for_rootfs(rootfs: str) -> list[tuple[dict, dict, str]]:
    """返回 [(observation, profile, profile_path)]。"""
    profiles = webcheck.load_profiles()
    out = []
    for obs in logobserve.load():
        path, sha = logobserve._find(rootfs, obs)
        if not path:
            continue
        name = str(obs.get("profile") or "")
        profile = profiles.get(name)
        if not profile:
            continue
        ppath = str(profile.get("_path") or "")
        if not ppath or not os.path.isfile(ppath):
            continue
        out.append((obs, profile, ppath))
    return out


def _profile_entry(profile: dict, path: str) -> dict:
    return {"name": str(profile.get("name") or ""),
            "version": int(profile.get("version") or 1),
            "sha256": _sha256_path(path),
            "digest": webcheck.profile_digest(profile)}


def _observation_entry(obs: dict) -> dict:
    path = str(obs.get("_path") or "")
    return {"id": str(obs.get("id") or ""),
            "title": str(obs.get("title") or ""),
            "profile": str(obs.get("profile") or ""),
            "binary": str(obs.get("binary") or ""),
            "sha256": _sha256_path(path) if path else "",
            "model": str(obs.get("model") or "")}


def _write_tar(bundle_dir: Path, output: str, bundle_id: str) -> str:
    with tarfile.open(output, "w:gz") as archive:
        for base, dirs, files in os.walk(bundle_dir):
            dirs.sort()
            for name in sorted(files):
                path = Path(base) / name
                rel = path.relative_to(bundle_dir).as_posix()
                info = tarfile.TarInfo(f"{bundle_id}/{rel}")
                info.size = path.stat().st_size
                # Windows 上没有可靠的 Unix 执行位；run.sh 在包里固定 0755，
                # 其余脚本 0644，用户也可以直接用 `bash run.sh`。
                mode = path.stat().st_mode & 0o777
                if rel == "run.sh":
                    mode = 0o755
                elif rel.startswith("runner/"):
                    mode = 0o644
                info.mode = mode or 0o644
                info.mtime = int(path.stat().st_mtime)
                with path.open("rb") as stream:
                    archive.addfile(info, stream)
    return _sha256_path(output)


def _write_checksums(bundle_dir: Path) -> None:
    lines = []
    for base, dirs, files in os.walk(bundle_dir):
        dirs.sort()
        for name in sorted(files):
            path = Path(base) / name
            rel = path.relative_to(bundle_dir).as_posix()
            if rel == "checksums.sha256":
                continue
            lines.append(f"{_sha256_path(path)}  {rel}")
    (bundle_dir / "checksums.sha256").write_text(
        "\n".join(lines) + "\n", encoding="utf-8")


def _runner_source(name: str) -> Path:
    return Path(__file__).with_name(name)


def _readme(manifest: dict, bundle_id: str) -> str:
    target = manifest.get("target") or {}
    return (
        "# fwmap 离线动态观察包\n\n"
        f"- bundle：`{bundle_id}`\n"
        f"- 运行号：`{manifest.get('run_id')}`\n"
        f"- 目标：`{target.get('binary')}`"
        f"（SHA-256 `{target.get('binary_sha256')}`）\n"
        f"- manifest SHA-256：`{manifest.get('manifest_sha256')}`\n\n"
        "## 在 VM 中运行\n\n"
        "```sh\n"
        "tar xzf observation-bundle-*.tar.gz\n"
        "cd " + bundle_id + "\n"
        "./run.sh\n"
        "```\n\n"
        "执行完会在上一级目录生成 `observation-result-*.tar.gz`。\n\n"
        "## 要求\n\n"
        "- Linux（推荐 Ubuntu 22.04）\n"
        "- Python 3.10+\n"
        "- `unshare`、`chroot`\n"
        "- VM 中已安装对应架构的 `qemu-<arch>-static`\n"
        "- 不需要联网；包内不包含 VM 密码或真实凭据\n\n"
        "## 先自检\n\n"
        "```sh\n"
        "./run.sh --doctor\n"
        "```\n\n"
        "## 回传\n\n"
        "把 `observation-result-*.tar.gz` 带回主机，执行：\n\n"
        "```powershell\n"
        "python -m fwmap observation attach <原输出目录> observation-result-*.tar.gz\n"
        "```\n"
    )


def pack(outdir: str, output: str | None = None, log=print) -> dict:
    """从一次已完成的主机报告生成离线动态观察包。"""
    outdir = os.path.abspath(outdir)
    run_path = os.path.join(outdir, "run.json")
    if not os.path.isfile(run_path):
        raise ValueError("输出目录里没有 run.json；请先跑一次 fwmap auto")
    run = _load_json(run_path)
    rootfs = _rootfs(outdir, run)
    if not rootfs:
        raise ValueError("找不到这次运行的 rootfs，无法打包")
    selected = _obs_for_rootfs(rootfs)
    if not selected:
        raise ValueError("没有适用于这份固件的登记动态观察")

    binaries = {str(obs.get("binary") or "") for obs, _p, _pp in selected}
    if len(binaries) != 1:
        raise ValueError("Phase 1 只支持一个目标程序；本次匹配到多个观察目标")
    binary = next(iter(binaries))
    target_path = os.path.join(rootfs, *binary.lstrip("/").split("/"))
    if not os.path.isfile(target_path):
        raise ValueError(f"rootfs 里没有目标程序：{binary}")
    target_sha = _sha256_path(target_path)

    run_id = str(run.get("started_at") or os.path.basename(outdir))
    staging = Path(tempfile.mkdtemp(prefix="fwmap-observation-pack-"))
    try:
        rootfs_tgz = staging / "rootfs.tar.gz"
        rootfs_sha = webcheck._bundle(Path(rootfs), rootfs_tgz)

        profile_entries = []
        profile_paths = {}
        for _obs, profile, ppath in selected:
            entry = _profile_entry(profile, ppath)
            if entry["name"] not in profile_paths:
                profile_paths[entry["name"]] = ppath
                profile_entries.append(entry)

        obs_entries = []
        seen_obs = set()
        for obs, _profile, _ppath in selected:
            if obs.get("id") in seen_obs:
                continue
            seen_obs.add(obs.get("id"))
            obs_entries.append(_observation_entry(obs))

        profile_sig = _sha256_bytes(_canonical({"profiles": profile_entries}))
        bundle_id = (f"obs-{_compact_run_id(run_id)}-{rootfs_sha[:8]}-"
                     f"{profile_sig[:8]}")

        archive_name = os.path.basename(str(run.get("input") or rootfs)) or "firmware"
        input_info = {
            "kind": str(run.get("input_kind") or ""),
            "name": archive_name,
            # 不把主机绝对路径写进要搬去 VM 的包；只留文件名/摘要。
            "image": (os.path.basename(str(run.get("input") or ""))
                      if run.get("input_kind") == "image" else ""),
            "image_sha256": (_sha256_path(str(run["input"]))
                             if run.get("input_kind") == "image"
                             and run.get("input")
                             and os.path.isfile(str(run["input"])) else ""),
            "rootfs_sha256": rootfs_sha,
            "rootfs_bytes": rootfs_tgz.stat().st_size,
            "repairs": run.get("unpack", {}).get("repaired") or {},
        }
        manifest = {
            "schema": 1,
            "bundle_id": bundle_id,
            "run_id": run_id,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "tool_version": __version__,
            "input": input_info,
            "target": {"model": str(selected[0][0].get("model") or ""),
                       "arch": str(selected[0][1].get("arch") or "mips"),
                       "binary": binary,
                       "binary_sha256": target_sha},
            "profiles": profile_entries,
            "observations": obs_entries,
            "requires": {
                "python": ">=3.10",
                "qemu": [str(selected[0][1].get("arch") or "mips")],
                "unshare": True,
                "chroot": True,
                "network": False,
                "disk_mb": max(512, int(rootfs_tgz.stat().st_size / 1048576) * 3 + 128),
            },
            "result_schema": RESULT_SCHEMA,
        }
        manifest["manifest_sha256"] = manifest_digest(manifest)

        bundle_dir = staging / bundle_id
        (bundle_dir / "input" / "profiles").mkdir(parents=True)
        (bundle_dir / "input" / "observations").mkdir(parents=True)
        (bundle_dir / "runner").mkdir(parents=True)
        (bundle_dir / "runner" / "schema").mkdir(parents=True)
        os.replace(rootfs_tgz, bundle_dir / "input" / "rootfs.tar.gz")

        for name, ppath in profile_paths.items():
            (bundle_dir / "input" / "profiles" / f"{name}.json").write_bytes(
                Path(ppath).read_bytes())
        for obs, _profile, _ppath in selected:
            oid = str(obs.get("id") or "")
            if oid and not (bundle_dir / "input" / "observations" / f"{oid}.json").exists():
                (bundle_dir / "input" / "observations" / f"{oid}.json").write_bytes(
                    Path(str(obs["_path"])).read_bytes())

        for name in ("offline_runner.py", "webcheck_guest.py"):
            src = _runner_source(name)
            dst = (bundle_dir / "runner" /
                   ("run_observation.py" if name == "offline_runner.py" else name))
            dst.write_bytes(src.read_bytes())
        (bundle_dir / "runner" / "schema" / "result.schema.json").write_text(
            json.dumps({"schema": RESULT_SCHEMA,
                        "result": "result.json",
                        "kind": "observation-result"}, ensure_ascii=False,
                       indent=1) + "\n", encoding="utf-8")
        (bundle_dir / "run.sh").write_text(
            "#!/bin/sh\nset -eu\ncd \"$(dirname \"$0\")\"\n"
            "exec python3 runner/run_observation.py --bundle . \"$@\"\n",
            encoding="utf-8", newline="\n")
        os.chmod(bundle_dir / "run.sh", 0o755)
        for path in (bundle_dir / "runner").glob("*.py"):
            os.chmod(path, 0o644)
        (bundle_dir / "README.md").write_text(_readme(manifest, bundle_id),
                                              encoding="utf-8")
        _write_json(bundle_dir / "manifest.json", manifest)
        _write_checksums(bundle_dir)

        output = os.path.abspath(output or os.path.join(
            outdir, f"observation-bundle-{bundle_id}.tar.gz"))
        os.makedirs(os.path.dirname(output), exist_ok=True)
        bundle_sha = _write_tar(bundle_dir, output, bundle_id)

        export_dir = os.path.join(outdir, OFFLINE_DIR)
        os.makedirs(export_dir, exist_ok=True)
        rel_bundle = (os.path.relpath(output, outdir)
                      if os.path.abspath(output).startswith(outdir + os.sep)
                      else output)
        export = {
            "schema": 1,
            "bundle_id": bundle_id,
            "manifest_sha256": manifest["manifest_sha256"],
            "run_id": run_id,
            "bundle": rel_bundle,
            "bundle_sha256": bundle_sha,
            "bundle_bytes": os.path.getsize(output),
            "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "target": manifest["target"],
            "profiles": profile_entries,
            "observations": obs_entries,
        }
        _write_json(os.path.join(export_dir, "export.json"), export)
        run["offline_export"] = {
            "bundle_id": bundle_id,
            "manifest_sha256": manifest["manifest_sha256"],
            "bundle": rel_bundle,
            "bundle_sha256": bundle_sha,
            "bundle_bytes": os.path.getsize(output),
            "exported_at": export["exported_at"],
        }
        _write_json(run_path, run)

        log(f"[+] 离线观察包：{output}")
        log(f"    bundle_id：{bundle_id}")
        log(f"    SHA-256：{bundle_sha}")
        try:
            from . import health
            health.write(outdir, state=run)
        except Exception as exc:                                # noqa: BLE001
            log(f"[!] 包已生成，但首页没刷新：{type(exc).__name__}: {exc}")
        return export
    finally:
        import shutil
        shutil.rmtree(staging, ignore_errors=True)


def _read_result_tar(path: str) -> tuple[dict, str]:
    raw = Path(path).read_bytes()
    result_sha = _sha256_bytes(raw)
    with tarfile.open(path, "r:*") as archive:
        try:
            info = archive.getmember("result.json")
        except KeyError:
            raise ValueError("结果包里没有 result.json") from None
        if info.size > RESULT_LIMIT:
            raise ValueError("结果包里的 result.json 过大")
        stream = archive.extractfile(info)
        data = stream.read(RESULT_LIMIT + 1) if stream else b""
    if len(data) > RESULT_LIMIT:
        raise ValueError("结果包里的 result.json 过大")
    try:
        result = json.loads(data)
    except ValueError as exc:
        raise ValueError(f"result.json 不是合法 JSON：{exc}") from None
    if not isinstance(result, dict):
        raise ValueError("result.json 不是对象")
    return result, result_sha


def _validate_result(export: dict, result: dict) -> tuple[dict, list[dict]]:
    if result.get("schema") != RESULT_SCHEMA:
        raise ValueError("结果 schema 不匹配")
    if result.get("kind") != "observation-result":
        raise ValueError("结果类型不匹配")
    for key in ("bundle_id", "manifest_sha256", "run_id"):
        if str(result.get(key) or "") != str(export.get(key) or ""):
            raise ValueError(f"结果与导出清单不一致：{key}")
    if not re.fullmatch(r"[A-Za-z0-9._-]{8,80}",
                         str(result.get("execution_id") or "")):
        raise ValueError("执行编号不合法")
    target = result.get("target") or {}
    expected = export.get("target") or {}
    if str(target.get("binary_sha256") or "") != str(expected.get("binary_sha256") or ""):
        raise ValueError("结果里的程序摘要与导出清单不一致")
    profiles = result.get("profiles") or []
    if not isinstance(profiles, list) or not profiles:
        raise ValueError("结果里没有 profile 记录")
    wanted = {str(p.get("name")): p for p in export.get("profiles") or []}
    seen = set()
    clean = []
    for item in profiles:
        if not isinstance(item, dict):
            raise ValueError("profile 记录格式不对")
        name = str(item.get("name") or "")
        if name not in wanted or name in seen:
            raise ValueError(f"结果里出现未导出的 profile：{name}")
        seen.add(name)
        for key in ("version", "sha256", "digest"):
            if str(item.get(key)) != str(wanted[name].get(key)):
                raise ValueError(f"profile {name} 的 {key} 与导出清单不一致")
        if not isinstance(item.get("result"), dict):
            raise ValueError(f"profile {name} 没有执行结果")
        guest_session = str(item.get("guest_session") or "")
        if guest_session and str(item["result"].get("session") or "") != guest_session:
            raise ValueError(f"profile {name} 的执行会话对不上")
        clean.append(item)
    if not seen:
        raise ValueError("结果里没有可导入的 profile")
    return result, clean


def _execution_path(outdir: str, execution_id: str) -> str:
    return os.path.join(outdir, OFFLINE_DIR, "executions", f"{execution_id}.json")


def _sanitize_result(result: dict) -> dict:
    """写进可分享报告的结果副本：保留结构和摘要，去掉原始日志正文。"""
    clone = json.loads(json.dumps(result, ensure_ascii=False))
    for item in clone.get("profiles") or []:
        guest = item.get("result") if isinstance(item, dict) else None
        if not isinstance(guest, dict):
            continue
        guest.pop("collected", None)
        guest.pop("collected_window", None)
        guest["probe"] = "〈本次观察标记值〉" if guest.get("probe") else ""
        extras = guest.get("extras")
        if isinstance(extras, list):
            guest["extras"] = [
                {k: v for k, v in (one or {}).items() if k not in ("out", "log")}
                for one in extras if isinstance(one, dict)]
    return clone


def _write_offline_readme(outdir: str) -> None:
    path = os.path.join(outdir, OFFLINE_DIR, "README.md")
    if os.path.isfile(path):
        return
    text = (
        "# 离线观察目录\n\n"
        "- `export.json`：本次导出的 bundle/清单摘要。\n"
        "- `result.json`：已脱敏的结构化结果（不含原始日志正文）。\n"
        "- `executions/`：每次回传的收据；`published=false` 表示结果已接收但首页尚未发布。\n"
        "- `evidence/`：按执行号分开的脱敏日志页。\n\n"
        "`observation-result-*.tar.gz` 是传输包，可能含原始诊断字段和日志；"
        "分享报告目录时不要把它一起发出去。\n"
    )
    try:
        Path(path).write_text(text, encoding="utf-8")
    except OSError:
        pass


def _publish(outdir: str, run: dict) -> str:
    """发布首页；返回空串表示成功，否则返回错误说明。"""
    try:
        from . import health
        health.write(outdir, state=run)
        return ""
    except Exception as exc:                                    # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"


def _apply_import(run: dict, export: dict, execution_id: str,
                  result_sha: str, records: list[dict]) -> None:
    run["observation"] = records[0] if records else {}
    run["offline_observations"] = records
    run["offline_import"] = {
        "execution_id": execution_id,
        "bundle_id": export.get("bundle_id"),
        "manifest_sha256": export.get("manifest_sha256"),
        "result_sha256": result_sha,
        "result": os.path.join(OFFLINE_DIR, "result.json"),
        "evidence": f"{OFFLINE_DIR}/evidence/{execution_id}",
        "imported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "observations": [r.get("id") for r in records],
    }


def _receipt(outdir: str, export: dict, execution_id: str, result_sha: str,
             records: list[dict], published: bool,
             publish_error: str = "") -> dict:
    return {
        "schema": 2,
        "execution_id": execution_id,
        "bundle_id": export.get("bundle_id"),
        "manifest_sha256": export.get("manifest_sha256"),
        "result_sha256": result_sha,
        "imported_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "published": published,
        "published_at": (time.strftime("%Y-%m-%dT%H:%M:%S%z")
                         if published else ""),
        "publish_error": publish_error,
        "profiles": [str(p.get("name")) for p in export.get("profiles") or []],
        "observations": [r.get("id") for r in records],
        "evidence": f"{OFFLINE_DIR}/evidence/{execution_id}",
        "records": records,
    }


def attach(outdir: str, result_path: str, log=print) -> dict:
    """把 VM 回传的结果合并回原报告；校验失败时不改任何文件。"""
    outdir = os.path.abspath(outdir)
    result_path = os.path.abspath(result_path)
    run_path = os.path.join(outdir, "run.json")
    export_path = os.path.join(outdir, OFFLINE_DIR, "export.json")
    if not os.path.isfile(run_path):
        raise ValueError("输出目录里没有 run.json")
    if not os.path.isfile(export_path):
        raise ValueError("找不到导出清单；请先执行 observation pack")
    if not os.path.isfile(result_path):
        raise ValueError(f"找不到结果包：{result_path}")
    run = _load_json(run_path)
    export = _load_json(export_path)
    result, result_sha = _read_result_tar(result_path)
    result, profiles = _validate_result(export, result)
    # 复用输出目录时必须确认导出清单属于**当前报告**，不能把旧回传挂到新报告。
    if str(run.get("started_at") or "") != str(export.get("run_id") or ""):
        raise ValueError("导出清单属于另一次运行；请对当前报告重新 observation pack")

    execution_id = str(result["execution_id"])
    previous_path = _execution_path(outdir, execution_id)
    if os.path.isfile(previous_path):
        prev = _load_json(previous_path)
        if str(prev.get("result_sha256") or "") != result_sha:
            raise ValueError("同一个执行编号对应了不同结果；拒绝覆盖已有记录")
        if prev.get("published") is True and os.path.isfile(
                os.path.join(outdir, "体检报告.html")):
            log(f"[i] 这次结果已经导入过（执行编号 {execution_id}），未重复写入")
            return {"status": "duplicate", "execution_id": execution_id,
                    "result_sha256": result_sha}
        records = prev.get("records") or []
        if not records:
            raise ValueError("上次导入未完成，且找不到可恢复的记录；请重新导入原结果包")
        _apply_import(run, export, execution_id, result_sha, records)
        _write_json(run_path, run)
        error = _publish(outdir, run)
        if error:
            raise ValueError(f"结果已接收，但首页发布仍未完成：{error}")
        prev.update(published=True, publish_error="",
                    published_at=time.strftime("%Y-%m-%dT%H:%M:%S%z"))
        _write_json(previous_path, prev)
        log(f"[+] 已补发布上次导入的结果：{execution_id}")
        return {"status": "repaired", "execution_id": execution_id,
                "result_sha256": result_sha}

    rootfs = _rootfs(outdir, run)
    if not rootfs:
        raise ValueError("找不到原报告的 rootfs，无法解释结果")
    target = export.get("target") or {}
    binary = str(target.get("binary") or "")
    binary_sha = str(target.get("binary_sha256") or "")
    if not binary or not os.path.isfile(os.path.join(rootfs, *binary.lstrip("/").split("/"))):
        raise ValueError("原报告里找不到目标程序")
    if _sha256_path(os.path.join(rootfs, *binary.lstrip("/").split("/"))) != binary_sha:
        raise ValueError("原报告的目标程序摘要已变化，拒绝导入")

    by_name = {str(p.get("name")): p for p in profiles}
    obs_all = {str(o.get("id")): o for o in logobserve.load()}
    records = []
    for entry in export.get("observations") or []:
        oid = str(entry.get("id") or "")
        obs = obs_all.get(oid)
        if not obs:
            raise ValueError(f"本机没有观察定义：{oid}")
        profile_name = str(obs.get("profile") or "")
        profile_result = by_name.get(profile_name)
        if not profile_result:
            raise ValueError(f"结果里缺少 profile：{profile_name}")
        record = logobserve.record_from_result(
            rootfs, outdir, str(export.get("run_id") or ""), obs,
            profile_result["result"], sha=binary_sha,
            evidence_prefix=f"{OFFLINE_DIR}/evidence/{execution_id}", log=log)
        records.append(record)

    # 所有校验和解释都成功后才落盘；错包不会走到这里。
    result_dir = os.path.join(outdir, OFFLINE_DIR)
    os.makedirs(result_dir, exist_ok=True)
    _write_json(os.path.join(result_dir, "result.json"), _sanitize_result(result))
    _write_offline_readme(outdir)
    executions = os.path.join(result_dir, "executions")
    os.makedirs(executions, exist_ok=True)
    receipt = _receipt(outdir, export, execution_id, result_sha, records,
                       published=False)
    _write_json(previous_path, receipt)
    _apply_import(run, export, execution_id, result_sha, records)
    _write_json(run_path, run)
    error = _publish(outdir, run)
    if error:
        receipt.update(publish_error=error, published=False)
        _write_json(previous_path, receipt)
        log(f"[!] 结果已接收，但首页发布失败：{error}")
        raise ValueError(
            f"结果已接收，但首页发布失败：{error}；修复后重试同一结果包即可续传")
    receipt.update(published=True, publish_error="",
                   published_at=time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    _write_json(previous_path, receipt)
    log(f"[+] 已导入离线观察结果：{execution_id}")
    return {"status": "imported", "execution_id": execution_id,
            "result_sha256": result_sha, "records": records}


def main(args) -> int:
    """CLI 入口：`fwmap observation pack|attach`。"""
    try:
        if getattr(args, "observation_cmd", "") == "pack":
            export = pack(args.outdir, getattr(args, "out", None))
            print(f"[+] 动态观察包：{export['bundle']}")
            print(f"    bundle_id：{export['bundle_id']}")
            print(f"    SHA-256：{export['bundle_sha256']}")
            return 0
        if getattr(args, "observation_cmd", "") == "attach":
            result = attach(args.outdir, args.result)
            if result.get("status") == "duplicate":
                return 0
            print(f"[+] 已合并：执行编号 {result['execution_id']}")
            return 0
        print("[!] 用法：fwmap observation pack|attach …")
        return 2
    except ValueError as exc:
        print(f"[!] {exc}")
        return 2
    except Exception as exc:                                    # noqa: BLE001
        print(f"[!] 操作失败：{type(exc).__name__}: {exc}")
        return 2
