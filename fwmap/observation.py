"""离线动态观察：主机导出包 → VM 执行 → 主机回传合并。

Phase 1 只覆盖已登记的 DIR-615C2 登录/日志观察。设计约束：
- VM 只执行和取证，不判断漏洞、不写最终判词；
- 动态包只带实际执行的 rootfs、profile、observation、runner；
- 回传结果必须引用主机保存的 bundle/manifest 摘要，错包不动原报告；
- 同一执行编号重复导入只显示一次，不重复计数。
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

from . import __version__
from . import logobserve, webcheck

OFFLINE_DIR = "offline"
RESULT_LIMIT = 8 * 1024 * 1024
RESULT_TAR_LIMIT = 64 * 1024 * 1024
RESULT_MEMBER_LIMIT = 128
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


def _endianness(arch: str) -> str:
    a = (arch or "").lower()
    if a in ("mipsel", "mipsle", "armel", "armle", "x86", "i386",
             "x86_64", "amd64", "aarch64"):
        return "little"
    if a in ("mips", "mipsbe", "armeb", "ppc", "powerpc"):
        return "big"
    return "unknown"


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
            "version": int(obs.get("version") or obs.get("schema") or 1),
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


def _protect_output(outdir: str, output: str) -> None:
    """不允许把产物写到报告目录本身或它的祖先。"""
    out_abs = os.path.abspath(outdir)
    target = os.path.abspath(output)
    if target == out_abs or out_abs.startswith(target + os.sep):
        raise ValueError("输出路径不能是原报告目录或其祖先目录")


def _tmp_path(output: str) -> str:
    return f"{os.path.abspath(output)}.{uuid.uuid4().hex}.tmp"


def pack(outdir: str, output: str | None = None, log=print) -> dict:
    """从一次已完成的主机报告生成离线动态观察包。"""
    outdir = os.path.abspath(outdir)
    run_path = os.path.join(outdir, "run.json")
    if not os.path.isfile(run_path):
        raise ValueError("输出目录里没有 run.json；请先跑一次 fwmap auto")
    run = _load_json(run_path)
    if not run.get("run_id"):
        # 旧报告首次重新导出时补一个独立运行号；旧裁决仍用 started_at 读。
        run["run_id"] = uuid.uuid4().hex
        run["legacy_run_id"] = str(run.get("started_at") or "")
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

    run_id = str(run.get("run_id") or run.get("started_at")
                 or os.path.basename(outdir))
    staging = Path(tempfile.mkdtemp(prefix="fwmap-observation-pack-"))
    try:
        rootfs_tgz = staging / "rootfs.tar.gz"
        rootfs_sha = webcheck._bundle(Path(rootfs), rootfs_tgz)
        log(f"[i] rootfs 归档：{rootfs_tgz.stat().st_size / 1048576:.1f} MB")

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
            "started_at": str(run.get("started_at") or ""),
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "tool_version": __version__,
            "input": input_info,
            "target": {"model": str(selected[0][0].get("model") or ""),
                       "arch": str(selected[0][1].get("arch") or "mips"),
                       "endianness": _endianness(
                           str(selected[0][1].get("arch") or "mips")),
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
        _protect_output(outdir, output)
        os.makedirs(os.path.dirname(output), exist_ok=True)
        tmp = _tmp_path(output)
        try:
            _write_tar(bundle_dir, tmp, bundle_id)
            os.replace(tmp, output)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
        bundle_sha = _sha256_path(output)
        log(f"[i] 观察包：{os.path.getsize(output) / 1048576:.1f} MB，"
            f"{len(obs_entries)} 个观察 / {len(profile_entries)} 个档案")

        export_dir = os.path.join(outdir, OFFLINE_DIR)
        os.makedirs(export_dir, exist_ok=True)
        # 导出时把“当时受支持的定义”固化下来；离线期间主机升级后，
        # attach 用这份快照解释，而不是拿新规则硬套旧结果。
        snapshot = os.path.join(export_dir, "snapshot")
        os.makedirs(os.path.join(snapshot, "profiles"), exist_ok=True)
        os.makedirs(os.path.join(snapshot, "observations"), exist_ok=True)
        _write_json(os.path.join(snapshot, "manifest.json"), manifest)
        for name, ppath in profile_paths.items():
            (Path(snapshot) / "profiles" / f"{name}.json").write_bytes(
                Path(ppath).read_bytes())
        for obs, _profile, _ppath in selected:
            oid = str(obs.get("id") or "")
            if oid:
                (Path(snapshot) / "observations" / f"{oid}.json").write_bytes(
                    Path(str(obs["_path"])).read_bytes())
        rel_bundle = (os.path.relpath(output, outdir)
                      if os.path.abspath(output).startswith(outdir + os.sep)
                      else output)
        export = {
            "schema": 1,
            "bundle_id": bundle_id,
            "manifest_sha256": manifest["manifest_sha256"],
            "run_id": run_id,
            "started_at": str(run.get("started_at") or ""),
            "bundle": rel_bundle,
            "bundle_sha256": bundle_sha,
            "bundle_bytes": os.path.getsize(output),
            "snapshot": os.path.join(OFFLINE_DIR, "snapshot"),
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
        run["observation_status"] = "exported"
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
    size = os.path.getsize(path)
    if size > RESULT_TAR_LIMIT:
        raise ValueError("结果包过大，拒绝读取")
    raw = Path(path).read_bytes()
    result_sha = _sha256_bytes(raw)
    with tarfile.open(path, "r:*") as archive:
        members = archive.getmembers()
        if len(members) > RESULT_MEMBER_LIMIT:
            raise ValueError("结果包成员过多，拒绝读取")
        for member in members:
            name = member.name.replace("\\", "/")
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError(f"结果包里有不安全路径：{member.name}")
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


_RESULT_TOP = ("schema", "kind", "bundle_id", "manifest_sha256", "run_id",
               "execution_id", "runner_version", "status", "started_at",
               "finished_at", "environment", "target")
_GUEST_KEYS = ("session", "outcome", "outcome_text", "complete", "reason",
               "error", "auth", "service", "collected_meta", "window",
               "selfcheck", "created", "probe")
_CHECK_KEYS = ("id", "path", "method", "outcome", "outcome_text", "status",
               "bytes", "connected", "sent", "page", "elapsed_ms",
               "content_length", "expect_file", "expect_bytes",
               "expect_sha256", "sha256", "truncated", "error", "diagnostic",
               "markers")


def _sanitize_result(result: dict) -> dict:
    """允许清单副本：只保留结构化事实，不保留原始日志/HTTP 正文。"""
    clean = {k: result.get(k) for k in _RESULT_TOP if k in result}
    env = clean.get("environment")
    if isinstance(env, dict):
        clean["environment"] = {k: env.get(k) for k in
                                ("python", "platform", "qemu") if k in env}
    profiles = []
    for item in result.get("profiles") or []:
        if not isinstance(item, dict):
            continue
        one = {"name": item.get("name"), "version": item.get("version"),
               "sha256": item.get("sha256"), "digest": item.get("digest"),
               "guest_session": item.get("guest_session")}
        guest = item.get("result") if isinstance(item.get("result"), dict) else {}
        safe = {k: guest.get(k) for k in _GUEST_KEYS if k in guest}
        auth = guest.get("auth")
        if isinstance(auth, dict):
            safe["auth"] = {k: auth.get(k) for k in
                            ("requested", "ok", "stage", "status", "bytes",
                             "username", "graph_id", "cookie", "error",
                             "started", "finished") if k in auth}
        service = guest.get("service")
        if isinstance(service, dict):
            safe["service"] = {k: service.get(k) for k in
                               ("alive_after", "exit", "signal", "pid")
                               if k in service}
        checks = []
        for check in guest.get("checks") or []:
            if isinstance(check, dict):
                checks.append({k: check.get(k) for k in _CHECK_KEYS
                               if k in check})
        if checks:
            safe["checks"] = checks
        extras = []
        for extra in guest.get("extras") or []:
            if isinstance(extra, dict):
                extras.append({k: extra.get(k) for k in
                               ("cmd", "exit", "alive", "pid", "error")
                               if k in extra})
        if extras:
            safe["extras"] = extras
        if "probe" in safe:
            safe["probe"] = "〈本次观察标记值〉" if safe["probe"] else ""
        one["result"] = safe
        profiles.append(one)
    clean["profiles"] = profiles
    return clean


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
    run["observations"] = records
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


def _snapshot_observations(outdir: str, export: dict) -> dict[str, dict]:
    """优先用导出时的观察定义；没有快照时才回退本机定义，并核对摘要。"""
    snap = Path(outdir) / str(export.get("snapshot")
                              or os.path.join(OFFLINE_DIR, "snapshot"))
    local = {str(o.get("id")): o for o in logobserve.load()}
    out = {}
    for entry in export.get("observations") or []:
        oid = str(entry.get("id") or "")
        if not oid:
            continue
        path = snap / "observations" / f"{oid}.json"
        data = None
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                data = None
            if isinstance(data, dict) and entry.get("sha256"):
                if _sha256_path(str(path)) != str(entry["sha256"]):
                    raise ValueError(f"导出快照里的观察定义摘要不匹配：{oid}")
        if data is None:
            data = local.get(oid)
            if not data:
                raise ValueError(f"找不到观察定义：{oid}")
            if entry.get("sha256") and str(data.get("_path") or ""):
                if _sha256_path(str(data["_path"])) != str(entry["sha256"]):
                    raise ValueError(
                        f"本机观察定义已更新，和导出时不一致：{oid}；请重新导出")
        data = dict(data)
        data["_path"] = str(path) if path.is_file() else data.get("_path", "")
        out[oid] = data
    return out


def _attach_impl(outdir: str, result_path: str, log=print) -> dict:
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
    if export.get("kind") == "rv64-reference":
        from . import reference_boot
        return reference_boot.attach(outdir, result, result_sha, export, run)
    log(f"[i] 回传包：{os.path.getsize(result_path) / 1024:.1f} KB")
    result, profiles = _validate_result(export, result)
    # 复用输出目录时必须确认导出清单属于**当前报告**，不能把旧回传挂到新报告。
    current_run_id = str(run.get("run_id") or run.get("started_at") or "")
    if current_run_id != str(export.get("run_id") or ""):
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
        run["executor_status"] = str(prev.get("executor_status") or "")
        run["observation_status"] = "published"
        _write_json(run_path, run)
        error = _publish(outdir, run)
        if error:
            run["observation_status"] = "publish_failed"
            _write_json(run_path, run)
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
    obs_all = _snapshot_observations(outdir, export)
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
            evidence_prefix=f"{OFFLINE_DIR}/evidence/{execution_id}",
            execution_id=execution_id, log=log)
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
    receipt["executor_status"] = str(result.get("status") or "")
    _write_json(previous_path, receipt)
    _apply_import(run, export, execution_id, result_sha, records)
    run["executor_status"] = str(result.get("status") or "")
    run["observation_status"] = "published"
    _write_json(run_path, run)
    error = _publish(outdir, run)
    if error:
        receipt.update(publish_error=error, published=False)
        _write_json(previous_path, receipt)
        run["observation_status"] = "publish_failed"
        _write_json(run_path, run)
        log(f"[!] 结果已接收，但首页发布失败：{error}")
        raise ValueError(
            f"结果已接收，但首页发布失败：{error}；修复后重试同一结果包即可续传")
    receipt.update(published=True, publish_error="",
                   published_at=time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    _write_json(previous_path, receipt)
    log(f"[+] 已导入离线观察结果：{execution_id}")
    return {"status": "imported", "execution_id": execution_id,
            "result_sha256": result_sha, "records": records}


@contextlib.contextmanager
def _attach_lock(outdir: str):
    """进程级独占锁：进程退出/被杀时由操作系统释放，不会留下死锁。"""
    lock_dir = os.path.join(outdir, OFFLINE_DIR)
    os.makedirs(lock_dir, exist_ok=True)
    lock = os.path.join(lock_dir, ".attach.lock")
    fh = open(lock, "a+b")
    try:
        if os.name == "nt":
            import msvcrt
            if fh.tell() == 0:
                fh.write(b"\0")
                fh.flush()
            fh.seek(0)
            try:
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                raise ValueError("这个报告正在被另一个导入操作使用，请稍后重试") from None
        else:
            import fcntl
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise ValueError("这个报告正在被另一个导入操作使用，请稍后重试") from None
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except Exception:                                   # noqa: BLE001
            pass
        fh.close()


def attach(outdir: str, result_path: str, log=print) -> dict:
    outdir = os.path.abspath(outdir)
    with _attach_lock(outdir):
        return _attach_impl(outdir, result_path, log=log)


def _method_text(export: dict) -> str:
    kind = str(export.get("kind") or "")
    if kind == "rv64-reference":
        return "TinyEMU 2019-12-21 整机模拟（RISC-V RV64）"
    if kind in ("", "observation"):
        return "qemu-user + chroot（离线 VM）"
    return "模拟方式未记录"


def _completion(run: dict) -> dict:
    """按已确认的阶段记录计算完成度；不把「没跑到」写成「完成」。"""
    obs = run.get("offline_observations") or []
    if not obs and run.get("observation"):
        obs = [run["observation"]]
    total = len(obs)
    done = sum(1 for rec in obs if rec.get("observation_ok") is True)
    for rec in obs:
        if str(rec.get("id") or "") == "rv64-boot":
            checks = rec.get("checks") or []
            if checks:
                total = len(checks)
                done = sum(
                    1 for c in checks
                    if "未取得该阶段证据" not in str(c.get("text") or ""))
            break
    if total <= 0:
        status = str(run.get("status") or "partial")
        label = "未完成（0/0）" if status != "completed" else "完成（0/0）"
        return {"status": status, "done": 0, "total": 0, "label": label}
    if done >= total:
        status, label = "completed", f"完成（{done}/{total}）"
    elif done > 0:
        status, label = "partial", f"部分完成（{done}/{total}）"
    else:
        status, label = "failed", f"未完成（0/{total}）"
    return {"status": status, "done": done, "total": total, "label": label}


def _share_html(run: dict, export: dict, records: list[dict],
                env: dict, summary: dict | None = None,
                completion: dict | None = None) -> str:
    import html
    target = export.get("target") or {}
    summary = summary or {}
    completion = completion or _completion(run)
    method = _method_text(export)
    bundle_id = str(export.get("bundle_id") or "")
    execution_id = str((run.get("offline_import") or {}).get("execution_id") or "")
    model = str(target.get("model") or "")
    binary = str(target.get("binary") or "")
    binary_sha = str(target.get("binary_sha256") or "")
    target_source = str(target.get("source") or "")
    target_note = str(target.get("note") or "")
    target_conflict = str(target.get("conflict") or "")
    if target_conflict:
        reason = f"：{target_note}" if target_note else ""
        build = (f"{html.escape(model)}（<code>{html.escape(binary)}</code>，"
                 f"SHA-256 <code>{html.escape(binary_sha)}</code>；"
                 f"<b>客体文件摘要冲突</b>（构建摘要冲突{html.escape(reason)}））")
        build_source = "<p><b>构建来源</b>：冲突</p>"
    elif model and binary and binary_sha and target_source == "未核对":
        reason = f"：{target_note}" if target_note else ""
        build = (f"{html.escape(model)}（<code>{html.escape(binary)}</code>，"
                 f"SHA-256 <code>{html.escape(binary_sha)}</code>；"
                 f"<b>客体文件摘要未核对</b>（构建摘要未核对{html.escape(reason)}））")
        build_source = "<p><b>构建来源</b>：未核对</p>"
    elif model and binary and binary_sha:
        build = (f"{html.escape(model)}（<code>{html.escape(binary)}</code>，"
                 f"SHA-256 <code>{html.escape(binary_sha)}</code>）")
        source = target_source or "导出清单"
        build_source = f"<p><b>构建来源</b>：{html.escape(source)}</p>"
    elif model:
        reason = f"：{target_note}" if target_note else ""
        build = (f"{html.escape(model)}（<b>客体文件摘要未核对</b>"
                 f"（构建摘要未核对{html.escape(reason)}））")
        build_source = ""
    else:
        build = "未记录"
        build_source = ""

    # 模拟器摘要与客体文件摘要是两件事：前者说明跑了哪个 TinyEMU 构建，
    # 后者说明包里的内核等文件是否与清单一致。首页两件事都要能看见。
    emu_sha = ""
    emu_source = ""
    for rec in records:
        if str(rec.get("id") or "") == "rv64-boot":
            emu_sha = str(rec.get("emulator_sha256") or "")
            emu_source = str(rec.get("emulator_source") or "")
            break
    if emu_sha:
        if not emu_source:
            from . import reference_boot as _rb
            emu_source = ("已登记构建" if emu_sha == _rb.KNOWN_EMULATOR_SHA256
                          else "未与登记构建核对")
        emu_text = (f"TinyEMU 2019-12-21，SHA-256 <code>{html.escape(emu_sha)}</code>"
                    f"（{html.escape(emu_source)}）")
    elif str(export.get("kind") or "") == "rv64-reference":
        emu_text = "当时未记录"
    else:
        emu_text = ""
    emu_line = (f"<p><b>模拟器构建</b>：{emu_text}</p>" if emu_text else "")
    method_note = "（导出类型未登记）" if method == "模拟方式未记录" else ""
    scope = ""
    if str(export.get("kind") or "") == "rv64-reference":
        scope = (f"<p><b>证据范围</b>：阶段摘录"
                 f"（{completion['done']}/{completion['total']}）；"
                 "完整串口上下文未随本包保存。</p>")
    rows = []
    for rec in records:
        result = rec.get("result") or {}
        log = rec.get("log") or {}
        channel = rec.get("channel") or {}
        events = rec.get("events") or []
        evidence = rec.get("evidence")
        if isinstance(evidence, dict):
            evidence = evidence.get("path")
        ev_path = html.escape(str(evidence or ""))
        evidence_link = (f'<a href="{ev_path}">打开脱敏证据</a>'
                         if ev_path else "本份分享报告没有可打开的证据页")
        ev_rows = ""
        for event in events[:20]:
            line = html.escape(str(event.get("line") or ""))
            anchor = f'<a href="{ev_path}#L{line}">#L{line}</a>' if ev_path else f"#L{line}"
            ev_rows += (f"<tr><td>{anchor}</td><td><code>{html.escape(str(event.get('field') or '—'))}</code></td>"
                        f"<td>{html.escape(str(event.get('kind') or '—'))}</td></tr>")
        ev_table = ("<table><tr><th>行</th><th>字段</th><th>判断</th></tr>"
                    + ev_rows + "</table>") if events else ""

        def stage_text(check):
            label = html.escape(str(check.get("text") or ""))
            line = check.get("line")
            if (ev_path and rec.get("id") == "rv64-boot" and line
                    and "未取得该阶段证据" not in label):
                return f'<a href="{ev_path}#L{line}">{label}</a>'
            return label

        check_rows = "".join(
            f"<tr><td><code>{html.escape(str(c.get('id') or ''))}</code></td>"
            f"<td>{stage_text(c)}</td></tr>"
            for c in (rec.get("checks") or []))
        check_table = ("<table><tr><th>检查</th><th>事实</th></tr>"
                       + check_rows + "</table>") if check_rows else ""
        log_line = ""
        if log.get("source") or log.get("bytes") is not None:
            log_line = (f"<p><b>日志源</b>：<code>{html.escape(str(log.get('source') or ''))}</code>"
                        f"，读取 {html.escape(str(log.get('bytes', 0)))} 字节 / "
                        f"{html.escape(str(log.get('lines', 0)))} 行，应用行 "
                        f"{html.escape(str(log.get('app_lines', 0)))}；通道自检"
                        f"{html.escape('通过' if channel.get('ok') else '未通过/未核实')}。</p>")
        rows.append(f"""
        <section>
          <h2>{html.escape(str(rec.get('title') or rec.get('id') or '观察'))}</h2>
          <p><b>操作</b>：<code>{html.escape(str(rec.get('binary') or ''))}</code>
             {html.escape(str((rec.get('operation') or {}).get('path') or ''))}</p>
          <p><b>请求</b>：{html.escape(str((rec.get('operation') or {}).get('basis') or '未记录'))}</p>
          <p><b>结果</b>：{html.escape(str(result.get('text') or '未记录'))}</p>
          {log_line}
          {check_table}
          <p><b>关联事件</b>：{html.escape(str(rec.get('related_events', 0)))} 条</p>
          {ev_table}
          <p>{evidence_link}</p>
        </section>""")
    body = "".join(rows) or "<p>本次没有可分享的观察记录。</p>"
    static = ""
    if summary and export.get("kind") != "rv64-reference":
        static = (
            "<p><b>静态检查摘要</b>：候选链 "
            f"{html.escape(str(summary.get('chains', '未记录')))}，"
            f"静态保留 {html.escape(str(summary.get('kept', '未记录')))}，"
            f"已公开漏洞命中 {html.escape(str(summary.get('known', '未记录')))}，"
            f"模型判词 {html.escape(str(summary.get('verdicts', 0)))} 条"
            f"（成立 {html.escape(str(summary.get('vulnerable', 0)))}、"
            f"疑似 {html.escape(str(summary.get('suspected', 0)))}、"
            f"已排除 {html.escape(str(summary.get('refuted', 0)))}、"
            f"未完成 {html.escape(str(summary.get('unfinished', 0)))}）。</p>")
    env_text = html.escape(json.dumps(env, ensure_ascii=False)) if env else "未记录"
    result_sha = str(export.get("result_sha256") or "")
    result_line = (f"<p><b>VM 回传结果包 SHA-256</b>：<code>"
                   f"{html.escape(result_sha)}</code></p>") if result_sha else ""
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>fwmap 可分享报告</title>
<style>body{{font-family:"Microsoft YaHei",sans-serif;max-width:980px;margin:32px auto;
line-height:1.6;color:#1f2937}}code{{background:#f3f4f6;padding:1px 4px}}table{{border-collapse:collapse}}
td,th{{border:1px solid #d1d5db;padding:4px 8px}}section{{margin:24px 0;padding-top:8px;
border-top:1px solid #e5e7eb}}</style></head><body>
<h1>fwmap 可分享报告</h1>
<p><b>客体文件摘要</b>：{build}</p>
{build_source}
<p><b>bundle</b>：<code>{html.escape(bundle_id)}</code>
　<b>执行编号</b>：<code>{html.escape(execution_id or '未记录')}</code></p>
{result_line}
<p><b>状态</b>：{html.escape(completion['label'])}</p>
<p><b>模拟方式</b>：{html.escape(method + method_note)}</p>
{emu_line}
<p><b>环境</b>：{env_text}</p>
{scope}
{static}
{body}
<p>本页只包含脱敏后的观察与证据；原始传输包、原始日志和宿主路径不在分享件内。</p>
</body></html>"""


def _share_execution(outdir: str, run: dict, export: dict) -> tuple[str, dict, dict]:
    """从 run.json 定位本次执行收据；编号冲突时明确报字段，不猜。"""
    run_id = str(run.get("run_id") or run.get("started_at") or "")
    execution_id = str((run.get("offline_import") or {}).get("execution_id") or "")
    if not execution_id:
        raise ValueError("执行记录缺少 offline_import.execution_id")
    export_run = str(export.get("run_id") or "")
    if run_id and export_run and run_id != export_run:
        raise ValueError(
            f"执行记录冲突：run.json.run_id={run_id}，export.json.run_id={export_run}")
    receipt_path = os.path.join(outdir, OFFLINE_DIR, "executions",
                               f"{execution_id}.json")
    if not os.path.isfile(receipt_path):
        raise ValueError(f"找不到执行收据：offline/executions/{execution_id}.json")
    receipt = _load_json(receipt_path)
    receipt_result = receipt.get("result") or {}
    receipt_exec = str(receipt.get("execution_id")
                       or receipt_result.get("execution_id") or "")
    if receipt_exec != execution_id:
        raise ValueError(
            f"执行记录冲突：run.json 执行号={execution_id}，"
            f"收据执行号={receipt_exec or '未记录'}")
    if receipt.get("bundle_id") and export.get("bundle_id") \
            and str(receipt["bundle_id"]) != str(export["bundle_id"]):
        raise ValueError(
            f"执行记录冲突：收据 bundle_id={receipt['bundle_id']}，"
            f"export.json bundle_id={export['bundle_id']}")
    records = run.get("offline_observations") or []
    if not records and run.get("observation"):
        records = [run["observation"]]
    receipt_records = receipt.get("records") or []
    for rec in records:
        rid = str(rec.get("id") or "")
        if receipt_records:
            same = [x for x in receipt_records
                    if isinstance(x, dict) and str(x.get("id") or "") == rid]
            if not same:
                raise ValueError(f"执行记录冲突：收据里没有观察 {rid}")
            receipt_rec = same[0]
            if receipt_rec.get("run") and str(receipt_rec["run"]) != run_id:
                raise ValueError(
                    f"执行记录冲突：观察 {rid} 的收据 run={receipt_rec['run']}，"
                    f"run.json run_id={run_id}")
            for key in ("checks", "result", "observation_ok"):
                if receipt_rec.get(key) != rec.get(key):
                    raise ValueError(
                        f"执行记录冲突：观察 {rid} 的 {key} 与收据不一致")
    if "lines" in receipt_result:
        from . import reference_boot as rb
        lines = receipt_result.get("lines")
        if not isinstance(lines, list):
            raise ValueError("执行记录冲突：收据 lines 不是列表")
        expected = []
        for i, (key, label) in enumerate(zip(rb.IDS, rb.LABELS)):
            fact = lines[i] if i < len(lines) else "未取得该阶段证据"
            expected.append({"id": key, "text": label + " · " + str(fact),
                             "line": i + 1})
        for rec in records:
            if str(rec.get("id") or "") == "rv64-boot" \
                    and rec.get("checks") != expected:
                raise ValueError("执行记录冲突：RV64 阶段记录与收据 lines 不一致")
        if receipt_result.get("files") and export.get("files") \
                and receipt_result["files"] != export["files"]:
            raise ValueError("执行记录冲突：收据 files 与 export.json 不一致")
    return execution_id, receipt, receipt_result


def share(outdir: str, output: str | None = None, log=print) -> dict:
    """生成可独立交付的分享目录/ZIP；不读取原始传输包。"""
    import html  # noqa: F401
    import shutil
    import zipfile
    outdir = os.path.abspath(outdir)
    run = _load_json(os.path.join(outdir, "run.json"))
    export = _load_json(os.path.join(outdir, OFFLINE_DIR, "export.json"))
    if not export:
        raise ValueError("找不到导出清单；请先 observation pack")
    records = run.get("offline_observations") or []
    if not records and run.get("observation"):
        records = [run["observation"]]
    if not records:
        raise ValueError("当前报告还没有可分享的观察结果")
    completion = _completion(run)
    execution_id, receipt, receipt_result = _share_execution(outdir, run, export)
    result_sha = str(receipt.get("result_sha256") or receipt.get("sha256") or "")
    target = export.get("target") or {}
    if str(export.get("kind") or "") == "rv64-reference":
        # 与 interpret 共用主机清单核验；旧 RV64 归档可能只有型号/架构。
        from . import reference_boot
        reference_boot._verify_export(export)
        target = reference_boot.target_view(outdir, export)
        if target.get("conflict"):
            raise ValueError("构建来源冲突：" + str(target.get("note") or "清单不一致"))
    export_view = dict(export, target=target, result_sha256=result_sha)
    env = {}
    raw_result = os.path.join(outdir, OFFLINE_DIR, "result.json")
    if os.path.isfile(raw_result):
        try:
            env = _load_json(raw_result).get("environment") or {}
        except (OSError, ValueError):
            env = {}
    rep_path = os.path.join(outdir, "report.json")
    verdict_path = os.path.join(outdir, "verdicts.json")
    rep = _load_json(rep_path) if os.path.isfile(rep_path) else {}
    verdicts = _load_json(verdict_path) if os.path.isfile(verdict_path) else {}
    items = verdicts.get("items") if isinstance(verdicts, dict) else []
    stats = rep.get("stats") or {}
    summary = {
        "chains": stats.get("chains", "未记录"),
        "kept": stats.get("kept", "未记录"),
        "known": stats.get("known", "未记录"),
        "verdicts": len(items or []),
        "vulnerable": sum(1 for x in items or []
                          if x.get("status") == "vulnerable"),
        "suspected": sum(1 for x in items or []
                         if x.get("status") == "suspected"),
        "refuted": sum(1 for x in items or []
                       if x.get("status") == "refuted"),
        "unfinished": sum(1 for x in items or []
                          if x.get("status") == "unfinished"),
    }
    staging = Path(tempfile.mkdtemp(prefix="fwmap-share-"))
    try:
        share_dir = staging / "share"
        (share_dir / "evidence").mkdir(parents=True)
        evidence_pages = {}
        report_root = Path(outdir).resolve()
        for rec in records:
            oid = str(rec.get("id") or "observation")
            if Path(oid).name != oid or oid in (".", ".."):
                raise ValueError("观察编号不能用作分享目录名")
            dest = share_dir / "evidence" / oid
            if rec.get("kind") == "resource":
                from . import resourceobserve
                name = resourceobserve.render_record(
                    rec, str(dest), str(run.get("run_id") or ""), execution_id)
                evidence_pages[oid] = (dest / name).relative_to(
                    share_dir).as_posix()
                continue
            if str(rec.get("id") or "") == "rv64-boot" \
                    or str(export.get("kind") or "") == "rv64-reference":
                from . import reference_boot
                name = reference_boot.render_evidence(
                    rec, run, execution_id, receipt_result, target, str(dest))
                evidence_pages[oid] = (dest / name).relative_to(
                    share_dir).as_posix()
                continue
            evidence = rec.get("evidence") or {}
            src = str(evidence.get("path") or "")
            if not src:
                continue
            page = report_root / src.replace("\\", "/")
            if page.name not in ("log.html", "resource.html"):
                continue
            for source in (page, page.with_suffix(".txt")):
                if not source.resolve().is_relative_to(report_root):
                    raise ValueError("证据文件位于报告目录之外")
                if source.is_file():
                    dst = dest / source.name
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(source, dst)
                    if source == page:
                        evidence_pages[oid] = dst.relative_to(share_dir).as_posix()
        manifest = {
            "schema": 1,
            "kind": "fwmap-share",
            "bundle_id": export.get("bundle_id"),
            "run_id": export.get("run_id"),
            "execution_id": execution_id,
            "result_sha256": result_sha,
            # 过渡别名：旧读者按原含义读取 receipt_sha256。
            "receipt_sha256": result_sha,
            "target": target,
            "status": completion["status"],
            "completion": completion,
            "method": _method_text(export),
            "environment": env,
            "static": summary,
            "checks": [{
                "id": rec.get("id"),
                "title": rec.get("title"),
                "binary": rec.get("binary"),
                "operation": rec.get("operation"),
                "result": rec.get("result"),
                "emulator_sha256": rec.get("emulator_sha256"),
                "emulator_verified": rec.get("emulator_verified"),
                "emulator_source": rec.get("emulator_source"),
                "log": {k: (rec.get("log") or {}).get(k) for k in
                        ("source", "bytes", "lines", "app_lines", "read_bytes",
                         "read_full", "truncated")},
                "channel": (rec.get("log") or {}).get("channel") or {},
                "related_events": rec.get("related_events", 0),
                "events": rec.get("events") or [],
                "checks": rec.get("checks") or [],
                "evidence": evidence_pages.get(str(rec.get("id") or "observation")),
            } for rec in records],
        }
        _write_json(share_dir / "manifest.json", manifest)
        (share_dir / "index.html").write_text(
            _share_html(run, export_view, manifest["checks"], env, summary,
                        completion=completion),
            encoding="utf-8", newline="\n")
        (share_dir / "README.md").write_text(
            "# fwmap 可分享报告\n\n"
            "本目录只含脱敏后的观察、证据和元数据；不包含原始传输包、"
            "原始日志正文或宿主绝对路径。\n", encoding="utf-8", newline="\n")
        output = os.path.abspath(output or os.path.join(
            outdir, f"share-{export.get('bundle_id') or 'observation'}.zip"))
        _protect_output(outdir, output)
        os.makedirs(os.path.dirname(output), exist_ok=True)
        if output.lower().endswith(".zip"):
            if os.path.isdir(output):
                raise ValueError("分享目标是一个目录，不是 ZIP 文件")
            tmp = _tmp_path(output)
            try:
                with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
                    for base, _dirs, files in os.walk(share_dir):
                        for name in files:
                            path = Path(base) / name
                            zf.write(path,
                                     path.relative_to(share_dir).as_posix())
                os.replace(tmp, output)
            finally:
                if os.path.exists(tmp):
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
        else:
            if os.path.exists(output):
                raise ValueError("分享目录已存在；请换一个新目录，或删掉旧目录后重试")
            parent = os.path.dirname(output) or "."
            tmpdir = tempfile.mkdtemp(prefix=".share-copy-", dir=parent)
            try:
                target = os.path.join(tmpdir, "share")
                shutil.copytree(share_dir, target)
                os.replace(target, output)
            finally:
                shutil.rmtree(tmpdir, ignore_errors=True)
        log(f"[+] 可分享报告：{output}")
        return {"path": output, "bundle_id": export.get("bundle_id"),
                "checks": len(records), "status": completion["status"]}
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def main(args) -> int:
    """CLI 入口：`fwmap observation pack|attach`。"""
    try:
        if getattr(args, "observation_cmd", "") == "pack-reference":
            from . import reference_boot
            print(reference_boot.pack(args.assets, args.outdir))
            return 0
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
        if getattr(args, "observation_cmd", "") == "share":
            result = share(args.outdir, getattr(args, "out", None))
            print(f"[+] 分享件：{result['path']}")
            return 0
        print("[!] 用法：fwmap observation pack|attach …")
        return 2
    except ValueError as exc:
        print(f"[!] {exc}")
        return 2
    except Exception as exc:                                    # noqa: BLE001
        print(f"[!] 操作失败：{type(exc).__name__}: {exc}")
        return 2
