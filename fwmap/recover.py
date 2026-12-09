"""解包失败后的诊断与继续：候选目录、父归档和子归档。

一条原则：**失败时已经提取到的文件不能丢**。解包层把工具产物留在
`unpack-attempts/` 并登记成候选；这里负责让 CLI、GUI 和首页读到同一份
`unpack.json`，并从一个候选生成独立子归档。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import tempfile
import time
from pathlib import Path

__all__ = [
    "load_diagnosis", "diagnosis_markdown", "resolve_candidate",
    "validate_output", "resume",
]


def _load_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json_atomic(path: str, data: dict) -> None:
    tmp = path + ".tmp-%s" % os.getpid()
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1, default=str)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass


def _inside(root: str, path: str) -> bool:
    try:
        root_r = os.path.realpath(root)
        p_r = os.path.realpath(path)
        return p_r == root_r or p_r.startswith(root_r + os.sep)
    except OSError:
        return False


def _short(value: object, limit: int = 180) -> str:
    text = " ".join(str(value or "").split())
    return (text[:limit] + "…") if len(text) > limit else text


def _scrub(value: object, paths: tuple[str, ...], limit: int = 180) -> str:
    """诊断页不展示本机绝对路径。"""
    text = str(value or "")
    for path in paths:
        if path:
            # OSError formats its filename with repr(), escaping Windows separators.
            text = text.replace(repr(path)[1:-1], "<本机路径>")
            text = text.replace(path, "<本机路径>")
            text = text.replace(path.replace("\\", "/"), "<本机路径>")
    return _short(text, limit)


def _candidate_key(value) -> str:
    text = str(value or "").strip().lower()
    return text[1:] if text.startswith("c") and text[1:].isdigit() else text


def load_diagnosis(parent: str) -> dict:
    """读父归档的解包诊断；旧归档缺字段时明确写「当时未记录」。"""
    parent = os.path.abspath(parent)
    run = _load_json(os.path.join(parent, "run.json"))
    unpack = _load_json(os.path.join(parent, "unpack.json"))
    if not unpack and isinstance(run.get("unpack"), dict):
        unpack = dict(run["unpack"])
    candidates = unpack.get("candidates") or []
    if not isinstance(candidates, list):
        candidates = []
    status = str(unpack.get("status") or unpack.get("reason") or "")
    if not unpack:
        status = "missing_record"
    elif not candidates and str(unpack.get("ok")) not in ("True", "true") \
            and not status:
        status = "legacy"
    return {
        "parent": parent,
        "run": run,
        "unpack": unpack,
        "candidates": candidates,
        "status": status,
        "run_id": str(run.get("run_id") or ""),
        "image": str(unpack.get("image") or run.get("input") or ""),
        "image_sha256": str(unpack.get("image_sha256") or ""),
        "home": os.path.join(parent, "体检报告.html"),
    }


def resolve_candidate(parent: str, candidate_id) -> tuple[dict, str, dict]:
    """按编号找候选；路径按父归档解析，拒绝 ../、绝对路径和链接越界。"""
    diag = load_diagnosis(parent)
    candidates = diag["candidates"]
    if not candidates:
        raise ValueError("这个归档没有候选目录；如果是旧归档，请重新解包一次")
    want = _candidate_key(candidate_id)
    cand = next((c for c in candidates if _candidate_key(c.get("id")) == want), None)
    if cand is None:
        ids = "、".join(str(c.get("id")) for c in candidates)
        raise ValueError(f"候选编号 {candidate_id} 不存在；可用编号：{ids}")
    rel = str(cand.get("relpath") or "").replace("\\", "/").strip()
    if rel in ("", ".", "./", "/"):
        raise ValueError("候选路径不能是父归档本身")
    if not rel or rel.startswith("/") or rel.startswith("../") or rel == ".." \
            or "/../" in rel:
        raise ValueError("候选路径不是归档内的相对路径")
    parent_abs = os.path.abspath(parent)
    cand_abs = os.path.abspath(os.path.join(parent_abs, *rel.split("/")))
    parent_real = os.path.realpath(parent_abs)
    cand_real = os.path.realpath(cand_abs)
    if cand_real == parent_real:
        raise ValueError("候选路径不能是父归档本身")
    if not _inside(parent_real, cand_real):
        raise ValueError("候选路径越出父归档")
    if not os.path.isdir(cand_abs):
        raise ValueError("候选目录不存在，可能已移动或删除；请重新解包")
    return cand, cand_abs, diag


def validate_output(parent: str, outdir: str) -> str:
    """输出必须是新目录：不覆盖父归档，不在父归档/其输入树里，也不已有结果。"""
    parent_abs = os.path.abspath(parent)
    out_abs = os.path.abspath(outdir)
    if out_abs == parent_abs:
        raise ValueError("输出目录不能是父归档本身")
    if _inside(parent_abs, out_abs):
        raise ValueError("输出目录不能建在父归档里面")
    if _inside(out_abs, parent_abs):
        raise ValueError("输出目录不能包含父归档")
    if os.path.exists(out_abs):
        if not os.path.isdir(out_abs):
            raise ValueError("输出路径已存在且不是目录")
        try:
            with os.scandir(out_abs) as entries:
                if next(entries, None) is not None:
                    raise ValueError("输出目录已有文件，请换一个新目录")
        except OSError as exc:
            raise ValueError(f"无法检查输出目录：{exc}") from exc
    return out_abs


def _link_target_for_child(src_root: str, dst_root: str, target_path: str,
                           real: str) -> str | None:
    """把候选内的链接目标映射成子归档内的相对目标，避免指回父归档。"""
    try:
        rel = os.path.relpath(real, src_root)
    except ValueError:
        return None
    if rel in ("", ".") or rel == ".." or rel.startswith(".." + os.sep):
        return None
    child_target = os.path.join(dst_root, rel)
    try:
        return os.path.relpath(child_target, os.path.dirname(target_path))
    except ValueError:
        return None


def _copy_candidate(src: str, dst: str) -> dict:
    """复制候选目录；只解析指向候选内部的符号链接，外部目标跳过并计数。"""
    stat = {"files": 0, "links": 0, "copied_links": 0, "skipped_links": 0}
    os.makedirs(dst, exist_ok=True)
    src_abs = os.path.abspath(src)
    for base, dirs, files in os.walk(src_abs, followlinks=False):
        rel_base = os.path.relpath(base, src_abs)
        target_base = dst if rel_base == "." else os.path.join(dst, rel_base)
        os.makedirs(target_base, exist_ok=True)
        keep_dirs = []
        for name in dirs:
            path = os.path.join(base, name)
            if os.path.islink(path):
                continue
            keep_dirs.append(name)
        dirs[:] = keep_dirs
        for name in files:
            source = os.path.join(base, name)
            target = os.path.join(target_base, name)
            if os.path.islink(source):
                stat["links"] += 1
                real = os.path.realpath(source)
                if not _inside(src_abs, real):
                    stat["skipped_links"] += 1
                    continue
                mapped = _link_target_for_child(src_abs, dst, target, real)
                if mapped is None:
                    stat["skipped_links"] += 1
                    continue
                try:
                    os.symlink(mapped, target)
                    stat["copied_links"] += 1
                except OSError:
                    # Windows 普通账户建不了符号链接：退到目标文件的独立副本。
                    if os.path.isfile(real):
                        shutil.copy2(real, target)
                        stat["files"] += 1
                    else:
                        stat["skipped_links"] += 1
                continue
            shutil.copy2(source, target)
            stat["files"] += 1
    return stat


def _host_analysis(child: str, rootfs: str, log) -> int:
    """复用 auto 的目录入口；只做主机分析，不跑 VM/网页/日志观察。"""
    from . import cli_auto

    args = argparse.Namespace(
        input=rootfs, out=child, binaries=1, llm=False, no_verify=False,
        vm_only=False, no_web=True, host_only=True, web_profile=None,
    )
    log("[resume] 开始主机分析（复用 auto 的目录入口，只跑主机阶段）…")
    return int(cli_auto.cmd_auto(args))


def resume(parent: str, candidate_id, outdir: str, *, log=print) -> dict:
    """从父归档的候选目录生成独立子归档，并跑主机分析。"""
    parent_abs = os.path.abspath(parent)
    cand, cand_abs, diag = resolve_candidate(parent_abs, candidate_id)
    out_abs = validate_output(parent_abs, outdir)
    unpack = diag["unpack"]
    image = diag["image"]
    image_sha = diag["image_sha256"]
    created = not os.path.exists(out_abs)
    if created:
        os.makedirs(out_abs, exist_ok=False)
    else:
        os.makedirs(out_abs, exist_ok=True)
    rootfs = os.path.join(out_abs, "rootfs")
    try:
        log(f"[resume] 使用父归档 {os.path.basename(parent_abs)} 的候选 "
            f"{cand.get('id')}（{cand.get('relpath')}）")
        copy_stat = _copy_candidate(cand_abs, rootfs)
        log("[resume] 复制候选：%d 个文件、%d 个链接（跳过 %d 个外部链接）"
            % (copy_stat["files"], copy_stat["copied_links"],
               copy_stat["skipped_links"]))
        code = _host_analysis(out_abs, rootfs, log)
    except Exception:
        if created:
            shutil.rmtree(out_abs, ignore_errors=True)
        raise

    child_run_path = os.path.join(out_abs, "run.json")
    child = _load_json(child_run_path)
    identified = bool(cand.get("rootfs"))
    child["parent_run_id"] = diag["run_id"]
    child["source_image"] = image
    child["source_image_sha256"] = image_sha
    child["candidate"] = dict(cand)
    child["selection"] = {"ok": True, "rootfs_identified": identified}
    child["recovered"] = {
        "parent_run_id": diag["run_id"],
        "parent_archive": os.path.basename(parent_abs),
        "candidate_id": cand.get("id"),
        "candidate_relpath": cand.get("relpath"),
        "candidate_tool": cand.get("tool"),
        "candidate_file_count": cand.get("file_count"),
        "candidate_rootfs": identified,
        "selection_ok": True,
        "source_image": os.path.basename(image),
        "source_image_sha256": image_sha,
        "copy": copy_stat,
    }
    child["input"] = image
    child["input_kind"] = "recovered"
    child["unpack"] = {
        "ok": True, "tool": "resume", "rootfs": "rootfs",
        "image": image, "image_sha256": image_sha,
        # 选择成功与根目录识别结果分开记：候选可以不是 rootfs。
        "status": "rootfs_found" if identified else "selected_directory",
        "selection_ok": True, "rootfs_identified": identified,
        "parent_run_id": diag["run_id"],
        "candidate": dict(cand), "attempts": unpack.get("attempts") or [],
    }
    child.setdefault("files", {})["unpack"] = os.path.join(out_abs, "unpack.json")
    stages = child.setdefault("stages", [])
    stages.insert(0, {"name": "resume", "ok": True,
                      "detail": f"使用父归档候选 {cand.get('id')}"})
    _write_json_atomic(child_run_path, child)
    _write_json_atomic(os.path.join(out_abs, "unpack.json"), child["unpack"])
    try:
        from . import health
        paths = health.write(out_abs, state=child)
        child.setdefault("files", {})["home_html"] = paths["html"]
        child["files"]["home_md"] = paths["md"]
        _write_json_atomic(child_run_path, child)
    except Exception as exc:                                  # noqa: BLE001
        log(f"[!] 子归档首页生成失败：{type(exc).__name__}: {exc}")
        code = code or 1
    return {"status": "completed" if code == 0 else "partial",
            "outdir": out_abs, "rootfs": rootfs, "parent": parent_abs,
            "candidate": cand, "run_id": str(child.get("run_id") or ""),
            "home": os.path.join(out_abs, "体检报告.html"), "code": code}


def diagnosis_markdown(outdir: str, run: dict | None = None,
                       unpack: dict | None = None) -> str:
    """失败页：原因、每次尝试、候选目录、继续命令；旧归档不臆造候选。"""
    outdir = os.path.abspath(outdir)
    run = run if isinstance(run, dict) else _load_json(os.path.join(outdir, "run.json"))
    unpack = (unpack if isinstance(unpack, dict)
              else _load_json(os.path.join(outdir, "unpack.json")))
    if not unpack and isinstance(run.get("unpack"), dict):
        unpack = dict(run["unpack"])
    status = str(unpack.get("status") or unpack.get("reason") or "")
    if not unpack and str(run.get("input_kind") or "") == "image":
        status = "missing_record"
    candidates = unpack.get("candidates") or []
    attempts = unpack.get("attempts") or []
    image = str(unpack.get("image") or run.get("input") or "")
    image_sha = str(unpack.get("image_sha256") or "")
    paths = tuple(p for p in (outdir, image, str(run.get("outdir") or "")) if p)
    lines = ["# 固件解包诊断", ""]
    if status == "awaiting_selection" and candidates:
        lines += ["**结论**：工具已经提取到文件，但还没有识别出唯一的根目录。"
                  "请从下面的候选里选一个继续主机分析。", ""]
    elif status == "missing_tools":
        lines += ["**结论**：这台机器没有装可用的解包工具，尚未真正尝试解包。"
                  "装上 7-Zip / binwalk 后再跑一次。", ""]
    elif status == "unsolvable":
        lines += ["**结论**：公开工具解不了这层壳（私有格式或整体加密）。"
                  "这不是文件损坏。", ""]
    elif status == "no_output":
        lines += ["**结论**：工具执行完了，但没有提取到普通文件。", ""]
    elif status == "move_failed":
        lines += ["**结论**：工具解出了根目录，但最终转正失败，且没有留下可读的暂存目录。"
                  "本次不能返回成功；请查看每次尝试的错误，保留输出后重试。", ""]
    elif status == "missing_record":
        lines += ["**结论**：这个归档没有 `unpack.json`，"
                  "当时未记录候选目录；无法从旧记录恢复。", ""]
    else:
        lines += ["**结论**：本次解包没有完成。已经提取到的文件仍保留在归档里。", ""]

    lines += [f"- 输入镜像：`{_short(os.path.basename(image), 120)}`"]
    lines += [f"- 镜像 SHA-256：`{image_sha or '当时未记录'}`"]
    lines += [f"- 诊断状态：`{status or '未记录'}`"]
    lines += [f"- 记录文件：[unpack.json](unpack.json)"]
    lines += [""]

    if attempts:
        lines += ["## 每次尝试", "",
                  "| 工具 | 启动 | 退出码/超时 | 提取文件 | 说明 |",
                  "| --- | --- | --- | --- | --- |"]
        for a in attempts:
            if a.get("missing"):
                started = "否（缺工具）"
            else:
                started = "是" if a.get("started") else "否"
            code = "超时" if a.get("timeout") else (
                str(a.get("exit_code")) if a.get("exit_code") is not None else "—")
            detail_parts = []
            if a.get("error"):
                detail_parts.append(str(a.get("error")))
            if a.get("cleanup_error"):
                detail_parts.append(str(a.get("cleanup_error")))
            detail = "；".join(detail_parts) or str(a.get("error_kind") or "—")
            lines.append(
                f"| `{a.get('tool') or '?'}` | {started} | {code} | "
                f"{a.get('file_count', 0)} | "
                f"{_scrub(detail, paths)} |")
        lines += [""]

    if candidates:
        lines += ["## 候选目录", "",
                  "| 编号 | 工具 | 文件数 | 程序数 | 相对路径 | 说明 |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for c in candidates:
            files_txt = str(c.get("file_count", 0))
            if c.get("file_count_truncated"):
                files_txt += "（统计未完成）"
            lines.append(
                f"| **{c.get('id')}** | `{c.get('tool') or '?'}` | "
                f"{files_txt} | {c.get('program_count', 0)} | "
                f"`{c.get('relpath')}` | "
                f"{_short(c.get('reason') or '')} |")
        lines += ["", "候选里的文件（最多 12 个）：", ""]
        for c in candidates:
            sample = c.get("sample_files") or []
            if sample:
                lines.append(f"- 候选 {c.get('id')}：" +
                             "、".join(f"`{s}`" for s in sample))
        lines += ["", "## 如何继续", "",
                  "命令行：", "",
                  "```text",
                  "python -m fwmap resume-unpack <本归档> --candidate "
                  f"{candidates[0].get('id')} -o <新目录>",
                  "```", "",
                  "图形界面：打开这个归档，点「继续主机分析…」，选一个候选目录。",
                  ""]
    else:
        lines += ["## 候选目录", "",
                  "本次没有可用的候选目录（当时未记录，或工具没有提取到文件）。"
                  "如果这是旧归档，请重新解包一次。", ""]

    if status == "missing_tools":
        lines += ["## 下一步", "",
                  "安装 7-Zip（Windows 上最省事）或 binwalk 后重跑；"
                  "不用加 PATH，本工具会自己找常见安装位置。", ""]
    lines += ["> 本页只描述解包阶段；候选目录可以继续做主机分析，"
              "但不会改变原归档里的任何文件。", ""]
    return "\n".join(lines)


def _cmd_resume(args) -> int:
    out = resume(args.parent, args.candidate, args.out, log=print)
    print(f"\n[+] 子归档：{out['outdir']}")
    print(f"    首页：{out['home']}")
    print(f"    父运行号：{_load_json(os.path.join(os.path.abspath(args.parent), 'run.json')).get('run_id') or '当时未记录'}")
    print(f"    候选：{out['candidate'].get('id')}（{out['candidate'].get('relpath')}）")
    return int(out.get("code") or 0)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="fwmap resume-unpack")
    parser.add_argument("parent", help="含 unpack.json 的父归档目录")
    parser.add_argument("--candidate", required=True, help="候选编号，如 1")
    parser.add_argument("-o", "--out", required=True, help="新的子归档目录")
    args = parser.parse_args(argv)
    try:
        return _cmd_resume(args)
    except ValueError as exc:
        print(f"[!] {exc}")
        return 2
    except Exception as exc:                                  # noqa: BLE001
        print(f"[!] 恢复失败：{type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
