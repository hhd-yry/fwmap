"""把 unpack 接成命令：fwmap unpack <镜像> -o <目录> [--no-llm]"""
import json
import os
import time
import uuid

from . import unpack as U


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


def _write_diagnosis(out: str, run: dict, res: dict) -> str:
    from . import health
    paths = health.write(out, state=run)
    print(f"\n[i] 诊断页：{paths['html']}")
    return paths["html"]


def cmd_unpack(args) -> int:
    outdir = os.path.abspath(args.out)
    os.makedirs(outdir, exist_ok=True)
    run = {
        "run_id": uuid.uuid4().hex,
        "input": os.path.abspath(args.image),
        "input_kind": "image",
        "outdir": outdir,
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "status": "running",
        "stages": [],
        "files": {},
    }

    chat = None
    if getattr(args, "no_llm", False):
        def chat(messages, **kw):                       # noqa: E306
            # 不问模型：按 binwalk → 7z → unsquashfs 的兜底顺序
            return '{"attempts": [{"tool": "binwalk"}, {"tool": "7z"}, ' \
                   '{"tool": "unsquashfs"}], "unsolvable": false}'

    out = U.unpack(args.image, outdir, chat=chat, log=print,
                   archive_root=outdir)
    unpack_path = os.path.join(outdir, "unpack.json")
    _write_json_atomic(unpack_path, out)
    run["unpack"] = {k: out.get(k) for k in
                     ("ok", "tool", "rootfs", "image_sha256", "status",
                      "reason", "candidates", "attempts", "missing_tools")}
    run["files"]["unpack"] = unpack_path
    if args.json:
        _write_json_atomic(args.json, out)
        print(f"\n已写出：{args.json}")
    if not out["ok"]:
        run["status"] = "partial" if out.get("candidates") else "failed"
        run["stages"].append({"name": "unpack", "ok": False,
                              "detail": out.get("reason") or "unpack_failed"})
        run["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        try:
            run["files"]["home_html"] = _write_diagnosis(outdir, run, out)
            run["files"]["home_md"] = os.path.join(outdir, "体检报告.md")
        except Exception as exc:                          # noqa: BLE001
            print(f"[!] 诊断页没生成：{type(exc).__name__}: {exc}")
        _write_json_atomic(os.path.join(outdir, "run.json"), run)
        if out.get("candidates"):
            print(f"\n[!] 已保留 {len(out['candidates'])} 个候选目录：")
            for c in out["candidates"]:
                print(f"    候选 {c.get('id')}：{c.get('relpath')} "
                      f"（{c.get('file_count')} 个文件、"
                      f"{c.get('program_count', 0)} 个程序，{c.get('tool')}）")
            print(f"    继续：python -m fwmap resume-unpack \"{outdir}\" "
                  f"--candidate {out['candidates'][0].get('id')} -o <新目录>")
        elif out.get("missing_tools"):
            print("\n[!] 这台机器**没有装解包工具**：" + "、".join(out["missing_tools"]))
            print("    这不是固件的问题，装一个就能继续（Windows 上装 7-Zip 最省事，"
                  "装完不用加 PATH）。")
        elif out.get("unsolvable"):
            print("\n[!] 模型判断公开工具解不了这层壳（如实记录，不硬试）。")
        elif out.get("reason") == "no_output":
            print("\n[!] 工具跑完但没有提取到普通文件。")
        else:
            print("\n[!] 没解开。这台固件的壳目前处理不了 ——"
                  " 这不是「固件坏了」，是能力边界。")
        print(f"    证据与候选记录：{unpack_path}")
        return 1
    run["status"] = "completed"
    run["stages"].append({"name": "unpack", "ok": True,
                          "detail": f"tool={out.get('tool')}"})
    run["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    _write_json_atomic(os.path.join(outdir, "run.json"), run)
    print(f"\n[+] rootfs: {out['rootfs']}  （用 {out['tool']} 解出来的）")
    return 0
