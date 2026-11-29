"""一个入口：给**固件镜像**或已解包目录，自动走到 HTML 安全报告。

    fwmap auto firmware.bin -o out/fw
    fwmap auto path/to/rootfs -o out/fw

设计取舍：
- 解包用离线兜底顺序（binwalk → 7z → unsquashfs），不依赖模型；
- 解不开时**分清三种情况**：没装工具 / 壳解不了 / 固件坏了，并给出下一步；
- 每步失败都保留已完成的结果，报告目录里能看到做到哪一步；
- 模型是加分项（`--llm`），没有模型也能出基础报告。
"""
import json
import os
import sys

from . import unpack as U

# 不问模型：按 binwalk → 7z → unsquashfs 的兜底顺序
OFFLINE_PLAN = ('{"attempts": [{"tool": "binwalk"}, {"tool": "7z"}, '
                '{"tool": "unsquashfs"}], "unsolvable": false}')


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def cmd_auto(args) -> int:
    src = args.input
    outdir = os.path.abspath(args.out)
    if not os.path.exists(src):
        print(f"[!] 找不到这个文件或目录：{src}")
        return 2
    os.makedirs(outdir, exist_ok=True)

    root = src
    notes = []
    step = [0]

    def next_step() -> str:
        step[0] += 1
        return f"[{step[0]}]"

    if os.path.isfile(src):
        print(f"{next_step()} 解包 {os.path.basename(src)}（约 {os.path.getsize(src) // 1024} KB）…")
        res = U.unpack(src, os.path.join(outdir, "rootfs"),
                       chat=lambda _m, **_k: OFFLINE_PLAN, log=print)
        if not res.get("ok"):
            reason = res.get("reason") or ""
            ev = res.get("evidence") or {}
            no_magic = not ev.get("magic_hits")
            if reason == "missing_tools":
                print("\n[!] 这台机器**没有装解包工具**：" + "、".join(res["missing_tools"]))
                print("    Windows 上装 7-Zip 最省事；装完不用加 PATH，本工具会自己找。")
                print("    这不是固件的问题，装好再跑一次即可。")
            elif res.get("unsolvable"):
                print("\n[!] 这层壳公开工具解不了（厂商私有格式或整体加密）。")
                print("    能确认的只有：它不是坏文件，是当前能力边界。")
            elif no_magic and (ev.get("size_kb") or 0.0) < 256:
                kb = ev.get("size_kb") or 0.0
                size_txt = f"{kb:.1f} KB" if kb >= 0.1 else f"{os.path.getsize(src)} 字节"
                print("\n[!] 这个文件**不像固件镜像**：没有识别到已知的固件头"
                      "（squashfs/cramfs/uImage/UBI 等），体积也只有 " + size_txt + "。")
                print("    请确认选的是厂商发布的固件包，而不是说明文档或升级工具。")
            else:
                print("\n[!] 试过的方案都没解开。")
                print("    先把镜像和这行日志留着，别当成「固件坏了」。")
            with open(os.path.join(outdir, "unpack.json"), "w", encoding="utf-8") as fh:
                json.dump(res, fh, ensure_ascii=False, indent=1, default=str)
            print(f"    解包过程的证据留在：{os.path.join(outdir, 'unpack.json')}")
            return 1
        root = res["rootfs"]
        with open(os.path.join(outdir, "unpack.json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, ensure_ascii=False, indent=1, default=str)
        rep = res.get("repaired") or {}
        if rep.get("copied"):
            notes.append(f"Windows 无法创建符号链接，{rep['copied']} 个链接改用目标文件的副本；"
                         f"静态分析不受影响，动态验证需要在 Linux 上做。")
        if rep.get("exec_bits"):
            notes.append(f"补了 {rep['exec_bits']} 个执行位（7z 不保留）。")
        print(f"{next_step()} rootfs 就绪 → {root}")
    else:
        print(f"{next_step()} 已是解包目录：{root}")

    print(f"{next_step()} 四层分析（扫描 → 端点 → 数据流 → 查重）…（这一步最慢）")
    from .triage import triage

    res2 = triage(root, outdir, binaries=args.binaries,
                  use_agent=bool(args.llm), use_verify=not args.no_verify,
                  log=_log)

    html = os.path.join(outdir, "report.html")
    print("")
    if os.path.exists(html):
        print(f"[+] 报告：{html}")
    else:
        print("[!] 分析跑完但没有生成 HTML —— 看上面的日志与 report.json。")
    try:
        from . import health
        hp = health.write(outdir)
        print(f"[+] 体检报告（一页看懂）：{hp}")
    except Exception as exc:                              # noqa: BLE001
        print(f"[!] 一页版体检报告没生成：{type(exc).__name__}: {exc}")
    s = res2.get("summary") if isinstance(res2, dict) else None
    if isinstance(s, dict):
        print(f"    端点 {s.get('endpoints', '—')} · 链 {s.get('chains', '—')} · "
              f"已公开 {s.get('known', '—')} / 未命中 {s.get('unknown', '—')}")
    for n in notes:
        print(f"[!] {n}")
    return 0 if os.path.exists(html) else 1
