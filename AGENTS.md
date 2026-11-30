# AGENTS.md —— 给后续接手的智能体

## 工作方式（用户明确要求，长期有效）

- **不用考虑 token 消耗，也不用赶时间**：需要多少上下文、跑多久都可以，唯一标准是结果质量。
- 先读 `docs\交接-工具现状与动态验证-2026-11-30.md` 和 `docs\规划-动态检测下一阶段-2026-11-30.md` 再动手。
- 每次改动都要有可核对的证据（测试、实际运行输出、截图），不写“应该可以”。
- 结论口径守死：疑似 ≠ 成立；服务可访问 ≠ 漏洞可利用；没跑 ≠ 没问题；旧归档不推断。

## 仓库与环境

| 项 | 值 |
| --- | --- |
| GitHub | https://github.com/hhd-yry/fwmap |
| 本机 | `C:\deepseek\fwmap-tool` |
| 入口 | `开始.cmd`（GUI）、`python -m fwmap auto <固件> -o out\x --llm` |
| 测试 | `python tests\test_*.py`（每个文件自带 `sys.path` 引导） |
| 打包 docx | `python lab\md_to_docx.py a.md b.docx`，用 `C:\Users\23760\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe` |
| VM | VMware `H:\VMs\Ubuntu-IoT\Ubuntu-IoT.vmx`，来宾 Ubuntu 22.04 + `qemu-mips-static` |
| VM 凭据 | `data\vm.local.json`（gitignore）或 `FWMAP_VM_PASS`；**不得写进任何文档或提交** |
| 模型 | 7B 默认 `C:\deepseek\tools\models\Qwen2.5-Coder-7B-Instruct`；内存不足会降级 1.5B，报告须写明 |

## 硬性约束

1. 动态实验只在用户自己的 VM、对解包副本、无害载荷（如 `touch`），不联网、不打真实设备。
2. 密码、Cookie、认证头不进入报告、日志摘录或提交。
3. 任何“漏洞成立”必须能点到：位置 + 证据 + 条件；缺一即「疑似」或「未完成」。
4. 改 UI 文案时同步改测试与 `docs\上手-第一次分析.md`。
