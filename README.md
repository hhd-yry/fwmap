# fwmap · 固件分析与证据核验

fwmap 把固件镜像或已解包目录整理成一份可复核的中文体检报告。它从固件中提取程序、网页入口、组件和代码线索；对已登记的构建，还可以在 Linux VM 中运行固件自带的服务，把观察结果和证据一起带回报告。

例如，在已验收的 DIR-816L A1 构建上，服务的根路径返回 HTTP 404，而 `/css/login.css` 返回 4,139 字节。后者的 SHA-256 与解包目录中的 CSS 文件一致，直接证明这一次服务提供了固件中的同一份资源。[动态观察支持表](docs/支持表-动态观察-2026-12-02.md)

## 第一次使用

1. 在 Windows 上准备 **Python 3.11+**，在仓库根目录双击 [开始.cmd](开始.cmd)。先点「检查环境」核对依赖。处理原始镜像可使用 7-Zip；反编译分析需要 Ghidra 及配套 JDK。
2. 选择厂商固件镜像（如 `.bin`、`.img`）或已解包的根目录，点「一键分析」。没有配置 VM 时勾选「仅生成主机报告」。本地模型按需启用。
3. 完成后点「打开报告」，先读输出目录的 **体检报告.html**。查看单项结论时，顺着链接核对代码位置、证据和覆盖范围。部分阶段未完成时，首页会列出已经取得的结果。[第一次分析指南](docs/上手-第一次分析.md)

GUI 的「一键分析」调用 `fwmap auto`。命令行可以在仓库根目录运行同一流程；下面以自己的镜像路径替换 `firmware.bin`，并为每次运行选择新的输出目录。

```powershell
python -m fwmap doctor
python -m fwmap auto firmware.bin -o out/first-run --host-only
```

## 在另一台 VM 完成动态观察

已登记的构建可以先在主机分析，再把观察包交给离线 VM。GUI 提供「导出观察包」「导入观察结果」「导出可分享报告」三个按钮。对应的命令行流程如下。

1. **主机导出。** 从上一步生成的归档创建观察包。
   ```powershell
   python -m fwmap observation pack out/first-run -o observation-bundle.tar.gz
   ```
2. **VM 执行。** 将包复制到 Linux VM，解包后进入生成的 `obs-…` 目录。需要 Python 3.10+、`unshare`、`chroot` 和与固件架构匹配的 `qemu-<arch>-static`。在该目录运行：
   ```sh
   ./run.sh --doctor
   ./run.sh --out ../result.tar.gz
   ```
3. **主机导入与分享。** 将 `result.tar.gz` 带回主机，在仓库根目录运行以下命令。导入时会核对原归档与回传包的关联信息。对外发送生成的分享 ZIP；原始回传包可能包含采集正文，应留在分析环境。
   ```powershell
   python -m fwmap observation attach out/first-run result.tar.gz
   python -m fwmap observation share out/first-run -o first-run-share.zip
   ```

## 哪些结果有实测依据

| 已登记构建 | 验收场景 | 报告能支持的结论 |
| --- | --- | --- |
| DIR-615C2 | 原始镜像和解包目录分别生成主机报告，再到 VM 观察一次登录请求及系统日志 | 通道自检通过。样本中有 2 行、0 行应用日志；本次在指定日志源未观察到该请求的记录。 |
| DIR-816L A1 | 在 VM 中启动服务，读取根路径和指定 CSS，与解包文件比对 | 根路径 404 符合该构建预期；CSS 的字节数、摘要与固件一致。 |
| TEW-818DRU | 独立静态检查和服务启动诊断 | 静态疑点保留。服务依赖 NVRAM 驱动的按键取值行为，现有环境未完成服务运行观察。 |

表中覆盖范围精确到构建与检查项。服务应答、日志观察和资源一致性分别记录；安全裁决另行给出「成立」「疑似」「已排除」「未完成」及其依据。[验收记录](docs/验收表-M1-2026-12-02.md) · [已知限制](docs/已知限制.md)

## 模型与智能体

默认 `auto` 按预设阶段执行，勾选「用本地模型复核」会让模型参与候选结果判读。独立的 `plan` 入口支持根据已有证据选择下一步并记录决策轨迹；`autopilot` 也提供规则或模型选择工具的模式。各入口和模块的职责见[架构说明](docs/架构与入口.md)。

在相同的 16 份离线材料上，以结论和引用均正确为通过，Qwen2.5-Coder-7B 通过 **13/16**，1.5B 通过 **6/16**，规则基线通过 **12/16**。这项实验衡量归档证据判读能力。逐题结果、样本划分与复算方法见[评测结论](docs/评测结论.md)和[复现手册](docs/复现手册.md)。

7B 专项微调目前处于研究规划阶段。文档分支收录了[能力评估报告](https://github.com/hhd-yry/fwmap/blob/e9247c3b50292fc8067372781ddbd85e6bb83b08/docs/qwen7b-specialization-report.md)和[实施规划书](https://github.com/hhd-yry/fwmap/blob/e9247c3b50292fc8067372781ddbd85e6bb83b08/docs/qwen7b-specialization-plan.md)。

## 进一步阅读

- [定位与能力边界](docs/定位与能力边界.md)说明各类输入、输出与适用范围。
- [使用手册](使用手册.md)包含分步分析、配置项和报告字段；当前参数可通过 `python -m fwmap --help` 查看。
- [历史实验归档](docs/archive/)保留各轮实验材料，可按构建和日期追溯。

## 许可证

[MIT](LICENSE)
