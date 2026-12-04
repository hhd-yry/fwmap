# fwmap 工具与实测交付清单

2026 年 12 月 3 日。DS 可先读[工具现状与下一阶段需求（Word）](fwmap-status-and-roadmap.docx)，再从下表选择对应执行。Word 第三、四部分列出 GUI、报告状态和首个商用整机样例的验收要求。

## 这次进入主分支的内容

| 内容 | 位置与用途 |
| --- | --- |
| M1 服务观察修复与验收 | [3a2d920](https://github.com/hhd-yry/fwmap/commit/3a2d920) 修复 GUI 与离线观察流程，[f39c0a0](https://github.com/hhd-yry/fwmap/commit/f39c0a0) 记录 DIR-816L 验收。按构建查看[动态观察支持表](../支持表-动态观察-2026-12-02.md)。 |
| 2026-12-03 交付修复 | [`4fc7a4f`](https://github.com/hhd-yry/fwmap/commit/4fc7a4f) 修正 RV64 模拟方式、完成/部分完成状态、partial 构建补全、DIR-816L 双编号证据、重复导入缺页恢复，并重建六个分享 ZIP。 |
| 2026-12-04 旧归档导出修复 | [`9ff1e12`](https://github.com/hhd-yry/fwmap/commit/9ff1e12) 让旧归档直接 `share` 也在临时目录从已核对记录重建证据；补 bundle_sha 缺失/清单冲突判断和“证据行号”。 |
| 2026-12-04 GUI RV64 | 离线区新增「创建 RV64 参考板包」；真实 VM 往返执行号 `efa0f82c…`，3/3。验收见[GUI RV64 记录](../验收-GUI-RV64-2026-12-04.md)。 |
| 2026-12-04 收尾提交 | [`b4e3a33`](https://github.com/hhd-yry/fwmap/commit/b4e3a33) 主机清单核验、`result_sha256`/旧键别名、RV64 证据行号和 GUI 建包入口。 |
| M2 参考板整机模拟 | [21c3c53](https://github.com/hhd-yry/fwmap/commit/21c3c53) 加入 TinyEMU RV64 参考板建包、执行及证据导入。[板型、环境与复跑说明](../M2-整机模拟阻塞-2026-12-02.md) |
| Qwen 7B 专项研究 | [能力评估报告](../qwen7b-specialization-report.md)与[实施规划书](../qwen7b-specialization-plan.md)从文档分支并入 main。规划书第 7 节列出 DS 第一轮交付物。已归档的模型成绩是适配前基线，专项训练尚在规划阶段。 |

## 可下载的运行结果

下载 ZIP 并解压，打开 `index.html`。run_id 是主机归档运行号，bundle_id 是导出包号，execution_id 是一次离线执行号。RV64 部分样例的 run_id 以 d1e672a3 开头，bundle_id 在该值前加 rv64-，本次 execution_id 以 e414bdcf 开头。下表使用执行号，便于区分同一主机归档的多次离线执行。六个 ZIP 的文件摘要见 [SHA256SUMS.txt](SHA256SUMS.txt)。

| 分享包 | 离线执行号 | 页面状态 | 归档报告的观察结果 |
| --- | --- | --- | --- |
| [DIR-615C2，镜像入口](dir615-image.zip) | `7735be778cfd4f13ae34f831023d03b6` | 完成（1/1） | 本次在 /var/log/messages 未观察到该操作的记录 |
| [DIR-615C2，解包目录入口](dir615-rootfs.zip) | `e8711da62ff440119f3bfc5ba02ee672` | 完成（1/1） | 本次在 /var/log/messages 未观察到该操作的记录 |
| [DIR-816L A1，离线复验](dir816-offline.zip) | `aced598836e44d0bb86aabb809a83738` | 完成（1/1） | 服务提供了固件中的同一份资源；本次只覆盖这些静态读取 |
| [DIR-816L A1，较早的离线观察](dir816-earlier.zip) | `cac17cc2f4154672b9c0a1e4b080d13d` | 完成（1/1） | 服务提供了固件中的同一份资源；本次只覆盖这些静态读取 |
| [RV64，三段证据齐全](rv64-complete.zip) | `33bc75b749a441d5bbcfce2e5e35cb69` | 完成（3/3） | 取得 3/3 段证据，探测结束 |
| [RV64，早期两段证据](rv64-partial.zip) | `e414bdcf1f394caabcf2ea1f55ed83cc` | 部分完成（2/3） | 取得 2/3 段证据，探测结束；HTTP 行无证据链接 |

六个 ZIP 的 SHA-256 与 `SHA256SUMS.txt` 一致；RV64 两个包写 TinyEMU 整机模拟，DIR-615C2/DIR-816L 写 qemu-user。DIR-816L 的 `resource.txt`/`resource.html` 同时列主机归档号 `849d49e7…` 和各自的离线执行号。六个 ZIP 都由修复后的 `share` 从原归档（或原样副本）直接重导；事实与上一版一致，RV64 正文新增“证据行号”，manifest 另记结果包摘要。`result_sha256` 是 VM 回传结果包 SHA-256；`receipt_sha256` 保留为同值旧键别名。

DIR-615C2 的两次观察都记录了采集前后的自检标记。每次样本有 2 行、149 字节，应用日志为 0 行。HTTP 200 表明请求收到了响应，认证是否成功仍缺少证据。这些观察不计入漏洞排除数。

### DIR-816L GUI

GUI 从原始镜像启动的一键分析有独立运行号 `383ef22955774095822770b14f8b708e`。根路径返回 HTTP 404、124 字节，CSS 返回 HTTP 200、4,139 字节，摘要与解包文件一致。上表两份离线 ZIP 共用主机归档，各自的 VM 执行号见清单。GUI 运行的直接证据可在浏览器阅读。[GUI 资源比对摘录](dir816-gui-resource.txt)

### RV64

完整样例在同一执行内记录了内核挂载根盘、PID 1 为 init、客体回环 HTTP 读回标记；页面写“完成（3/3）”，三个阶段都有证据行链接。HTTP 服务由验收脚本在客体内启动。较早 partial 样例写“部分完成（2/3）”，HTTP 行显示“未取得该阶段证据”且不生成链接；旧 `target` 已从原导出包核对 bundle 摘要、包内 `files` 与实际内核后补齐，页面标“原导出包”。两个 RV64 页面都不再写 qemu-user。公开页统一写“阶段摘录”，旧包没有保留完整串口上下文。商用路由器固件的整机冷启动仍待首个验收样例。[完整运行证据摘录](rv64-evidence.txt)

### TEW-818DRU

该构建的服务启动停在 NVRAM 取值和绑定地址阶段。本次保留其诊断记录，当前没有可签收的服务应答。[按构建查看限制](../支持表-动态观察-2026-12-02.md)

本目录发布工具生成的分享包和选定证据。固件镜像、虚拟机和含原始采集内容的回传包保存在本机分析环境。本次整理复用了既有运行记录；六个 ZIP 均由修复后的 `share` 从原归档（或原样副本）直接导出；四个回放副本的 `offline/export.json` 和 `offline/executions/*.json` 收据字节未改。
