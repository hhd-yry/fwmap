# 2026-12-07 解包恢复验收证据

本目录是[验收说明](../验收-解包恢复-2026-12-07.md)的附件。

## A：DIR-615C2.bin 原始镜像

| 文件 | 说明 |
| --- | --- |
| `A-home.html` | GUI 一键分析后的首页 |
| `A-run.json` | 本次运行记录（本机绝对路径已替换为 `<本机路径>`） |
| `A-unpack.json` | 解包记录（本机绝对路径已替换） |
| `A-GUI-finish.png` | GUI 完成状态截图 |

- 镜像 SHA-256：`de339f183ad4c701f3f672e5461dfa6c7f114fd42f627655133f740cf7cb6e74`
- 运行号：`10a35381fb484ce4a2ec50b2309d5c83`
- 工具：`7z`，自动识别根目录，未走候选选择。

## B：sample.zip 诊断与恢复

| 文件 | 说明 |
| --- | --- |
| `B-diagnosis.html` | 父归档诊断页 |
| `B-parent-unpack.json` | 父归档候选记录（已去本机路径） |
| `B-recovered-home.html` | 子归档首页 |
| `B-child-run.json` | 子归档运行记录（已去本机路径） |
| `B-GUI-diagnosis.png` | GUI 解包失败诊断状态 |
| `B-GUI-candidate-dialog.png` | GUI 候选选择对话框 |
| `B-GUI-recovered.png` | GUI 恢复完成状态 |
| `MULTI-roots.md` | 双根 ZIP 候选列表与两份恢复结果 |
| `MULTI-GUI-candidates.png` | GUI 中同时显示两个候选 |
| `MULTI-diagnosis.html` | 双根父归档诊断页 |
| `MULTI-parent-unpack.json` | 双根候选 JSON（已去本机路径） |
| `MULTI-child-1-run.json` / `MULTI-child-2-run.json` | 两份子归档运行记录（已去本机路径） |
| `MOVE-FAILURE.md` | 转正失败后的返回状态与目录检查 |
| `UNREADABLE-STAGING.md` | 最终复核：移动失败且暂存目录不可读 |
| `UNREADABLE-STAGING.html` | 对应诊断首页 |
| `UNREADABLE-STAGING-unpack.json` | 对应解包记录（已去本机路径） |
| `CANDIDATE-GUARD.md` | 规范化后父归档本身被拒绝 |
| `LINK-MAPPING.md` | 内部链接映射与父归档移动后的读取 |

- 输入 SHA-256：`b4218bab3e1812e55f500e0a8384a4b5270dc21d2df264fd5eda55f2d2b22f5b`
- 父运行号：`e07f7476cf7b42f08bc81015c73eba98`
- 子运行号：`0ef0b4baca9341588332f75bd554a45b`
- 候选：`1`，`rootfs/unpack-attempts/002-7z`，2 个文件，0 个可分析程序。
- 子归档：`selection.ok=true`、`rootfs_identified=false`、`unpack.status=selected_directory`。

## RV64：既有归档回放

| 文件 | 说明 |
| --- | --- |
| `RV64-home.html` | 回放后的主机首页 |
| `RV64-share-index.html` | 分享包 `index.html` |
| `RV64-share-manifest.json` | 分享包 manifest |
| `RV64-conflict-case.md` | 缺少客体成员被判为冲突的预期/实测 |
| `RV64-conflict-page.html` | 冲突状态的页面片段 |

- 运行号：`3f3dc31ce7de4b1babb48a3a0fee7339`
- 执行号：`4b1bc3ccdc3e4cf0b62592d2930c555d`
- 回传包 SHA-256：`ed2323206175fc5b28c0549a36dd8661ec44e10071c3c8bad3463ad813286ee3`
- 模拟器 SHA-256：`85ff1a396a7a771e1c25db306336909504ab79e389f0c78f81bc8d4e4360466d`（未与登记构建核对）

页面和 JSON 副本只用于复核；原始归档仍在 本机 `out\` 和验收工作区，未入库。
