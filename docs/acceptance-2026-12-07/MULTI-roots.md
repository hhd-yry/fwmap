# 双根 ZIP 候选与分别恢复结果

输入：`multi.zip`（506 字节，包含 `system-a/` 与 `system-b/` 两套 `bin/etc`）
输入 SHA-256：`8814c95b9d0dd73ff48e6836edea016da5e9aaccda63fb635d0fa4db838280e4`

## 父归档候选

- 父运行号：`316561ba4dd54be888da825028e82006`
- 状态：`awaiting_selection`
- 候选列表：

| 编号 | 相对路径 | 文件数 | 识别为根目录 |
| --- | --- | --- | --- |
| 1 | `unpack-attempts/002-7z/system-a` | 2 | 是 |
| 2 | `unpack-attempts/002-7z/system-b` | 2 | 是 |

## 分别恢复

| 候选 | 子运行号 | 子归档 `unpack.status` | 根目录识别 | 复制内容 |
| --- | --- | --- | --- | --- |
| 1（system-a） | `e8f73a59ed4347f19d3b3a11b06e9370` | `rootfs_found` | `true` | `rootfs/bin/sh`、`rootfs/etc/readme` |
| 2（system-b） | `ab19f60fcb754b76a7668c326ec3aa75` | `rootfs_found` | `true` | `rootfs/bin/sh`、`rootfs/etc/readme` |

两份 ZIP 内文件内容相同，但候选路径和子归档复制树分别来自 `system-a` / `system-b`；子归档没有把外层目录或另一套系统一起复制进去。

## 证据

- [父归档诊断页](MULTI-diagnosis.html)
- [GUI 两个候选](MULTI-GUI-candidates.png)
- [父归档候选 JSON](MULTI-parent-unpack.json)
- [子归档 1 run.json](MULTI-child-1-run.json)
- [子归档 1 unpack.json](MULTI-child-1-unpack.json)
- [子归档 2 run.json](MULTI-child-2-run.json)
- [子归档 2 unpack.json](MULTI-child-2-unpack.json)
