# 第 1 项：转正失败后的返回状态与目录检查

夹具：临时假工具写出 `bin/etc/lib`，把 `shutil.move` 强制抛 `OSError`，模拟最终归档移动失败。

## 实测

```text
ok=True
status=rootfs_found
rootfs=<暂存目录>/unpack-attempts/001-7z
rootfs_exists=True
cleanup_error=暂存目录转正失败：forced move failure
attempts=[('7z', ok=True, kept=True)]
```

关键点：返回的 `rootfs` 在 `unpack()` 退出后仍可读取，`unpack-attempts/` 没有被清理。

第二个夹具让工具返回成功但指向不存在的目录：

```text
ok=False
status=move_failed
reason=move_failed
```

即“工具说成功但根目录不可用”不会再被当成成功返回。

## 覆盖

`tests/test_unpack_recover.py`：

- `test_move_failure_keeps_readable_staging_rootfs`
- `test_move_failure_without_readable_rootfs_is_not_success`

本目录另附 `move-case-output.txt`（测试脚本实际输出摘录）。
