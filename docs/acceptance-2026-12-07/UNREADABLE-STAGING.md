# 最终复核第 1 项：移动失败 + 暂存目录不可读

用真实 ZIP（`bin/sh`、`etc/readme`）经真实 7-Zip 解包；随后模拟：

1. 最终归档移动失败（`OSError: forced move failure`）；
2. 仍然存在的暂存目录拒绝列举（`PermissionError: denied listing`）。

## 实测

```text
ok=false
status=move_failed
reason=move_failed
```

7z 尝试记录：

```text
tool=7z
ok=true
exit_code=0
file_count=2
cleanup_error=暂存目录转正失败：forced move failure；根目录不可读：PermissionError: denied listing
```

## 首页 7z 行

```text
| 7z | 是 | 0 | 2 | 暂存目录转正失败：forced move failure；根目录不可读：PermissionError: denied listing |
```

- 流程正常结束，没有因 `PermissionError` 中断；
- 归档写出 `ok=false`、`status=move_failed`；
- 7z 行同时保留移动失败和读取失败原因；
- 页面不含本机绝对路径（`C:\`）。

## 证据

- [诊断首页](UNREADABLE-STAGING.html)
- [诊断页 Markdown](UNREADABLE-STAGING-page.md)
- [unpack.json（已去本机路径）](UNREADABLE-STAGING-unpack.json)
- 回归：`tests/test_unpack_recover.py::test_unreadable_staging_after_move_failure`
