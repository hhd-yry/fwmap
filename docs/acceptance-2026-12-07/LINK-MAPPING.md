# 第 5 项：内部文件链接映射到子归档

`_copy_candidate` 现在不再沿用原链接文本，而是：

1. 解析链接目标的实际路径，确认仍在候选目录内；
2. 把目标映射到子归档内的对应相对路径；
3. 在子归档里建立指向**子归档自身**的相对链接；
4. 普通 Windows 账户建不了链接时，退到目标文件的独立副本。

## 实测

- 纯映射函数：候选 `etc/readme` 在子归档中仍映射到 `dst/etc/readme`，不会指回父归档。
- 模拟内部链接 + Windows 链接失败：复制候选后把父目录整体改名，从子目录读取 `etc/alias` 的内容仍是 `hello-link`，与复制前一致。
- 指向候选外部的目标返回 `None`，不复制。

## 限制

本机 Windows 普通账户不能创建文件符号链接，所以实际验收走“映射函数 + 链接失败回退到独立副本”的路径；Linux 上成功建链接时使用映射后的相对目标。

覆盖：

- `tests/test_unpack_recover.py::test_link_target_is_mapped_into_child`
- `tests/test_unpack_recover.py::test_internal_link_fallback_survives_parent_move`
