# RV64 摘要冲突用例（临时夹具）

本用例构造「原导出包只有 manifest、缺少客体文件」，验证它被归为**冲突**，而不是「未核对」。

## 预期

- `target_view` 返回 `source=冲突`，原因含「缺少客体文件」；
- `interpret` 拒绝导入；
- 分享入口拒绝生成成功报告；
- 页面显示「客体文件摘要冲突」。

## 实测

- `_bundle_manifest` 原因：`原导出包缺少客体文件：bbl64.bin`
- `target_view.source`：`冲突`
- `target_view.note`：`原导出包缺少客体文件：bbl64.bin`
- `interpret`：`原导出包未通过核对：原导出包缺少客体文件：bbl64.bin`
- `observation.share`：`构建来源冲突：原导出包缺少客体文件：bbl64.bin`
- 页面片段：见 [RV64-conflict-page.html](RV64-conflict-page.html)，其中包含「构建来源：冲突」和「客体文件摘要冲突」。

## 覆盖

`tests/test_reference_boot.py::test_missing_guest_member_is_conflict`
