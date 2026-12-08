# 第 4 项：规范化后再次排除父归档本身

`recover.resolve_candidate` 现在同时检查：

1. 原始 `relpath` 文本（拒绝空、`.`、`..`、绝对路径、`../`）；
2. `os.path.realpath` 后的实际路径：`candidate_real == parent_real` 时拒绝；
3. 实际路径必须仍在父归档之下。

## 实测

用临时父归档分别把候选改成：

- `relpath="."`：抛 `ValueError: 候选路径不能是父归档本身`
- `relpath="sub/.."`：文本不是 `.`，但规范化后等于父归档，同样抛 `ValueError: 候选路径不能是父归档本身`

两次都在创建子归档之前失败，没有输出目录新增。

## CLI 实测

把父归档的 `unpack.json` 候选改成 `.`，运行：

```text
python -m fwmap resume-unpack <父归档> --candidate 1 -o <子归档>
[!] 候选路径不能是父归档本身
EXIT=2
OUT_EXISTS=False
PARENT_STILL=True
```

覆盖：`tests/test_unpack_recover.py::test_validation_rejects_traversal_and_bad_output`
