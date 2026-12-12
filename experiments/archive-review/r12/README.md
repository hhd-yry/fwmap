# R12 归档选读与证据不足处理：双版本独立复算包

2026-12-12 独立验收后的修复版。**采用决定不变：不通过正式验收，保留 R11 与
R12 记录，不接入产品默认配置，不更换默认模型。**

## 目录

```
versions/
  index.json                 两版汇总（gate、C 状态、修订耗时、摘要）
  batch-index.json           A/B 初始批次与修订批次的 SHA-256
  manifest-supplement.json   分词器/chat template/运行时版本/摘要算法补记
  tokenizer-runtime-evidence.json  取证原始记录
  main/                      原版主运行（正式验收口径）
  replay/                    触发规则修复后的 C 阶段回放（开发诊断口径）
    code/                    逐字节冻结代码（与 manifest 摘要逐一核对）
    manifest.json            对应版本的冻结清单
    results.json             该版逐题记录
    evaluation/              匿名包、评分、版本索引
    report/                  rows/metrics/references/answers/audit/compare
    rebuild.json             只读历史重建结果（0 不一致）
    version.json             版本元数据
rebuild.py                   不加载模型、用归档代码重演两版记录
verify.py                    标准库独立复算（单版或双版）
```

根目录的 `rows.json`、`metrics.json`、`answers.csv`、`compare.html` 等是
**main（原版）** 的副本；回放版看 `versions/replay/report/`。

## 复算

```powershell
python experiments/archive-review/r12/rebuild.py   # 需要本机归档 C:\deepseek\fwmap-qwen-r12
python experiments/archive-review/r12/verify.py    # 只依赖标准库与本目录
```

`rebuild.py` 使用 `versions/*/code` 中与冻结清单逐一对应的代码，读取归档的
冻结题面、A/B 初始批次和修订批次，重算 48 题记录并与归档结果逐字段比较；
`verify.py` 从 `rows.json`、`references.json`、`ratings.json` 独立重算 144 行、
96 次初始会话、门槛与页面链接，并交叉核对两版 A/B 记录完全一致。

## 两版口径

| | main（原版） | replay（修复后 C 回放） |
|---|---:|---:|
| C 状态 | clear 27 / accepted 3 / rejected 6 / blocked 12 | clear 27 / accepted 9 / rejected 12 |
| 有依据的不足识别（12） | 0 | 2 |
| 可判定题转人工（36） | 6 | 6 |
| 整组通过（24） | 7 | 9 |
| 修订批次耗时 | 33.979 s | 71.342 s（原 33.979 + 新增 37.363） |
| 采用 | **未通过**（主验收） | 开发诊断，不用于采用 |

`replay` 只重放 C 阶段，A/B 首答与 96 次初始会话沿用原版；原版
`results-original.json` 与批次摘要未被改写。

## 摘要算法

- 脚本/输入/批次：`sha256(文件原始字节)`；
- 清单指纹：`sha256(json.dumps(obj, ensure_ascii=False, sort_keys=True))`；
- `manifest.json`：raw `906c5a5d…f6cdb7f6`，sorted `d840abbe…c196adc7`；
- `manifest-replay.json`：raw `f6ef123a…383d131`，sorted `da4069d8…15746c`。

## 已知限制

- 修复后的检查器只在 CPU 上用归档输出做诊断复算（见
  `docs/R12-独立验收修复记录-2026-12-12.md`），不是一次新的主验收；
- 分词器/chat template 的运行时字节状态无法回溯证明，补记见
  `manifest-supplement.json` 的 traceability 段；
- 匿名评阅文件只能证明评分差异与合并，不能证明评阅人相互独立；
- 正式采用仍需全新未见题、预先冻结规则后的一轮新实验。
