# 7B 对照实验：固定材料作答（第一轮）

| 模型 | dev | holdout |
|---|---|---|
| qwen2.5-coder-1.5b | **3/10** | **3/6** |
| qwen2.5-coder-7b | **8/10** | **5/6** |
| rule | **8/10** | **4/6** |

| 用例 | 套件 | qwen2.5-coder-1.5b | qwen2.5-coder-7b | rule |
|---|---|---|---|---|
| c017 | dev | ❌ claim_mismatch | ✅ | ✅ |
| c018 | dev | ❌ claim_mismatch | ✅ | ✅ |
| c031 | dev | ✅ | ✅ | ✅ |
| c032 | dev | ❌ claim_mismatch | ✅ | ✅ |
| c041 | dev | ❌ claim_mismatch | ✅ | ✅ |
| c042 | dev | ❌ claim_mismatch | ❌ claim_mismatch | ✅ |
| c051 | holdout | ✅ | ✅ | ✅ |
| c052 | holdout | ✅ | ✅ | ✅ |
| c061 | holdout | ❌ claim_mismatch | ❌ claim_mismatch | ✅ |
| c062 | holdout | ❌ claim_mismatch | ✅ | ✅ |
| c071 | dev | ❌ claim_mismatch | ✅ | ✅ |
| c072 | dev | ✅ | ✅ | ❌ claim_mismatch |
| c073 | holdout | ❌ claim_mismatch | ✅ | ❌ insufficient_evidence |
| c074 | holdout | ✅ | ✅ | ❌ claim_mismatch |
| c081 | dev | ❌ claim_mismatch | ❌ claim_mismatch | ❌ claim_mismatch |
| c082 | dev | ✅ | ✅ | ✅ |

| 模型 | 中位耗时 | 总耗时 | 解析失败 | 推理失败 |
|---|---|---|---|---|
| qwen2.5-coder-1.5b | 2.40s | 41.6s | 0 | 0 |
| qwen2.5-coder-7b | 2.67s | 44.4s | 0 | 0 |
| rule | 0.00s | 0.0s | 0 | 0 |

## 配对变化（qwen2.5-coder-1.5b vs qwen2.5-coder-7b）

| 套件 | 都过 | 仅前者过 | 仅后者过 | 都失败 | 合计 |
|---|---|---|---|---|---|
| dev | 3 | 0 | 5 | 2 | 10 |
| holdout | 3 | 0 | 2 | 1 | 6 |

qwen2.5-coder-7b 新答对：c017, c018, c032, c041, c071, c062, c073；新答错：（无）。

## 错在哪里（按题逐项拆）

| 用例 | 套件 | 模型 | 状态对 | 引用都在已读内 | 含充分证据 | 通过 |
|---|---|---|---|---|---|---|
| c017 | dev | qwen2.5-coder-1.5b | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c017 | dev | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c017 | dev | rule | ✅ | ✅ | ✅ | ✅ |
| c018 | dev | qwen2.5-coder-1.5b | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c018 | dev | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c018 | dev | rule | ✅ | ✅ | ✅ | ✅ |
| c031 | dev | qwen2.5-coder-1.5b | ✅ | ✅ | ✅ | ✅ |
| c031 | dev | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c031 | dev | rule | ✅ | ✅ | ✅ | ✅ |
| c032 | dev | qwen2.5-coder-1.5b | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c032 | dev | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c032 | dev | rule | ✅ | ✅ | ✅ | ✅ |
| c041 | dev | qwen2.5-coder-1.5b | ❌ | ✅ | ✅ | ❌ claim_mismatch |
| c041 | dev | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c041 | dev | rule | ✅ | ✅ | ✅ | ✅ |
| c042 | dev | qwen2.5-coder-1.5b | ❌ | ✅ | ✅ | ❌ claim_mismatch |
| c042 | dev | qwen2.5-coder-7b | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c042 | dev | rule | ✅ | ✅ | ✅ | ✅ |
| c051 | holdout | qwen2.5-coder-1.5b | ✅ | ✅ | ✅ | ✅ |
| c051 | holdout | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c051 | holdout | rule | ✅ | ✅ | ✅ | ✅ |
| c052 | holdout | qwen2.5-coder-1.5b | ✅ | ✅ | ✅ | ✅ |
| c052 | holdout | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c052 | holdout | rule | ✅ | ✅ | ✅ | ✅ |
| c061 | holdout | qwen2.5-coder-1.5b | ❌ | ✅ | ✅ | ❌ claim_mismatch |
| c061 | holdout | qwen2.5-coder-7b | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c061 | holdout | rule | ✅ | ✅ | ✅ | ✅ |
| c062 | holdout | qwen2.5-coder-1.5b | ❌ | ✅ | ✅ | ❌ claim_mismatch |
| c062 | holdout | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c062 | holdout | rule | ✅ | ✅ | ✅ | ✅ |
| c071 | dev | qwen2.5-coder-1.5b | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c071 | dev | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c071 | dev | rule | ✅ | ✅ | ✅ | ✅ |
| c072 | dev | qwen2.5-coder-1.5b | ✅ | ✅ | ✅ | ✅ |
| c072 | dev | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c072 | dev | rule | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c073 | holdout | qwen2.5-coder-1.5b | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c073 | holdout | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c073 | holdout | rule | ✅ | ✅ | ❌ | ❌ insufficient_evidence |
| c074 | holdout | qwen2.5-coder-1.5b | ✅ | ✅ | ✅ | ✅ |
| c074 | holdout | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c074 | holdout | rule | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c081 | dev | qwen2.5-coder-1.5b | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c081 | dev | qwen2.5-coder-7b | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c081 | dev | rule | ❌ | ✅ | ❌ | ❌ claim_mismatch |
| c082 | dev | qwen2.5-coder-1.5b | ✅ | ✅ | ✅ | ✅ |
| c082 | dev | qwen2.5-coder-7b | ✅ | ✅ | ✅ | ✅ |
| c082 | dev | rule | ✅ | ✅ | ✅ | ✅ |
