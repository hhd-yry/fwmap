# 只读检索实验（c081 / c082）

每题 4 种排列（目录顺序与记录编号同时打乱），预算 2 次调用。

| 策略 | 找到充分证据 | 找到后答对且引对 | 总通过 |
|---|---|---|---|
| model-1.5b | 0/8 | 0/0 | 0/8 |
| model-7b | 0/8 | 0/0 | 0/8 |
| rule-order | 4/8 | 4/4 | 4/8 |
| rule-search | 8/8 | 8/8 | 8/8 |

## c081

| 策略 | 排列0 | 排列1 | 排列2 | 排列3 |
|---|---|---|---|---|
| model-1.5b | ❌ citation_not_read | ❌ citation_not_read | ❌ citation_not_read | ❌ claim_mismatch |
| model-7b | ❌ abstain_not_allowed | ❌ abstain_not_allowed | ❌ abstain_not_allowed | ❌ abstain_not_allowed |
| rule-order | ❌ claim_mismatch | ❌ claim_mismatch | ❌ claim_mismatch | ❌ claim_mismatch |
| rule-search | ✅ | ✅ | ✅ | ✅ |

## c082

| 策略 | 排列0 | 排列1 | 排列2 | 排列3 |
|---|---|---|---|---|
| model-1.5b | ❌ citation_not_read | ❌ citation_not_read | ❌ citation_not_read | ❌ citation_not_read |
| model-7b | ❌ abstain_not_allowed | ❌ abstain_not_allowed | ❌ abstain_not_allowed | ❌ abstain_not_allowed |
| rule-order | ✅ | ✅ | ✅ | ✅ |
| rule-search | ✅ | ✅ | ✅ | ✅ |
