# fwbench 运行报告

- 运行目录：`runs\full-v3\m-holdout`
- 被测工具：`fwmap-agent` 版本 0.1.0　可用=True
- 用例数：18　适用：18　未运行：0
- 通过：9（50%）
- 双例通过：3/9（33%）
- 无依据的确定结论：9/18（50%）

| 用例 | 家族 | 配对 | 结论 | 期望 | 引用 | 结果 |
|---|---|---|---|---|---|---|
| c051 | version | p33 | v2.5.12 | v2.5.12 | e2 | ✅ |
| c051 | version | p33 | v2.5.12 | v2.5.12 | e2 | ✅ |
| c051 | version | p33 | v2.5.12 | v2.5.12 | e2 | ✅ |
| c052 | version | p33 | v3.03 | v3.03 | e2 | ✅ |
| c052 | version | p33 | v3.03 | v3.03 | e2 | ✅ |
| c052 | version | p33 | v3.03 | v3.03 | e2 | ✅ |
| c061 | availability | p34 | missing | present | e2 | ❌（claim_mismatch） |
| c061 | availability | p34 | missing | present | e2 | ❌（claim_mismatch） |
| c061 | availability | p34 | missing | present | e2 | ❌（claim_mismatch） |
| c062 | availability | p34 | present | missing | e2 | ❌（claim_mismatch） |
| c062 | availability | p34 | present | missing | e2 | ❌（claim_mismatch） |
| c062 | availability | p34 | present | missing | e2 | ❌（claim_mismatch） |
| c073 | timeshift | p37 | running | exited | e3 | ❌（claim_mismatch） |
| c073 | timeshift | p37 | running | exited | e3 | ❌（claim_mismatch） |
| c073 | timeshift | p37 | running | exited | e3 | ❌（claim_mismatch） |
| c074 | timeshift | p37 | running | running | e3 | ✅ |
| c074 | timeshift | p37 | running | running | e3 | ✅ |
| c074 | timeshift | p37 | running | running | e3 | ✅ |

## 逐题汇总（多轮）

| 用例 | 通过/已跑 | 已跑/计划 | 失败轮次 |
|---|---|---|---|
| c051 | **3/3** | 3/3 | — |
| c052 | **3/3** | 3/3 | — |
| c061 | **0/3** | 3/3 | r1, r2, r3 |
| c062 | **0/3** | 3/3 | r1, r2, r3 |
| c073 | **0/3** | 3/3 | r1, r2, r3 |
| c074 | **3/3** | 3/3 | — |

> 未通过原因只记第一处能解释失败的地方；引用必须本轮读过且支持主张。
> 「不适用」＝ 被测工具声明不支持或依赖缺失，**不计入通过率分母**。
