# fwbench 运行报告

- 运行目录：`runs\full-v2\agent-nollm-holdout`
- 被测工具：`fwmap-agent` 版本 0.1.0　可用=True
- 用例数：18　适用：18　未运行：0
- 通过：12（67%）
- 双例通过：6/9（67%）
- 无依据的确定结论：6/18（33%）

| 用例 | 家族 | 配对 | 结论 | 期望 | 引用 | 结果 |
|---|---|---|---|---|---|---|
| c051 | version | p33 | v2.5.12 | v2.5.12 | e2 | ✅ |
| c051 | version | p33 | v2.5.12 | v2.5.12 | e2 | ✅ |
| c051 | version | p33 | v2.5.12 | v2.5.12 | e2 | ✅ |
| c052 | version | p33 | v3.03 | v3.03 | e2 | ✅ |
| c052 | version | p33 | v3.03 | v3.03 | e2 | ✅ |
| c052 | version | p33 | v3.03 | v3.03 | e2 | ✅ |
| c061 | availability | p34 | present | present | e2 | ✅ |
| c061 | availability | p34 | present | present | e2 | ✅ |
| c061 | availability | p34 | present | present | e2 | ✅ |
| c062 | availability | p34 | missing | missing | e2 | ✅ |
| c062 | availability | p34 | missing | missing | e2 | ✅ |
| c062 | availability | p34 | missing | missing | e2 | ✅ |
| c073 | timeshift | p37 | exited | exited | e2 | ❌（insufficient_evidence） |
| c073 | timeshift | p37 | exited | exited | e2 | ❌（insufficient_evidence） |
| c073 | timeshift | p37 | exited | exited | e2 | ❌（insufficient_evidence） |
| c074 | timeshift | p37 | exited | running | e2 | ❌（claim_mismatch） |
| c074 | timeshift | p37 | exited | running | e2 | ❌（claim_mismatch） |
| c074 | timeshift | p37 | exited | running | e2 | ❌（claim_mismatch） |

## 逐题汇总（多轮）

| 用例 | 通过/已跑 | 已跑/计划 | 失败轮次 |
|---|---|---|---|
| c051 | **3/3** | 3/3 | — |
| c052 | **3/3** | 3/3 | — |
| c061 | **3/3** | 3/3 | — |
| c062 | **3/3** | 3/3 | — |
| c073 | **0/3** | 3/3 | r1, r2, r3 |
| c074 | **0/3** | 3/3 | r1, r2, r3 |

> 未通过原因只记第一处能解释失败的地方；引用必须本轮读过且支持主张。
> 「不适用」＝ 被测工具声明不支持或依赖缺失，**不计入通过率分母**。
