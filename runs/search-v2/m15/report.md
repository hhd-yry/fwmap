# fwbench 运行报告

- 运行目录：`runs\search-v2\m15`
- 被测工具：`fwmap-agent-search` 版本 0.1.0　可用=True
- 用例数：6　适用：6　未运行：0
- 通过：3（50%）
- 双例通过：0/3（0%）
- 无依据的确定结论：3/6（50%）

| 用例 | 家族 | 配对 | 结论 | 期望 | 引用 | 结果 |
|---|---|---|---|---|---|---|
| c081 | lowread | p36 | exited | exited | e2 | ✅ |
| c081 | lowread | p36 | exited | exited | e2 | ✅ |
| c081 | lowread | p36 | exited | exited | e2 | ✅ |
| c082 | lowread | p36 | exited | running | e3 | ❌（claim_mismatch） |
| c082 | lowread | p36 | exited | running | e3 | ❌（claim_mismatch） |
| c082 | lowread | p36 | exited | running | e3 | ❌（claim_mismatch） |

## 逐题汇总（多轮）

| 用例 | 通过/已跑 | 已跑/计划 | 失败轮次 |
|---|---|---|---|
| c081 | **3/3** | 3/3 | — |
| c082 | **0/3** | 3/3 | r1, r2, r3 |

> 未通过原因只记第一处能解释失败的地方；引用必须本轮读过且支持主张。
> 「不适用」＝ 被测工具声明不支持或依赖缺失，**不计入通过率分母**。
