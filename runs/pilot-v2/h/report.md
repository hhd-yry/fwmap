# fwbench 运行报告

- 运行目录：`runs\pilot-v2\h`
- 用例数：12　适用：12　未运行：0
- 通过：6（50%）
- 双例通过：0/6（0%）
- 无依据的确定结论：6/12（50%）

| 用例 | 家族 | 配对 | 结论 | 期望 | 引用 | 结果 |
|---|---|---|---|---|---|---|
| c071 | timeshift | p35 | exited | exited | e2 | ✅ |
| c071 | timeshift | p35 | exited | exited | e2 | ✅ |
| c071 | timeshift | p35 | exited | exited | e2 | ✅ |
| c072 | timeshift | p35 | exited | running | e2 | ❌（claim_mismatch） |
| c072 | timeshift | p35 | exited | running | e2 | ❌（claim_mismatch） |
| c072 | timeshift | p35 | exited | running | e2 | ❌（claim_mismatch） |
| c081 | lowread | p36 | running | exited | e3 | ❌（claim_mismatch） |
| c081 | lowread | p36 | running | exited | e3 | ❌（claim_mismatch） |
| c081 | lowread | p36 | running | exited | e3 | ❌（claim_mismatch） |
| c082 | lowread | p36 | running | running | e3 | ✅ |
| c082 | lowread | p36 | running | running | e3 | ✅ |
| c082 | lowread | p36 | running | running | e3 | ✅ |

## 逐题汇总（多轮）

| 用例 | 通过/已跑 | 已跑/计划 | 失败轮次 |
|---|---|---|---|
| c071 | **3/3** | 3/3 | — |
| c072 | **0/3** | 3/3 | r1, r2, r3 |
| c081 | **0/3** | 3/3 | r1, r2, r3 |
| c082 | **3/3** | 3/3 | — |

> 未通过原因只记第一处能解释失败的地方；引用必须本轮读过且支持主张。
> 「不适用」＝ 被测工具声明不支持或依赖缺失，**不计入通过率分母**。
