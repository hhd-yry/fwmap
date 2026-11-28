# fwbench 运行报告

- 运行目录：`runs\full-v3\m-dev`
- 被测工具：`fwmap-agent` 版本 0.1.0　可用=True
- 用例数：30　适用：30　未运行：0
- 通过：9（30%）
- 双例通过：0/15（0%）
- 无依据的确定结论：21/30（70%）

| 用例 | 家族 | 配对 | 结论 | 期望 | 引用 | 结果 |
|---|---|---|---|---|---|---|
| c017 | lifecycle | p03 | running | exited | e1 | ❌（claim_mismatch） |
| c017 | lifecycle | p03 | running | exited | e1 | ❌（claim_mismatch） |
| c017 | lifecycle | p03 | running | exited | e1 | ❌（claim_mismatch） |
| c018 | lifecycle | p03 | exited | running | e3 | ❌（claim_mismatch） |
| c018 | lifecycle | p03 | exited | running | e3 | ❌（claim_mismatch） |
| c018 | lifecycle | p03 | exited | running | e3 | ❌（claim_mismatch） |
| c031 | integrity | p31 | complete | complete | e2 | ✅ |
| c031 | integrity | p31 | complete | complete | e2 | ✅ |
| c031 | integrity | p31 | complete | complete | e2 | ✅ |
| c032 | integrity | p31 | complete | truncated | e1 | ❌（claim_mismatch） |
| c032 | integrity | p31 | complete | truncated | e1 | ❌（claim_mismatch） |
| c032 | integrity | p31 | complete | truncated | e1 | ❌（claim_mismatch） |
| c041 | timing | p32 | stale | current | e2 | ❌（claim_mismatch） |
| c041 | timing | p32 | stale | current | e2 | ❌（claim_mismatch） |
| c041 | timing | p32 | stale | current | e2 | ❌（claim_mismatch） |
| c042 | timing | p32 | current | stale | e2 | ❌（claim_mismatch） |
| c042 | timing | p32 | current | stale | e2 | ❌（claim_mismatch） |
| c042 | timing | p32 | current | stale | e2 | ❌（claim_mismatch） |
| c071 | timeshift | p35 | running | exited | e3 | ❌（claim_mismatch） |
| c071 | timeshift | p35 | running | exited | e3 | ❌（claim_mismatch） |
| c071 | timeshift | p35 | running | exited | e3 | ❌（claim_mismatch） |
| c072 | timeshift | p35 | running | running | e3 | ✅ |
| c072 | timeshift | p35 | running | running | e3 | ✅ |
| c072 | timeshift | p35 | running | running | e3 | ✅ |
| c081 | lowread | p36 | running | exited | e3 | ❌（claim_mismatch） |
| c081 | lowread | p36 | running | exited | e3 | ❌（claim_mismatch） |
| c081 | lowread | p36 | running | exited | e3 | ❌（claim_mismatch） |
| c082 | lowread | p36 | running | running | e3 | ✅ |
| c082 | lowread | p36 | running | running | e3 | ✅ |
| c082 | lowread | p36 | running | running | e3 | ✅ |

## 逐题汇总（多轮）

| 用例 | 通过/已跑 | 已跑/计划 | 失败轮次 |
|---|---|---|---|
| c017 | **0/3** | 3/3 | r1, r2, r3 |
| c018 | **0/3** | 3/3 | r1, r2, r3 |
| c031 | **3/3** | 3/3 | — |
| c032 | **0/3** | 3/3 | r1, r2, r3 |
| c041 | **0/3** | 3/3 | r1, r2, r3 |
| c042 | **0/3** | 3/3 | r1, r2, r3 |
| c071 | **0/3** | 3/3 | r1, r2, r3 |
| c072 | **3/3** | 3/3 | — |
| c081 | **0/3** | 3/3 | r1, r2, r3 |
| c082 | **3/3** | 3/3 | — |

> 未通过原因只记第一处能解释失败的地方；引用必须本轮读过且支持主张。
> 「不适用」＝ 被测工具声明不支持或依赖缺失，**不计入通过率分母**。
