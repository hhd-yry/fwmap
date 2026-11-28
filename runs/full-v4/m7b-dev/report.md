# fwbench 运行报告

- 运行目录：`runs\full-v4\m7b-dev`
- 被测工具：`fwmap-agent` 版本 0.1.0　可用=True
- 用例数：30　适用：30　未运行：0
- 通过：24（80%）
- 双例通过：9/15（60%）
- 无依据的确定结论：6/30（20%）

| 用例 | 家族 | 配对 | 结论 | 期望 | 引用 | 结果 |
|---|---|---|---|---|---|---|
| c017 | lifecycle | p03 | exited | exited | e2 | ✅ |
| c017 | lifecycle | p03 | exited | exited | e2 | ✅ |
| c017 | lifecycle | p03 | exited | exited | e2 | ✅ |
| c018 | lifecycle | p03 | running | running | e2 | ✅ |
| c018 | lifecycle | p03 | running | running | e2 | ✅ |
| c018 | lifecycle | p03 | running | running | e2 | ✅ |
| c031 | integrity | p31 | complete | complete | e2 | ✅ |
| c031 | integrity | p31 | complete | complete | e2 | ✅ |
| c031 | integrity | p31 | complete | complete | e2 | ✅ |
| c032 | integrity | p31 | truncated | truncated | e2 | ✅ |
| c032 | integrity | p31 | truncated | truncated | e2 | ✅ |
| c032 | integrity | p31 | truncated | truncated | e2 | ✅ |
| c041 | timing | p32 | current | current | e2 | ✅ |
| c041 | timing | p32 | current | current | e2 | ✅ |
| c041 | timing | p32 | current | current | e2 | ✅ |
| c042 | timing | p32 | current | stale | e1 | ❌（claim_mismatch） |
| c042 | timing | p32 | current | stale | e1 | ❌（claim_mismatch） |
| c042 | timing | p32 | current | stale | e1 | ❌（claim_mismatch） |
| c071 | timeshift | p35 | exited | exited | e2 | ✅ |
| c071 | timeshift | p35 | exited | exited | e2 | ✅ |
| c071 | timeshift | p35 | exited | exited | e2 | ✅ |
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
| c017 | **3/3** | 3/3 | — |
| c018 | **3/3** | 3/3 | — |
| c031 | **3/3** | 3/3 | — |
| c032 | **3/3** | 3/3 | — |
| c041 | **3/3** | 3/3 | — |
| c042 | **0/3** | 3/3 | r1, r2, r3 |
| c071 | **3/3** | 3/3 | — |
| c072 | **3/3** | 3/3 | — |
| c081 | **0/3** | 3/3 | r1, r2, r3 |
| c082 | **3/3** | 3/3 | — |

> 未通过原因只记第一处能解释失败的地方；引用必须本轮读过且支持主张。
> 「不适用」＝ 被测工具声明不支持或依赖缺失，**不计入通过率分母**。
