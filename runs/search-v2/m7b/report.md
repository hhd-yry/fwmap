# fwbench 运行报告

- 运行目录：`runs\search-v2\m7b`
- 被测工具：`fwmap-agent-search` 版本 0.1.0　可用=True
- 用例数：6　适用：6　未运行：0
- 通过：6（100%）
- 双例通过：3/3（100%）
- 无依据的确定结论：0/6（0%）

| 用例 | 家族 | 配对 | 结论 | 期望 | 引用 | 结果 |
|---|---|---|---|---|---|---|
| c081 | lowread | p36 | exited | exited | e2 | ✅ |
| c081 | lowread | p36 | exited | exited | e2 | ✅ |
| c081 | lowread | p36 | exited | exited | e2 | ✅ |
| c082 | lowread | p36 | running | running | e3 | ✅ |
| c082 | lowread | p36 | running | running | e3 | ✅ |
| c082 | lowread | p36 | running | running | e3 | ✅ |

## 逐题汇总（多轮）

| 用例 | 通过/已跑 | 已跑/计划 | 失败轮次 |
|---|---|---|---|
| c081 | **3/3** | 3/3 | — |
| c082 | **3/3** | 3/3 | — |

> 未通过原因只记第一处能解释失败的地方；引用必须本轮读过且支持主张。
> 「不适用」＝ 被测工具声明不支持或依赖缺失，**不计入通过率分母**。
