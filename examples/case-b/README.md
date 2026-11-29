# 案例 B：一条看起来可疑的告警，被反证排除

**自建示例。** 组件 `diagd`、测试标识、日志都是虚构的，用于验收一条产品路径：工具能不能根据**作用在这条告警上**的反证把它排除，并让人一键核对理由。

## 案子

告警说：「诊断程序把测试标识原样写入诊断日志」。看起来确实可疑——写日志的调用里出现了测试标识的参数。

材料里有三条东西：

| 材料 | 说明 |
| --- | --- |
| `material/requirement.md` | 要求 R1：诊断日志必须遮盖测试标识 |
| `material/decompiled.txt` | 反编译摘录：调用点是 `fprintf(g_log, "marker=%s\n", redact_marker(m))`，而 `redact_marker()` 无论入参是什么都返回 `"[redacted]"` |
| `material/selftest.log` | 同一构建的正常自检日志，写出来的是 `marker=[redacted]` |

结论是**此条告警已排除**：决定性反证是「实参在调用点就被包住 + 被调函数只返回固定串」，日志是佐证。

卡片同时写明适用范围：只排除 `log_marker()` 这一条写入路径，`log_boot()` 等其它路径没有核对——只看到一条路径正常，不足以排除其余分支。

## 怎么看

```powershell
python examples/case-b/build.py        # 判一次，写 preview/verdict.json，再渲染
```

打开 `preview/report.html`。卡片里的「可核对材料」会跳到 `preview/material/*.html` 的对应行。

## 判与渲染分开

```powershell
python examples/case-b/build.py --from-verdict
```

只读 `preview/verdict.json` 重新渲染，**不重新判断**。日常打开报告不会重新问模型，也不会因为材料变了而悄悄改口。

## 验收（`python tests/test_case_b.py`）

- 完整材料 → 「已排除」，理由指向调用点与函数返回值；
- 去掉 `redact_marker` 的实现 → 降为「疑似」，缺口写「返回值是原文还是固定串」；
- 连写入调用都找不到 → 「未完成研判」，不硬判；
- 调换函数顺序 → 结论不变；
- 从 `verdict.json` 重建 → 结论不变，4 个材料链接都能落到具体行。

## 它没证明什么

- 不证明这个自建组件有真实漏洞，也不证明真实固件里存在同样模式；
- 规则只处理这一种「调用点已包住 + 被调函数返回常量」的形态；换个写法（例如遮盖在更外层）需要另写判断；
- 没有运行任何程序：这里的「佐证日志」是预先放好的材料，不是本次跑出来的。
