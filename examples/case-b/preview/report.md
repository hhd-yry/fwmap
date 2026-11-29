# 逐项裁决报告

> **自建示例：案例 B（误报被排除）。材料与测试标识均为虚构，用于验收「工具能否根据反证排除一条告警」。**

> **此条告警已排除 · 诊断程序把测试标识原样写入诊断日志**
>
> 位置：`bin/diagd` → `log_marker` → @ 0x401120
> 判断依据：写入日志的实参在调用点被 `redact_marker()` 包住，而这个函数只返回固定串 `[redacted]`；同构建自检日志里也是 `marker=[redacted]`。
> 可核对材料：[要求 R1](material/requirement.html#L1) · [反证 E1](material/decompiled.html#L13) · [反证 E2](material/decompiled.html#L8) · [佐证 E3](material/selftest.html#L2)
> 适用范围：只覆盖 `log_marker()` 这一条写入路径；`log_boot()` 等其它日志路径没有核对，不因本条排除而一并排除。
> 用户动作：无需处理；已排除的记录保留编号，日后可以重新打开。
> 判断来源：rule（调用点是否包住 + 被调函数是否返回固定串）

## 怎么核对

卡片里的「可核对材料」直接跳到原始文件的行；材料是只读的，判断不在这里重算。
