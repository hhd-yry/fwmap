# 规则 vs 7B：同一批材料，各判一次

| 案例 | 应为 | 规则判成 | 7B 判成 | 7B 引用的行 | 谁判对 |
| --- | --- | --- | --- | --- | --- |
| A | 缺陷成立 | 缺陷成立 | 缺陷成立 | 6 | 两者都对 |
| B | 此条告警已排除 | 此条告警已排除 | 此条告警已排除 | 12, 13, 14 | 两者都对（7B 未引用关键行） |
| C | 疑似漏洞 | 疑似漏洞 | 缺陷成立 | 8 | 只有规则对 |

## 判错的代价

C 在材料不足时强判成立

## 谁实际完成了判断

- A：规则 — rule（调用点有没有替换 + 同构建日志里是原文还是遮盖值）；7B — The marker is written raw to the log.
- B：规则 — rule（调用点是否包住 + 被调函数是否返回固定串）；7B — The log_marker function calls redact_marker before writing to the log.
- C：规则 — rule（调用方已定位，但关键实现与运行记录缺失）；7B — fprintf directly uses unredacted marker
