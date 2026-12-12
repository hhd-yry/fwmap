# lab.loop_study 离线复核与模型对照

**R11 入口**　从仓库根目录执行 `.\lab\loop_study\r11.ps1 -Action view` 查看只读报告。使用 `check` 检查本机输入，`run` 对缺失批次推理，`rebuild` 只回放本地缓存，`report` 只更新页面。模型、缓存与评分口径见 [第十一轮记录](../../docs/验收-第十一轮Qwen归档自检与一次修正-2026-12-12.md)。R11 不改动旧轮次冻结脚本。

第七至十二轮的 [实验结果与复算入口](../../experiments/archive-review/README.md) 可直接使用仓库内文件核对，无需显卡或模型。训练、真实推理和离线评分是独立步骤。下文保留第六轮实验的原始运行说明。

**第一条可复现命令（历史回放，最先跑这个；不耗 GPU）**：

`py -3.13 -m lab.loop_study.replay --r5-dir C:\deepseek\qwen7b-round5-20261209 --out out\loop-study\replay-r5`

> 从仓库根目录 `C:\deepseek\fwmap-tool` 执行，不加载模型、不占 GPU，只读 R5 历史运行记录，
> 生成 `out/loop-study/replay-r5/compare.html`（离线单文件，双击可开）、
> `out/loop-study/replay-r5/replay-check.json`（脚本断言结果）与 `replay.log`。

上述历史回放命令只写入指定的回放目录，保留第五轮记录。真实归档回看仍走产品 `fwmap.special_review` 路径。

---

## 1. 这个工具能做什么

| 能力 | 模块 | 说明 |
|---|---|---|
| 历史回放（第一优先） | `replay.py` | 读 R5 `acceptance/runs/{base,candidate}.json`（各 80 条）+ `scores.json` + `gate.json` + blind-v5 key + old16 + 理由盲评 CSV，渲染双栏对照页，**复算分数并与 R5 发布结果逐项断言相等** |
| 统一用例 | `cases.py` | (a) R5 离线题库 `blind-v5/old16/train/val`；(b) 真实归档 `fwmap.special_review.build_catalog`（冻结有序目录/ID/正文/摘要，身份不通过保留 not-verified 并在载入模型前停止）；(c) 新24（`C:\deepseek\work\r6\accept\new24-cases.jsonl`，暂未生成则抛 `CasesNotReady`，接口已留）；(d) 固定证据（`fixed-evidence-cases.json`，禁止新增读取） |
| 后端 | `backends/` | `qwen.py`：Qwen2.5-Coder-7B-Instruct + R5 `adapter-r5`，4bit NF4 + fp16，加载前核对适配器登记的基座身份；`ouro.py` + `ouro_impl.py`：Ouro depth=2/4 集成（trust_remote_code、冻结模板、`total_ut_steps` 2/4、`early_exit_threshold=1.0`、forward hook 实测深度、可选 PeftModel 适配器、快照/适配器期望 SHA 加载时比对）；`base.py` 含确定性 Fake 后端（自测，不占 GPU） |
| 深度与 cache 证据 | `run.py`/backends | 每条 run 的 events 写 `requested_depth/actual_depth/depth_stats`，model 段写深度与 `cache_policy`；run 顶层写 `depth` 汇总与 `cache_policy/cache_reset_verified/cache_reset_before_case`；run-status 逐条件写 cache/depth。`actual_depth = layer0_forward_calls / model_forwards`（**禁止**用 `layer0_calls // total_ut_steps`，那会得到生成长度） |
| 宿主会话 | `run.py` | manifest 冻结；3 次读取/10 回合/160 新 token/贪心/一次格式纠正/预算提示（逐字复用 R5 常量）；B、B+（首份合法答案后不追加读取、用已读证据复核一次，保留 draft/final，复核无效算失败，无剩余回合保留初稿并注明）；O2/O4；恢复键 `sha256(condition\|dataset:case_id\|mode\|seed)[:16]`；原子写；`pairs.csv`；显存峰值（进程内 `torch.cuda.max_memory_allocated` + 结束 `nvidia-smi` 采样） |
| 评分 | `score.py` | 独立读评分键；两种口径（见 §5）；结构通过/严格联合通过/读齐率/首答合法率/无依据断言/改对改错均对均错/整组/耗时中位与 P95/峰值显存/终止原因；理由分由外部 CSV 注入，未注入时标“未评（占位）”；结果写 `metrics.json`、`score-detail.json` |
| 对照页 | `compare.py` | 离线 `compare.html`（无 CDN）：双栏按题号对齐、筛选（数据集/模式/题号/错误类型/组）、点引用打开登记材料证据弹层；真实归档在打开时复核源文件摘要，原件变化显示“摘要不一致” |

## 2. 环境

- Windows 11 + 系统 `py -3.13`（Python 3.13.0）。所有文件显式 UTF-8 读写；
  中文 JSON 一律用 Python 处理，不用 PowerShell `ConvertFrom-Json`。
- 历史回放 / 评分 / 对照页 / 自测：**不需要 GPU**，不需要 transformers/torch。
- 实时推理（B/B+）：`PYTHONPATH=C:\deepseek\libs-train;C:\deepseek\libs-bnb`
  （torch 2.6.0+cu124 / transformers 5.10.2 / peft 0.14.0，R5 已跑通），
  基座 `C:\deepseek\tools\models\Qwen2.5-Coder-7B-Instruct`，适配器
  `C:\deepseek\qwen7b-round5-20261209\training\adapter-r5`。
- Ouro 需要**实测可用环境**：`transformers 4.56.2 + tokenizers 0.22.2`
  （模型卡“<4.56”与 `modeling_ouro.py` 代码矛盾，以实测为准；ouro-runtime 证据见
  `C:\deepseek\fwmap-loop-r6\reports\env-ouro.json`）。Ouro 条件必须在子进程中以
  `PYTHONPATH=C:\deepseek\fwmap-loop-r6\env\libs-ouro;C:\deepseek\libs-train;C:\deepseek\libs-bnb`
  运行（lead 的 `run_phase.py` 按条件分进程设置）；`run.py` 不修改/覆盖 PYTHONPATH，
  也不重排 sys.path 中已注入的库路径（只在导入 `fwmap` 产品模块时把仓库根加入）。
  Qwen 条件仍用 R5 环境（`C:\deepseek\libs-train;C:\deepseek\libs-bnb`）。

## 3. 历史回放（已真跑，结果可复核）

命令见文件顶部。回放页顶部醒目写明：

> **历史记录（2026-12-09 第五轮集中验收）**
> 以下答案、读取轨迹与分数全部来自当时的历史运行记录，本页只做离线回放与复算，
> 不是本次重新生成的答案。

页面还写明当时提示/配置/权重摘要：base/candidate 权重与适配器 sha256、基座 config sha、
系统提示/附加理由提示/直读/选读模板/预算提示 sha256、读取预算 3、回合 10、每次新 token
160、贪心、torch/transformers/peft 版本、GPU、每条件耗时与峰值显存、第五轮盲评一致性
（exact_agreement 156/160，kappa 0.95）、gate 三项门槛。

### 3.1 复算一致性（`replay-check.json`，本次实测全部通过）

| 检查 | 结果 |
|---|---|
| 提示指纹与 `acceptance/freeze.json` 一致（8 字段） | 通过 |
| 两侧运行 meta 的 system/extra/预算/新 token 摘要与冻结协议一致 | 通过 |
| 160 条历史 prompt 用当前 R5 常量逐字重建一致 | 160/160，0 不一致 |
| base/candidate 同题同模式 prompt_sha256 一致（同提示对照） | 80/80 |
| summary 与 R5 `scores.json` 逐字段相等（blind/old16 各模式 + 整组 + 读齐 + 无依据断言 + 平均耗时 + 终止原因 + group_detail） | 0 不一致 |
| per_run 评分明细与 `scores.json` 逐字段相等 | 160 条 × 22 字段，0 不一致 |
| gate 与 `scores.json` 内嵌 gate 逐字段相等（含 all_pass） | 通过 |
| gate 与独立 `acceptance/gate.json` 逐字段相等 | 通过 |
| R5 自身内部一致（`gate.json == scores.json.gate`） | 通过 |
| `compare.html` 生成且关键字段齐全 | 13/13 |

回放复算出的发布口径数字（与 `scores.json` 相同）：

| 条件 | blind 直给 结构/联合 | blind 选读 结构/联合 | old16 直给 结构/联合 | old16 选读 结构/联合 | 严格整组（主/迁移/全部） | 读齐 | 无依据断言 |
|---|---|---|---|---|---|---|---|
| base | 10/6，/24 | 6/5，/24 | 16/15，/16 | 9/9，/16 | 0/0 / 0/2 / 0/12 | 8/24 | 27 |
| candidate | 15/15，/24 | 7/7，/24 | 14/14，/16 | 9/8，/16 | 2/0 / 0/2 / 2/12 | 16/24 | 22 |

gate：criterion_1 通过（主组 0→2，候选通过组 `blind-v5-007`/`blind-v5-008`），
criterion_2 未通过（old16 直给 16→14），criterion_3 通过（无依据断言 27→22），
`all_pass=false`（与 R5 发布 `gate.json` 一致）。终止原因：base 79 submitted +
1 no_valid_json；candidate 75 submitted + 3 max_steps + 2 no_valid_json。

### 3.2 页面要点

- 双栏 base（左）vs candidate（右），按题号对齐 direct/select；
- 每题：题面/选项、可见材料 ID+type+正文（**直接取历史 `row.prompt` 里的用户消息**；
  选读模式历史 prompt 只给目录 ID/type，材料正文按冻结题库补齐并在来源处标注）、
  读取轨迹（含原始输出）、初稿/终稿 claim/citations/reason、终止原因、token/耗时；
- 点引用弹出证据详情：材料正文、评分键（历史）、核对状态；离线题库明确标注
  **“离线题库，无归档原件”**；
- 筛选：数据集 / 模式 / 题号关键词 / 错误类型 / 组；
- 页底：复算分数表、gate 对照、任务书“严格合法”口径另算附录、一致性对照表；
- 重点轨迹快捷入口：任务书点名的 `009-a`、`010-a/b`、`011-a`。

### 3.3 一个必须写清的口径差异（本工具实测发现）

第五轮 `scripts/round5_score.py` 的“严格联合通过”**没有把 `strict_json_ok` 计入**
（structure = claim 正确 + citations 恰好一套充分集且已读 + reason 非空）。
为与已发布的 `scores.json` 对照，回放复算沿用第五轮发布口径；页底附录另列任务书
“严格合法”口径参考值（不参与一致性断言）：

| 条件 | 发布口径 结构/联合 | 加入 strict_json_ok 后 结构/联合 | 严格 JSON 条数 |
|---|---|---|---|
| base | 41/35（/80） | **8/7**（/80） | 16/80 |
| candidate | 45/44（/80） | 45/44（/80） | 75/80 |

即：base 有 33 条结构通过来自“带 markdown/多余正文的回复”，第五轮发布分数受益于
该口径。此差异只报告、未修改任何 R5 文件，供 lead 复核第五轮结论时参考。

### 3.4 审计修复（task-6，2026-12-11 冻结前）

独立审计（task-4/snapshot3）发现的 P1/P2 已全部修复并由审计 probe 复跑确认；
下表为本工具自测 + audit probe 的前后对照（证据目录 `C:\deepseek\work\r6\tool\audit-rerun\`）：

| 项 | 问题 | 修复 | 复跑/单测结果 |
|---|---|---|---|
| P1-1 | B+ 复核用局部 steps 计数，复核可突破 10 回合；rec.steps/耗时/token 被旧值覆盖 | 所有生成只由宿主 `gen()` 的同一计数器递增；`steps_now()` 复核同样受 MAX_STEPS 硬上限；不再返回旧计数 | probe_bplus A：生成 **10** 次（旧 11）、max_step 10、`rec.steps=10`（旧 9）、latency 5.0/50 token 与事件一致；B：5 次生成 `rec.steps=5`（旧 4） |
| P1-2 | 无剩余回合保留初稿时 `strict_json_ok` 被硬置 True | 保留初稿时使用初稿真实 strict/problem（termination 仍 `submitted_review_skipped`） | C：`rec.strict_json_ok=false`、strict 联合不通过（旧为 true/通过） |
| P1-3 | `first_answer_legal` 只看 rec.reads，direct/fixed 恒 0 | 按模式取可见集：direct/fixed=全部登记材料，选读=visible/reads | probe_score：8 条旧 `[t,t,f,f,t,t,f,f]` → 现 **8 条全 true** |
| P1-4 | B+ 复核提示与 RUN-PLAN 冻结文本不一致 | **以代码文本为准，不改文本**（见下方全文+sha256；lead 对齐 RUN-PLAN） | `sha256=cdc6b1255c8488fde7479257a1554107d6ccafb7933a26136be13944e4193f24` |
| P2-a | `--timeout-s` 默认 900 覆盖 manifest 冻结超时 | 运行阶段缺省严格用 manifest['timeout_s']；init 阶段默认 900；dry-run 回显两者 | probe_misc 命中行已变为 `default=None`；dry-run 回显 `timeout_s`/`manifest_timeout_s` |
| P2-b | `--force` 只打印不重跑 | `--force` 按计划全部重跑；覆盖前旧 run 备份到 `runs/_overwritten/<时间戳>/` | 复现命令 `ran=2、backed_up=2` |
| P2-c | score 不校验 manifest 冻结 | 评分前调用 `run.verify_manifest`，不一致直接报错、不评分 | probe_score：篡改 manifest 从“可评分”变为 **拒绝**（frozen 不一致） |
| P2-d | frozen_sha256 未覆盖 mode_policy/record_order/fixed_read_ids | 用例冻结 `freeze_schema=2` 额外覆盖这三项+dataset/group；旧 manifest 按 schema=1 旧公式兼容 | 改动 mode_policy/record_order 会改变 frozen 哈希 |
| P2-e | dev 四条件配对按相邻顺序 B+→O2→O4 | 主配对改为 **B→B+、B→O2、B→O4**；其余非 B 相邻对单列 `paired_secondary` | probe_score pair 字段 `[B,B+],[B,O2],[B,O4]` |
| R6-25 | 复核期 backend_error/host_error/timeout 时残存 draft 仍可被 score 判结构/联合通过 | `score_run` 对 `termination ∈ {host_error, backend_error, timeout}` 一律 structure/joint=False（strict=False），原始终止原因保留；B+ 复核阶段后端异常计该题失败，不回退初稿 | B+ 单测 H：三种终止原因均 `structure/joint=False`；B+ review backend_error run 评分失败 |

**dry-run 计划数回归（不崩溃，均真跑）**：dev **64**（4 条件×16）、fixed **48**
（2 条件×24）、accept **112**（2 条件×56）；archive 2 份归档×select = **2/条件**。

**B+ 复核提示全文（代码 `prompts.REVIEW_USER`，冻结文本）**：

```
请复核你上一份答案。不得追加读取任何记录；只能使用已读到的记录和本轮题面。逐项检查：claim 是否为选项原文且有材料支持；citations 是否恰好覆盖结论所需的全部已读记录；reason 是否只陈述已读记录能支持的事实。若有不一致，输出修正后的最终 JSON；若确认无误，原样输出上一份 JSON。只输出一个 JSON 对象，不要输出其他内容。
```

`sha256(REVIEW_USER)=cdc6b1255c8488fde7479257a1554107d6ccafb7933a26136be13944e4193f24`
（manifest `protocol.review_user_sha256` 记录同值；RUN-PLAN 需按此对齐）。

**B+ 单测**：`py -3.13 C:\deepseek\work\r6\tool\test_bplus_fixes.py` → **29/29**
（A/B/C/D/E/F/G/H，覆盖 ≤10 回合、计数忠实、strict 继承、backend_error/timeout 分类、
timeout/force 静态断言、提示 sha）。

**正式开跑前的输入变更提示**：accept-author 于 2026-12-11 13:40 更新了
`new24-cases.jsonl`/`new24-keys.json`（现 sha256：
`574b8231…`/`a53f1097…`）；此前冻结的 accept manifest（含审计 batch-accept）
已与当前文件不符，正式 accept 批次必须在最新文件上重新 `--init-manifest` 冻结。

## 4. 实时运行（B / B+ / O2 / O4）

### 4.1 三批推荐命令（模式已按批次冻结；运行阶段严格用 manifest 冻结的 modes）

```bat
:: dev：16 道开发题 × 选读（B/B+/O2/O4 四条件先冻结；Ouro 产物可稍后到）
py -3.13 -m lab.loop_study.run --init-manifest ^
    --experiment out\loop-study\dev --cases val --conditions B,B+,O2,O4 ^
    --modes select --seed 20261231 ^
    --ouro-snapshot C:\deepseek\fwmap-loop-r6\models\Ouro-2.6B-1ed04250 ^
    --ouro-revision 1ed04250da1a9936042725d302e81c8fa2ab5abd ^
    --ouro-adapter C:\deepseek\fwmap-loop-r6\adapters\ouro-r6-lora ^
    --ouro-adapter-sha256 <训练完成后回填实际 SHA；未回填时留空，manifest 记 null>
:: 运行：--resume 只补缺失；O2/O4 在运行前才校验快照/适配器/环境，未就绪写 blocked
py -3.13 -m lab.loop_study.run --manifest out\loop-study\dev\manifest.json --condition B --resume
py -3.13 -m lab.loop_study.run --manifest out\loop-study\dev\manifest.json --condition B+ --resume
py -3.13 -m lab.loop_study.run --manifest out\loop-study\dev\manifest.json --condition O2 --resume
py -3.13 -m lab.loop_study.run --manifest out\loop-study\dev\manifest.json --condition all --dry-run
py -3.13 -m lab.loop_study.compare --experiment out\loop-study\dev

:: fixed：24 题固定证据 × 直给单轮（禁止新增读取），B 与一个循环候选
py -3.13 -m lab.loop_study.run --init-manifest ^
    --experiment out\loop-study\fixed --fixed --conditions B,O2 ^
    --modes-by-kind fixed=direct --seed 20261231
py -3.13 -m lab.loop_study.run --manifest out\loop-study\fixed\manifest.json --condition all --dry-run
py -3.13 -m lab.loop_study.run --manifest out\loop-study\fixed\manifest.json --condition B --resume
py -3.13 -m lab.loop_study.compare --experiment out\loop-study\fixed

:: accept：新24 选读 + 旧16 双模式（同一 manifest 内按种类分模式）
py -3.13 -m lab.loop_study.run --init-manifest ^
    --experiment out\loop-study\accept --cases old16 --new24 ^
    --conditions B,O2 --modes-by-kind new24=select --seed 20261231
py -3.13 -m lab.loop_study.run --manifest out\loop-study\accept\manifest.json --condition all --dry-run
py -3.13 -m lab.loop_study.run --manifest out\loop-study\accept\manifest.json --condition B --resume
py -3.13 -m lab.loop_study.compare --experiment out\loop-study\accept
```

> **模式规则（已修）**：init 阶段 `--modes` 缺省 `direct,select`；运行阶段**不给**
> `--modes` 时严格使用 manifest 冻结的 `modes`（不再回退 CLI 默认）。`--modes-by-kind`
> 在 init 时把 `new24=select` / `fixed=direct` 写进对应 case 的 mode policy。
> dry-run 会打印 `run_modes / manifest_modes / modes_by_dataset / pending_by_condition`。
> 实测：dev(select)=16/条件、fixed=24/条件、accept=56/条件（24 select + 16×2）。

### 4.2 条件与冻结

- 条件：`B`=Qwen+adapter-r5；`B+`=同权重、首份合法答案后用已读证据复核一次
  （复核提示为本轮新增并冻结在 `prompts.REVIEW_USER`，禁止追加读取；复核无效 → 失败；
  复核同样受 MAX_STEPS 硬上限，`rec.steps`/`llm_latency`/`total_new_tokens` 与事件逐一
  对账；无剩余回合保留初稿并注明，初稿非严格时 `strict_json_ok=false` 不伪造）；
  `O2/O4`=Ouro 同权重 depth=2/4。
- **Ouro “先冻结、运行前才校验”**：init-manifest 只把快照路径/revision/适配器路径/
  期望 SHA 写进 `manifest.models.ouro` 与 `conditions[].model_ref`；快照/适配器/环境
  暂缺**不会**让冻结失败。运行到 O2/O4 时才探测：未就绪 → `run-status.json` 的
  `blocked_conditions`（退出码 4），**不生成伪失败记录**；文件到齐后同一 manifest 直接
  `--resume` 即可，无需重新冻结。
- 加载时核对：快照 `config.json` sha、下载元数据 revision、适配器权重 sha（与期望值
  不一致 → `BackendUnavailable(stage=snapshot_identity/adapter)`，并写入 blocked）。
  `--ouro-adapter-sha256` 未回填时 manifest 记 null（不拿占位文本当期望）。
- manifest 冻结后任何改动都会在运行前被 `frozen_sha256`/用例 `frozen_sha256`/
  提示指纹校验拦截；`--allow-protocol-drift` 仅用于有记录的例外。
- 每次运行写 `runs/<resume_key>.json`（原子替换）、`pairs.csv`、`run-status.json`
  （含 blocked、逐条件显存峰值、`nvidia-smi` 结束采样、cache/depth 摘要）。
- **权重/模板摘要（manifest 冻结）**：init 时把 Qwen 基座 4 个权重分片的
  sha256（`models.qwen.weights.files[]` + `weights_sha256` + `combined_sha256`；
  正式清单必哈希，`--backend fake` 自测跳过 15GB 哈希并标 `hashed=false`）与
  Ouro 模板文件 `models.ouro.template_sha256`（`ouro_template.py`）写进 manifest；
  加载时 Qwen 逐个比对权重分片 SHA（`stage=weights_sha`）、Ouro 比对模板 SHA
  （`stage=template_identity`），不一致拒绝加载。示例见下方 `models` 段。
- **cache 隔离证据**：Qwen 与 Ouro 的 model 段都有
  `cache_policy`（单次 generate 内 KV cache、不传 past_key_values、跨回合/跨题不复用、
  换题 `reset_between_cases()`）；run 顶层写 `cache_policy / cache_reset_verified /
  cache_reset_before_case / cache_stats`；Ouro 额外每次 generate 前 reset 深度 hook 计数。
- **深度证据**：Ouro 每个事件写 `requested_depth / actual_depth / depth_stats`；
  `actual_depth = layer0_forward_calls / model_forwards`，并断言每前向层0调用次数==请求深度
  （`early_exit_threshold=1.0` 时严格成立）；不成立时 `actual_depth=null + note`，
  交 select_candidate 排除。run 顶层 `depth` 汇总 + model 段同名字段。
- 真实归档：无标准答案键，runner 保留 not-verified 身份并在载入模型前停止；
  产品路径判定仍由 `fwmap.special_review` 维护，本工具不伪造答案。

dev 正式冻结（`--backend auto`）的 `manifest.models` 摘要示例（实跑输出，
易读起见折叠了权重文件字节数）：

```json
"qwen": {
  "base": "C:\\deepseek\\tools\\models\\Qwen2.5-Coder-7B-Instruct",
  "base_config_sha256": "c0242402ad6a13b331ea320feea8c7e3776ffb7a4eff0757b9cd667e116d9a28",
  "weights": {
    "files": [
      {"file": "model-00001-of-00004.safetensors", "sha256": "0b6f0699…a8ef"},
      {"file": "model-00002-of-00004.safetensors", "sha256": "c3d46733…1a62"},
      {"file": "model-00003-of-00004.safetensors", "sha256": "9fe45dac…3446"},
      {"file": "model-00004-of-00004.safetensors", "sha256": "5aa6e5cb…17f2"}
    ],
    "weights_sha256": {"model-00001…": "0b6f0699…", "...": "..."},
    "combined_sha256": "2857c8acb12b73b37b291a7465f1ebfbae80f2bb99196188be9147dd1f325284",
    "hashed": true
  },
  "adapter_weight_sha256": "5ba5bb8e5c13148e4a5ce6023aad887244bce930cbd10bb5aabb5b8c50086aeb"
},
"ouro": {
  "snapshot": "C:\\deepseek\\fwmap-loop-r6\\models\\Ouro-2.6B-1ed04250",
  "revision": "1ed04250da1a9936042725d302e81c8fa2ab5abd",
  "adapter": "C:\\deepseek\\fwmap-loop-r6\\adapters\\ouro-r6-lora",
  "template": "C:\\deepseek\\work\\r6\\ouro\\ouro_template.py",
  "template_sha256": "7d1e68297b90ad9a89eb912ef7fe3b1aa9d5ec7a18a0b751f33214fc8c97b801",
  "adapter_weight_sha256_expected": null,
  "snapshot_exists": true,
  "adapter_exists": false
}
```

（15GB 权重哈希约 15s/次 `--init-manifest`；`--backend fake` 自测清单跳过并标
`hashed=false`。Qwen 加载时再哈希一次比对，失败 `stage=weights_sha`。）

### 4.3 真实归档双栏页（产品路径 vs Ouro lab）

```bat
:: --product-review / --ouro-run 均可重复（等价于显式 --archive-pair）；
:: 同一归档按 run_id 自动配对；--archive-keys 为 lead 提供的验收键
py -3.13 -m lab.loop_study.compare --archive-pair ^
    --product-review C:\deepseek\work\r6\archives\product-review-d615-obs-r5.json ^
    --product-review C:\deepseek\work\r6\archives\product-review-d615-chan-dir.json ^
    --product-review C:\deepseek\work\r6\archives\product-review-d615-host.json ^
    --archive-keys C:\deepseek\work\r6\archives\archive-keys.json ^
    --out out\loop-study\archives\compare.html

:: Ouro 侧 lab run 跑完后追加（可重复）：先按归档副本冻结并跑 O2
py -3.13 -m lab.loop_study.run --init-manifest ^
    --experiment out\loop-study\archives-lab --conditions O2 ^
    --archive C:\deepseek\fwmap-loop-r6\archive-copies\d615-obs-r5 ^
    --archive C:\deepseek\fwmap-loop-r6\archive-copies\d615-chan-dir ^
    --modes select --seed 20261231
py -3.13 -m lab.loop_study.run --manifest out\loop-study\archives-lab\manifest.json ^
    --condition O2 --resume
py -3.13 -m lab.loop_study.compare --archive-pair ^
    --product-review <product-review-*.json> ^
    --ouro-run out\loop-study\archives-lab\runs\*.json ^
    --archive-keys C:\deepseek\work\r6\archives\archive-keys.json ^
    --out out\loop-study\archives\compare.html
```

- 左栏：Qwen 产品路径复核记录（review_id / 读取 r1..r10 哪些 / claim / citations /
  reason / 耗时 / 峰值显存 / 归档摘要不变）；右栏：Ouro lab run（同字段 + 请求/实际深度、
  hook 结果、card）；点引用用 `special_review.locate_citation` 打开当前归档字段，
  原件变化 → “摘要不一致”，缺失 → “字段缺失”；
- `d615-host` 这类预模型失败记录显示 **“载入模型前停止：缺少观察来源”**，不产生 claim；
- `product-review-summary.json` 这类汇总文件会被自动跳过（不会当成第 N 份归档）；
- Ouro lab 记录未跑时右栏显示“无运行记录”，页面仍可生成；Ouro 跑完后把 `runs/*.json`
  加 `--ouro-run`（可重复）重跑同一条命令即可。

## 5. 评分口径（`score.py`）

- **historical（第五轮发布口径，回放用）**：结构通过 = claim 正确 + citations 恰好
  一套充分集且均已读 + reason 非空；联合通过 = 结构 + 理由盲评 2 分。
- **r6-strict（任务书第 6 页口径，实时实验默认）**：结构通过沿用原口径；严格联合通过
  额外要求最终回复严格合法（`strict_json_ok`）。未提交/超时/无效/未提交答案保留在分母。
- 指标：结构通过、严格联合通过（理由未评时 null）、读齐率（任一充分集 ⊆ 已读）、
  首答合法率、无依据断言（理由 0 分）、引用未读材料、改对/改错/均对/均错（配对）、
  整组通过、耗时中位/P95、峰值显存、终止原因、未跑 session 清单。
- 输出：`metrics.json`（汇总）、`score-detail.json`（逐 run，供对照页）。
- 理由分 CSV 两种格式：带 `condition,dataset,item_id,mode,final_score` 列，或
  R5 风格 `answer_id,final_score` + `_sealed/map.json`。

## 6. 对照页（`compare.py` / `replay.py` 共用渲染器）

- 单文件离线 HTML：样式与脚本内联，**无 CDN/外网依赖**；
- 双栏按题号对齐；筛选（数据集/模式/题号/错误类型/组）；
- 点击引用/材料 chip 打开证据弹层：材料正文、类型、来源、核对状态与评分键（历史回放页）；
- 真实归档证据：打开时用 `fwmap.special_review.locate_citation` + `archive_digest`
  重新核对；原件被改 → “摘要不一致（原件已变）”，文件缺失 → “字段缺失”，
  归档不可读 → “归档不可读”；离线题库 → “离线题库，无归档原件”；
- `--product-review/--ouro-run` 模式：同一真实归档的“Qwen 产品路径复核 vs Ouro lab
  运行”双栏回看（可重复传多个文件；详见 §4.3）；
- 页底分数表与已知限制。

### 6.1 深度与 cache 字段（选候选需要）

- run 记录 `events[].requested_depth/actual_depth/depth_stats`；`model.requested_depth/
  actual_depth/depth_verified/cache_policy/cache_stats/cache_reset_verified`；
  顶层 `depth`（requested_depths/actual_depths/consistent/all_verified）与
  `cache_policy/cache_reset_verified/cache_reset_before_case`；run-status 逐条件同字段。
- 不加载真实权重的深度/cache 单测：

```bat
py -3.13 C:\deepseek\work\r6\tool\test_ouro_depth.py
:: 30/30：depth=2/4 -> actual=2/4；旧公式反例；不一致置 null；
:: 快照/适配器期望 SHA 不符报 snapshot_identity/adapter；宿主写 events/model 字段
```

## 7. 自测（不依赖 GPU）

```bat
py -3.13 C:\deepseek\work\r6\tool\selftest_loop_study.py          :: 主自测 188/188
py -3.13 C:\deepseek\work\r6\tool\test_bplus_fixes.py             :: B+ 审计修复单测 29/29
py -3.13 C:\deepseek\work\r6\tool\test_ouro_depth.py              :: 深度/cache 单测 32/32
py -3.13 C:\deepseek\work\r6\tool\build_integration_report.py     :: 集成报告 39/39
```

自测脚本真跑：manifest 冻结 → Fake 后端跑 runs（含 B+ 复核路径与 resume 补缺失）→
score（先未评占位、再注入伪理由分）→ compare 页面断言；真实归档冻结与
“临时副本删掉一个来源文件 → 引用显示缺失、原归档摘要不变”；真实归档
manifest→runs→score→compare 全链路；**new24（真实交付文件）选读全链路 48 条、
fixed 直给全链路 48 条且 0 读取**；归档双栏页（真实产品复核 + Fake Ouro lab run，
含 d615-host 预模型停止）；Ouro 深度单测 30/30；Ouro 占位/dry-run/blocked；
最后真跑历史回放并断言 `replay-check.json` 11/11、0 不一致。结果写到
`C:\deepseek\work\r6\tool\selftest-work\run-<时间戳>\selftest.log` 与
`selftest-report.json`，最新摘要同时写 `C:\deepseek\work\r6\tool\selftest-report.json`。

最近一次真跑（2026-12-11）：**主自测 188/188 通过**（约 30s），B+ 审计修复单测
29/29，深度/cache 单测 32/32，集成报告 39/39；回放部分同时验证
`replay-check.json` 11/11、0 不一致。审计 probe（probe_bplus/probe_score/probe_misc）
在修复后复跑通过，前后对照见 `C:\deepseek\work\r6\tool\audit-rerun\audit-before-after.txt`。

## 8. 已知限制（保守实现，均未隐藏）

1. **历史记录粒度**：R5 只保存了初始 prompt 与每回合模型原文，没有保存分回合完整消息
   列表；选读材料正文按冻结题库补齐（来源处标注），初稿按“首个含 claim 的解析结果”
   提取（历史未单独保存初稿）。
2. **第五轮口径差异**：发布脚本未把 strict_json_ok 计入（见 §3.3）；回放复算以发布结果为
   准，另给出任务书口径参考值。未修改 R5 文件。
3. **单次生成内超时**：宿主在每回合生成前检查墙钟超时；若单次 `generate()` 本身卡死，
   只能依赖后端/进程级超时，无法在本进程内强杀（Windows 无线程中断）。已在 manifest
   记录 `timeout_s`，出现超时按失败计入分母。
4. **Ouro 产物/环境状态**：本机快照
   `C:\deepseek\fwmap-loop-r6\models\Ouro-2.6B-1ed04250` 已存在；**实测可用环境为
   `transformers 4.56.2 + tokenizers 0.22.2`（见 `reports/env-ouro.json`，模型卡 <4.56
   与代码矛盾，以实测为准）**；训练适配器
   `C:\deepseek\fwmap-loop-r6\adapters\ouro-r6-lora` 与 `BACKEND.md` 仍待
   ouro-runtime/训练交付。冻结 manifest 只记录路径/revision/期望 SHA，
   运行 O2/O4 时才校验；未就绪只写 `blocked_conditions`。`ouro_impl.py` 的加载/生成/
   深度计数已用 fake-model 单测验证（30/30），真实权重加载由 lead/ouro-runtime 首次真跑。
5. **新24 / 固定证据已交付并真跑**：`new24-cases.jsonl`+`new24-keys.json`
   （24 题、12 组、键独立保存）与 `fixed-evidence-cases.json`（24 题，只含 R5 candidate
   自身 select reads，read_budget=0）已接入并通过全链路；fixed 的键经 `key_ref` 指回
   R5 blind-key。加载接口仍保留 `CasesNotReady` 清晰报错。
7. **离线题库无原件 / 真实归档双栏右侧待跑**：blind-v5/old16 为合成归档，证据弹层不能
   回原件核对；真实归档双栏页左侧为 lead 已跑的产品复核记录，右侧 Ouro lab run 待
   lead 用本工具在归档 case + Ouro 后端跑出后追加 `--ouro-run`（页面已适配，缺右侧时
   显示“无运行记录”）。
11. **Qwen 真实加载路径未在本机执行**：本轮不跑 GPU 重推理（历史回放只读历史）；
    `backends/qwen.py` 与 R5 `load_model/generate` 同构并做了加载前身份校验 + cache
    隔离策略，但 4bit NF4 + adapter 的实机加载/生成由 lead 首次真跑验证；失败会带
    import/cuda/load_base/load_adapter/generate 阶段写入记录与 run-status。
12. **对照粒度**：lab 双栏 `compare.py --experiment` 需要 manifest 里至少两个条件；
    单条件实验请把两个条件都冻结进 manifest。真实归档双栏用
    `--product-review/--ouro-run`，不依赖 manifest 条件。
13. **深度口径**：`actual_depth` 只在“每模型前向 layer0 调用次数严格等于请求深度”
    （`early_exit_threshold=1.0`）时给出；不一致时置 null + `depth_not_verified`
    note，不瞎算。真实 Ouro 上的 hook 落点（`model.model.layers[0]`）需首次真跑确认；
    若找不到共享块，加载会以 `stage=hook` 失败而不是伪造深度。
14. **cache 证据**：`cache_reset_verified` 依据“不传 past_key_values、每次重建
    input_ids、跨回合不复用、换题 reset 计数”判定；真实 Qwen/Ouro 的分配器清空
    由 `reset_between_cases()` 计数证明，但无法从外部证明驱动层行为。
15. **集成报告**：`C:\deepseek\work\r6\tool\integration-report.json`（39/39）记录
    new24/old16/fixed/accept/dev/archive 的 init、冻结、dry-run（64/48/112/2）、评分键
    读取、真实归档双栏与审计 task-6 修复复跑结果；Fake 后端只用于打通流水线，
    不是模型效果证据。
16. **评分端冻结校验**：score 开始前会复核 manifest 与用例冻结哈希（P2-c），
    因此审计/临时夹具若改写 manifest 必须重算 `frozen_sha256` 后才能评分；
    旧实验 manifest（无 `freeze_schema`）按 schema=1 旧公式兼容，不会被误判。
17. **输入文件更新**：accept-author 2026-12-11 13:40 更新 new24 两文件后，
    旧 accept manifest 已失效；正式 accept 批次必须重新冻结（见 §3.4 末段）。
6. **理由分**：本工具不评理由；未注入时严格联合通过列显示 null（未评），不是 0 分。
7. **离线题库无原件**：blind-v5/old16 为合成归档，证据弹层不能回原件核对；
   真实归档回看由产品路径另做。
8. **样本小**：R5 每条件只跑一次（24 blind + 16 old16）；复算一致只说明“同口径可重放”，
   不构成统计显著性结论。
9. **显存峰值**：进程内 torch 峰值只覆盖本进程；换条件前会 `close()` 并 `empty_cache()`，
   结束用 `nvidia-smi` 采样交叉核对；若驱动/独占导致 nvidia-smi 失败会写 error 字段。
10. **Fake 后端**：只用于自测打通流水线，输出不构成任何模型效果证据。
11. **Qwen 真实加载路径未在本机执行**：本轮不跑 GPU 重推理（历史回放只读历史）；
    `backends/qwen.py` 与 R5 `load_model/generate` 同构并做了加载前身份校验 + cache
    隔离策略，但 4bit NF4 + adapter 的实机加载/生成由 lead 首次真跑验证；失败会带
    import/cuda/load_base/load_adapter/generate 阶段写入记录与 run-status。
12. **对照粒度**：lab 双栏 `compare.py --experiment` 需要 manifest 里至少两个条件；
    单条件实验请把两个条件都冻结进 manifest。真实归档双栏用
    `--product-review/--ouro-run`，不依赖 manifest 条件。
13. **深度口径**：`actual_depth` 只在“每模型前向 layer0 调用次数严格等于请求深度”
    （`early_exit_threshold=1.0`）时给出；不一致时置 null + `depth_not_verified`
    note，不瞎算。真实 Ouro 上的 hook 落点（`model.model.layers[0]`）需首次真跑确认；
    若找不到共享块，加载会以 `stage=hook` 失败而不是伪造深度。
14. **cache 证据**：`cache_reset_verified` 依据“不传 past_key_values、每次重建
    input_ids、跨回合不复用、换题 reset 计数”判定；真实分配器清空由
    `reset_between_cases()` 计数证明，但无法从外部证明驱动层行为。
15. **集成报告**：`C:\deepseek\work\r6\tool\integration-report.json`（39/39）记录
    new24/old16/fixed/accept/dev/archive 的 init、冻结、dry-run（64/48/112/2）、评分键
    读取、真实归档双栏与审计 task-6 修复复跑结果；Fake 后端只用于打通流水线，
    不是模型效果证据。
16. **评分端冻结校验**：score 开始前会复核 manifest 与用例冻结哈希（P2-c），
    因此审计/临时夹具若改写 manifest 必须重算 `frozen_sha256` 后才能评分；
    旧实验 manifest（无 `freeze_schema`）按 schema=1 旧公式兼容，不会被误判。
17. **输入文件更新**：accept-author 2026-12-11 13:40 更新 new24 两文件后，
    旧 accept manifest 已失效；正式 accept 批次必须重新冻结（见 §3.4 末段）。

## 9. 文件

```lab/loop_study/
├── __init__.py       通用 IO/哈希/原子写/分位数/路径常量
├── prompts.py        逐字加载 R5 round5_prompts.py + 冻结 B+ 复核提示 + 协议漂移断言
├── cases.py          离线题库 / 真实归档冻结 / 新24 / 固定证据（统一 case + key）
├── run.py            宿主：manifest 冻结、条件 B/B+/O2/O4、恢复键、原子写、pairs.csv、
│                     显存、cache 隔离字段、逐事件深度字段
├── score.py          独立评分：historical / r6-strict，metrics.json + score-detail.json
├── compare.py        离线双栏对照页渲染器（lab 实验 + --product-review/--ouro-run
│                     真实归档双栏）+ 真实归档证据复核
├── replay.py         R5 历史回放 + 复算一致性断言 → out/loop-study/replay-r5/
├── README.md         本文件
└── backends/
    ├── __init__.py   后端工厂 / 探测 / nvidia-smi 采样
    ├── base.py       统一接口 + 确定性 Fake 后端
    ├── qwen.py       Qwen 7B + adapter-r5（4bit NF4 + fp16，身份校验 + cache 隔离）
    ├── ouro.py       Ouro 条件探测/包装（产物路径/revision/期望 SHA，运行前才校验）
    └── ouro_impl.py  Ouro 集成层（trust_remote_code、冻结模板、depth 2/4、
                      layer0_calls/model_forwards 深度计数、可选 LoRA）

out/loop-study/replay-r5/
├── compare.html      历史回放对照页（离线单文件）
├── replay-check.json 复算一致性断言（逐项 + 不一致明细）
└── replay.log        运行日志

C:\deepseek\work\r6\tool\
├── selftest_loop_study.py        主自测（188/188，含审计修复/new24/fixed/归档双栏/回放）
├── test_bplus_fixes.py           B+ 审计修复单测（29/29，不加载权重）
├── test_ouro_depth.py            深度/cache 单测（32/32，不加载真实权重）
├── build_integration_report.py   集成报告生成（39/39）
├── integration-report.json       实现 init/冻结/dry-run/评分键读取/归档双栏/审计修复
├── bplus-test-report.json        B+ 修复单测报告（含 REVIEW_USER 全文+sha）
├── ouro-depth-test-report.json   深度/cache 单测报告
├── audit-rerun/                  audit probe 复跑输出与 before/after 对照
└── selftest-report.json          最近一次主自测报告
```

## 10. 第七至十轮离线归档复核（R7–R10）

R7–R10 共用一套“冻结清单 → 批量推理 → 匿名理由评阅 → 离线复算”流程，目录为
`C:\deepseek\fwmap-qwen-r<轮次>`，公开结果在 `experiments/archive-review/`。

| 轮次 | 训练起点 | 新题 | 旧题 | 每条件运行数 |
|---|---|---|---:|---:|
| R7/R8/R9 | 第五轮适配器 | 24 选读 | 16 直给 + 16 选读 | 56 |
| R10 | 第九轮适配器 | 48 选读 | 16 直给 + 16 选读 | 80 |

本机命令（在仓库根目录执行；`prepare/train/evaluate` 需要本机模型与 CUDA）：

```powershell
.\lab\loop_study\r7.ps1 -Round R10 -Action prepare
python -m unittest discover -s tests -p test_loop_study_r10.py
.\lab\loop_study\r7.ps1 -Round R10 -Action train
.\lab\loop_study\r7.ps1 -Round R10 -Action evaluate
.\lab\loop_study\r7.ps1 -Round R10 -Action blind
# 人工/AI 评阅后保存 evaluation\ratings.json，再继续：
.\lab\loop_study\r7.ps1 -Round R10 -Action publish
python -m lab.loop_study.export_review r10
python experiments/archive-review/verify.py r10
.\lab\loop_study\r7.ps1 -Round R10 -Action view
```

失败与恢复约定：

- `prepare` 见到 `freeze.json` 即拒绝覆盖；训练见到 `train-result.json` 即拒绝覆盖候选。
- 训练、评测在每个安全步/批后检查工作目录 `STOP` 文件；删除该文件后重跑同一命令即可续跑。
- 训练断点 `last.pt` 记录冻结摘要、优化器、已完成步数与随机状态；冻结摘要不符时拒绝恢复。
- 评测按“每批 4 题”原子写入；一批只写了一半时保留原文件并报错，按相同顺序整批重建。
- 同题两个条件的提示摘要不一致、条件权重摘要重复、评分包摘要不符时，流程直接报错并拒绝混用。


## 11. 第十二轮：归档选读与证据不足处理（R12）

R12 固定 R9，三条件对照：A 普通选读、B 清单辅助、C 清单加复核。目录带主体/批次
元数据，正文按 ID 单条返回；B 额外获得核对清单与缺口提示；C 复用 B 首答，经统一
字段检查后至多修订一次。实现入口：

```powershell
.\lab\loop_study\r12.ps1 -Action prepare
python -m unittest discover -s tests -p test_loop_study_r12.py
.\lab\loop_study\r12.ps1 -Action freeze
.\lab\loop_study\r12.ps1 -Action run
.\lab\loop_study\r12.ps1 -Action blind
# 保存 evaluation\ratings.json 后：
.\lab\loop_study\r12.ps1 -Action publish
python experiments/archive-review/r12/verify.py
.\lab\loop_study\r12.ps1 -Action view
```

- `run` 只补齐缺失批次；`STOP` 在批次边界暂停；`rebuild` 不调用模型，缺批次时拒绝。
- `revise` 仅在触发规则修复后重放 C 阶段（不新增 A/B 初始会话），结果标为开发诊断。
- 冻结清单登记权重、基座分片、分词器、公开输入、正文、答案键、A/B 提示模板、
  修订提示、生成器、读取器、检查器、运行与评分代码的 SHA-256。
- 独立复算：`experiments/archive-review/r12/verify.py`，标准库，核对 144 行、
  96 次初始会话、24 组配对、C 的 B 来源、全部分母、四格与八项门槛、页面链接。
