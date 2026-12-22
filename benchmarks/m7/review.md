# M7 性能与等价性审查

本轮针对两种原来要逐对扫描的长链，调整了候选索引的选择，同时减少了解析和追踪中的临时对象。对照版本固定为 [M6 的 d73a0ac](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/d73a0acc2625b15c606409efc77947e7b31ac8d5)。[初审记录](README.md)和首次数据原样保留，下面的数据来自本轮重新测量。

**本轮补充**　[跨厂商复核](#跨厂商复核与修复)记录 `4fc09b0` 之后的裁决和输入变化，[三版本复测](#三版本复测)记录 JS、Native 库内和 Native CLI 的数据。下文旧表的“当前”均指各轮当时的版本。历史样本的 1,528 份 CLI 报告逐字节一致，新增用例中有意改变的行为另列。[#7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7) 继续开放。

## 更快的是哪些规则

Windows，Ryzen 9 8945HX，MoonBit `0.1.20261126`，Node.js `26.13.0`，JS 发布构建。下表按 **M6 → 当前版本** 列出毫秒数。每组先解析一次，预热后计时三次取中位数。计时范围是 `analyze_table_rules_with_budget` 和返回统计值，排除解析、文件读写、拓扑、报告生成和前端。万条用例直接调用库，不经过工作台的输入行数限制。

| INPUT 链中的 TCP 规则 | 1,000 条 | 5,000 条 | 10,000 条 |
|---|---:|---:|---:|
| 目的端口各异 | 2.782 → 3.276 | 13.991 → 14.380 | 36.164 → 30.027 |
| 源 /0，目的 /32 各异 | 2.344 → 2.270 | 13.305 → 11.646 | 27.803 → 24.999 |
| 源 IPv6 /128 各异 | 3.991 → 3.416 | 18.408 → 16.010 | 44.067 → 36.035 |
| 源端口互斥，全放行 | 15.545 → 2.187 | 339.889 → 14.045 | 1372.995 → 29.954 |
| 固定源 /24，目的 /32 各异 | 24.040 → 1.731 | 575.405 → 9.822 | 2402.629 → 19.552 |
| 源端口互斥，放行和丢弃交替 | 37.906 → 2.085 | 1039.064 → 13.785 | 4054.375 → 29.250 |
| 源 /32 各异，宽源端口交替 | 2.413 → 1.754 | 10.696 → 8.485 | 25.382 → 18.961 |

两组源端口互斥的规则都去 443，`--sport` 从 `1000:1001` 起每条加 2。万条全放行组耗时约为原来的 1/46，放行和丢弃交替组约为 1/139。固定源 `192.0.2.0/24`、目的地址各异的组约为 1/123。其余对照组原本就没有候选访问。例如只有目的端口变化的 1,000 条规则，本轮中位数从 2.782 毫秒升至 3.276 毫秒。短时间测量波动较大，不能把上述三组的收益推广到所有规则。

| 10,000 条规则 | 遮蔽候选访问 | 完整覆盖比较 | 相反动作重叠比较 |
|---|---:|---:|---:|
| 源端口互斥，全放行 | 49,995,000 → 0 | 0 → 0 | 0 → 0 |
| 固定源 /24，目的 /32 各异 | 49,995,000 → 0 | 49,995,000 → 0 | 0 → 0 |
| 源端口互斥，放行和丢弃交替 | 49,995,000 → 0 | 0 → 0 | 25,000,000 → 0 |

所有 21 组输入都由精确、互斥、会终止当前链的规则组成，两版诊断数都为零，流分析步数都是规则数的 16 倍。真正有冲突、遮蔽和冗余的用例单独验证，见下文。

## 多存了多少节点

每格为**端口树节点 / IP 前缀树节点**，没有箭头表示前后相同。[计数代码](probe.mbt)在计时外按实际选中的维度重建一次遮蔽索引，求和涵盖所有已占用端口桶的源和目的双栈 Trie。这里没有计入另外两套按动作分开的重叠索引、规则载荷和临时数组。

| 分布 | 1,000 条 | 5,000 条 | 10,000 条 |
|---|---:|---:|---:|
| 目的端口各异 | 2,010 / 1,000 | 10,011 / 5,000 | 20,011 / 10,000 |
| 源 /0，目的 /32 各异 | 17 / 1,999 | 17 / 9,999 | 17 / 19,999 |
| 源 IPv6 /128 各异 | 17 / 1,999 | 17 / 9,999 | 17 / 19,999 |
| 源端口互斥，全放行 | 17 / 1 → 2,012 / 1,000 | 17 / 1 → 10,011 / 5,000 | 17 / 1 → 20,015 / 10,000 |
| 固定源 /24，目的 /32 各异 | 17 / 1 → 17 / 1,999 | 17 / 1 → 17 / 9,999 | 17 / 1 → 17 / 19,999 |
| 源端口互斥，放行和丢弃交替 | 17 / 1 → 2,012 / 1,000 | 17 / 1 → 10,011 / 5,000 | 17 / 1 → 20,015 / 10,000 |
| 源 /32 各异，宽源端口交替 | 17 / 1,999 | 17 / 9,999 | 17 / 19,999 |

**复审发现并修正的一次退化。** 最后一组让源地址各不相同，源端口交替取 `1:32766` 和 `32769:65534`。初版会把每个区间拆成 28 段，万条时长出 559,944 个 IP 节点，遮蔽候选访问仍为零。现在只在原 IP 索引把相邻两条规则分到同一地址条件时，才把源端口互斥计入切换依据。脚本同时检查这组的节点数和候选数。

### 万条时的进程峰值内存

每个分布启动三个独立 Node 进程，各自生成输入、解析并分析一次。取 `process.resourceUsage().maxRSS` 的中位数，从 KiB 换算成 MiB。没有预热，也没有额外重建计数索引。数字包括运行时和输入文本，受垃圾回收时机影响，不能据此推算单个节点大小或其他后端的分配量。

| 分布 | M6（MiB） | 当前（MiB） |
|---|---:|---:|
| 目的端口各异 | 145.2 | 144.7 |
| 源 /0，目的 /32 各异 | 150.1 | 148.9 |
| 源 IPv6 /128 各异 | 152.2 | 147.3 |
| 源端口互斥，全放行 | 194.6 | 147.0 |
| 固定源 /24，目的 /32 各异 | 192.0 | 149.8 |
| 源端口互斥，放行和丢弃交替 | 196.1 | 147.9 |
| 源 /32 各异，宽源端口交替 | 152.4 | 150.8 |

## 解析和追踪

[解析器](../../parser.mbt)直接读取词法结果的行切片，跳过行首计数器也只移动切片起点。下表轮换三种命令的次序，预热两轮后取七轮中位数，单位为毫秒。连续 `-I INPUT 1` 仍要移动已有规则，大规模头插仍有平方级开销。

| 解析命令 | 1,000 条 | 5,000 条 | 10,000 条 |
|---|---:|---:|---:|
| `-A INPUT` | 1.331 → 1.274 | 10.002 → 9.486 | 21.205 → 20.575 |
| `-I INPUT 1` | 3.189 → 2.233 | 34.548 → 32.461 | 114.381 → 109.858 |
| `[42:4200] -A INPUT` | 1.803 → 1.849 | 13.991 → 11.153 | 31.179 → 25.470 |

[追踪器](../../trace.mbt)直接对地址区间端点做比较。确定不匹配的字段可以提前结束本条判断。遇到无法确定的字段时，仍需检查其余字段能否排除整条规则。完整经过一万条再走到默认策略需要 10,001 步，[脚本](trace.mjs)对最终动作和总步数都有断言。

| 单包追踪（毫秒） | 1,000 条 | 5,000 条 | 10,000 条 |
|---|---:|---:|---:|
| 源地址不匹配 | 0.0725 → 0.0276 | 0.3935 → 0.1653 | 0.6285 → 0.3423 |
| 目的端口不匹配 | 0.0503 → 0.0370 | 0.2599 → 0.2479 | 0.5239 → 0.4071 |
| 连续 LOG | 0.0667 → 0.0527 | 0.3445 → 0.3593 | 0.7104 → 0.5949 |

同一份已解析策略连续追踪，每轮查询次数为 50,000 除以规则数。先预热四轮，再取七轮的单包平均耗时中位数。

## 怎么防止漏报和顺序变化

- [分析器](../../analyzer.mbt)给短于 64 条的链保留原索引。长链逐维判断。非通配目的端口集合相同，并且超过半数规则与前一条落在相同的原 IP 分组、源端口互斥，才改用源端口。非通配源地址范围相同，并且超过半数规则源地址受限、目的地址与上一条互斥，才优先按目的地址建树。两项可以同时生效。顺序影响是否切换，不能决定实际匹配结果。
- 同一索引的插入和查询始终使用同一个端口维度。覆盖查询用首端口找候选，再检查完整集合。相交查询遍历所有区间并去重。目的地址为全网的规则保留在源地址树，查询仍检查两边及非 CIDR 回退路径。遮蔽关系取最早的**执行下标**，相反动作冲突仍按执行顺序排列。
- [白盒回归](../../m7_index_wbtest.mbt)覆盖切换门槛、乱序输入、宽区间、离散端口、非 CIDR 和头插优先级。[边界回归](../../m7_boundary_wbtest.mbt)覆盖 IPv6 的 /63、/64、/65 分叉，低 64 位进借位、全 F 端点及纯十六进制映射地址。[CLI 边界检查](check_boundaries.py)也保留了重复 `-s` 的已知行为，首个被覆盖的映射地址没有静态提示，追踪在不确定处停止。
- [完整输出对照](check_equivalence.py)在同一套 Wasm 发布工具链下分别构建 M6 和当前版本。标准输出按字节比较，标准错误必须为空，退出码须符合预期。默认 142 份，扩展后共 1,528 份，其中 JSON 1,496 份、文本和 SARIF 各 16 份。包括 `FW003` 达到 4,096 对时的首个省略冲突、后续诊断、解析错误和 `FW008` 的预算提示。
- [M5 的 Python 实现](../../scripts/crosscheck.py)在 Wasm、Native 两端分别通过默认 8 份策略、52 条路径和扩展 160 份策略、1,386 条路径，覆盖 `FW001`–`FW008`。这些短链触发不了切换，因此另加[长链验证](check_dense.py)。两端各通过 12 份策略、108 条路径，组合了双栈、三种切换方式和 64 / 256 两个规模。按策略计，Python 模型对 `FW001`、`FW002`、`FW003` 各给出 156 条预期诊断。不同测试集有交集，不把计数相加当覆盖率。
- 调试版与发布版均通过，Wasm 190 项、Wasm GC 178 项、JS 183 项、Native 185 项。Native 在 WSL Ubuntu 24.04 的独立工作副本运行，使用 MoonBit `0.1.20261207` 和 Zig `0.14.1`。C 编译器对 MoonBit 标准库的 `async/fs` 和 `async/stdio` 各提示一处未使用表达式。项目的 MoonBit 严格检查通过，生成的公开接口没有变化。
- 浏览器桥与 Wasm CLI 的 28 份报告一致，覆盖 14 种诊断码。7 个图布局测试、10 个离线 Chromium 场景及子路径部署检查也已通过。

## 仍然可能慢的情况

这套选择条件只估算相邻规则能分开多少。混合端口、频繁变换前缀、重复交错的宽区间仍可能产生大量候选，最坏情况仍可能是平方级。流分析预算耗尽时，有一种 `FW008` 提示会公开候选和比较计数。若该表切换过索引且确实要输出这条提示，就禁用切换并按旧索引重算一次，以保留原文。此分支可能比旧版更慢。

本轮测量支持上面列出的输入分布。真实混合规则库的耗时分布和逐项分配剖析仍待验证。

## 复现

在仓库根目录运行。需要 Python 3.10+、Git、本地可读取的基线提交、MoonBit 和 Node.js 18+。跑 Native 还需要 C 工具链。Windows 可将 `python3` 换成 `py -3`。

```sh
moon check --target all --deny-warn
moon test --target all
moon test --target all --release
python3 benchmarks/m7/check_boundaries.py
python3 benchmarks/m7/check_equivalence.py --extended
python3 benchmarks/m7/check_dense.py
python3 benchmarks/m7/check_dense.py --target native
python3 scripts/crosscheck.py --release --seed 1234567 --cases 80 --packets 6
python3 scripts/crosscheck.py --target native --release --seed 1234567 --cases 80 --packets 6
python3 benchmarks/m7/preflight.py
python3 benchmarks/m7/preflight.py --current
python3 benchmarks/m7/preflight.py --memory-only
python3 benchmarks/m7/preflight.py --current --memory-only
```

[复测入口](preflight.py)将两版分别构建到临时目录，测量结果写入 `_build/m7-run/` 和其中的 `current/`。加 `--trace-only` 可只测追踪。本轮归档如下。

| 版本 | 分析和节点 | 进程峰值 | 解析 | 追踪 |
|---|---|---|---|---|
| M6 | [原始数据](measurements/before/results.jsonl) | [原始数据](measurements/before/memory.jsonl) | [原始数据](measurements/before/parse.jsonl) | [原始数据](measurements/before/trace.jsonl) |
| 当前 | [原始数据](measurements/after/results.jsonl) | [原始数据](measurements/after/memory.jsonl) | [原始数据](measurements/after/parse.jsonl) | [原始数据](measurements/after/trace.jsonl) |

## 退化基准与 Wasm CLI 补充（2026-12-21）

使用 [degradation.py](degradation.py) 和 [degradation.mjs](degradation.mjs) 复测 `d73a0ac` 与当前工作树，覆盖混合端口、宽区间、前缀交替、4,096 对上限及 `adaptive=false` 预算回退重算。以下分别列出 **JS 库内分析**（同 `measure()` 口径，排除解析与报告生成）和 **Wasm CLI 端到端挂钟时间**（含 `moonrun` 启动、stdin 读取、解析、拓扑、分析与 JSON 序列化），切勿混淆。本机未在默认 WSL PATH 中找到 `moon`/`zig`，本次未补测 Native 耗时。

### JS 库内分析（`d73a0ac` → 当前，毫秒）

| 分布 | 规模 | M6 → 当前 | 节点（端口 / IP） | 候选访问 / 覆盖 / 重叠 | 诊断数 / 步数 |
|---|---:|---:|---:|---:|---:|
| `mixed-dport-sport` | 1,000 | 6.223 → 6.004 | 1,524 / 501 | 124,750 / 0 / 0 | 0 / 16,000 |
| `mixed-dport-sport` | 5,000 | 113.157 → 115.182 | 7,525 / 2,501 | 3,123,750 / 0 / 0 | 0 / 80,000 |
| `wide-sport-same-dst` | 1,000 | 1.458 → 1.472 | 17 / 1 → 115 / 56 | 1,997→998 / 998 / 0 | 998 / 8,016 |
| `wide-sport-same-dst` | 5,000 | 4.797 → 5.038 | 17 / 1 → 115 / 56 | 9,997→4,998 / 4,998 / 0 | 4,998 / 40,016 |
| `alternating-prefix-dst` | 1,000 | 12.088 → 12.844 | 17 / 3 | 249,500 / 249,500 / 0 | 0 / 16,000 |
| `alternating-prefix-dst` | 5,000 | 299.924 → 315.836 | 17 / 3 | 6,247,500 / 6,247,500 / 0 | 0 / 80,000 |
| `wide-overlap-cap` | 200 | 2.477 → 2.222 | 17 / 1 | 19,900 / 0 / 4,097 | 4,097 / 3,200 |
| `wide-overlap-cap` | 500 | 4.791 → 4.692 | 17 / 1 | 124,750 / 0 / 4,097 | 4,097 / 8,000 |
| `budget-replay`（预算 151） | 1,000 | 33.837 → 34.898 | 不适用（含非终结跳转） | 499,500 / 0 / 250,001 | 3 / 151 |
| `budget-replay`（预算 151） | 5,000 | 910.696 → 959.517 | 不适用（含非终结跳转） | 12,497,500 / 0 / 6,250,001 | 3 / 151 |

全部 10 组报告 SHA-256 逐字节一致。`wide-sport-same-dst` 在固定 `src /24`、固定 `dst /32`、宽源端口 `1:32766` / `32769:65534` 交替时触发了源端口切换，节点由 `17 / 1` 增至 `115 / 56`；`alternating-prefix-dst` 保持原索引并暴露了剩余平方级扫描；`budget-replay` 在 5,000 条规模下因回退重算多出约 49 ms（约 +5.4%）。原始数据见 [js-before.jsonl](measurements/degradation/js-before.jsonl) 和 [js-current.jsonl](measurements/degradation/js-current.jsonl)。

### Wasm CLI 端到端挂钟时间（5,000 条，`d73a0ac` → 当前，毫秒）

| 分布 | M6（ms） | 当前（ms） | stdout SHA-256 前 16 位 |
|---|---:|---:|---|
| `fixed-src` | 635.5 | 136.4 | `58fd5505026ca353` |
| `sport-mix` | 1,149.8 | 126.9 | `58fd5505026ca353` |
| `mixed-dport-sport` | 189.5 | 168.2 | `58fd5505026ca353` |
| `wide-sport-same-dst` | 185.8 | 170.1 | `ac02ddf05cb0cb09` |

原始数据见 [wasm-cli.jsonl](measurements/degradation/wasm-cli.jsonl)。复跑命令：`python3 benchmarks/m7/degradation.py`。

## 独立上下文红队边界审查（2026-12-21）

本轮使用干净上下文的只读 `research` 子代理（**同一模型家族 Gemini Helium，非跨厂商不同模型**）对 `candidate_axes.mbt`、`candidate_index.mbt`、`candidate_query.mbt`、`rule_conflicts.mbt`、`trie.mbt`、`match_space.mbt`、`ipv4.mbt`、`ipv6.mbt`、`flow_*.mbt`、`entry_audit.mbt`、`trace.mbt` 与 `analyzer.mbt` 做了边界审查。

- **未发现剪枝漏报或整数回绕缺陷**：`PortCandidateIndex`、`IpRuleTrie`（含 IPv6 `/63`、`/64`、`/65` 边界）、`OverlapRuleIndex`、`PortSet::contains`、`-I INPUT 1` 顺序与 `4,096` 对截断、`scaled_budget`、`saturating_add_counter`、`reaches_broad_internet` 及 `adaptive=false` 至多一次重算均未发现漏报或回绕问题。
- **已验证并修复的 5 项遗留问题（回归测试见 [flow_bugfix_wbtest.mbt](../../flow_bugfix_wbtest.mbt) 和更新后的 [flow_wbtest.mbt](../../flow_wbtest.mbt)）**：
  1. **中危 · `flow_accept.mbt:105-113`（已修复）**：`merge_sub_accept_may` 改为仅在 `promote_explicit` 或被截断分支包含 `explicit_dst` 时置 `overflow_explicit`，否则置 `overflow_any`，不再在无显式目的端口时伪造具名敏感端口 `FW008`。
  2. **中危 · `flow_step.mbt:84-106`（已修复）**：`include_opaque_skip` 仅对非 `Jump` 规则累计跳过溢出并补齐 `matched.exact` 证据；`Jump` 路径的溢出与证据统一由 `merge_opaque_jump` 负责，消除空原因 `[]` 的误报。
  3. **低危 · `flow_accept.mbt`、`flow_calls.mbt`、`flow_step.mbt`、`entry_audit.mbt`（已修复）**：纯条件 `Jump`/`Goto` 合并子链 `possible` 分支、非 `Jump` 不透明降级及 `return_evidence` 均保留调用方/前序规则接口原因与最早来源行。
  4. **低危 · `entry_audit.mbt:190-206`（已修复）**：互补 `ACCEPT` 与默认 `ACCEPT` 将通道提升为确定 `FW007` 时同步从 `default_uncertain` 移除该通道，不再同通道重复输出 `FW008` 与 `FW007`。
  5. **低危（仅库内部）· `candidate_index.mbt:93-102`（已修复）**：`proto_bucket_tag` 仅将 `0..255` 映射到 `100 + n`，越界/负值 `Other(n)` 归入桶 `5`，消除回绕与命名桶碰撞。
  - 修复后两条扩展对照仍各 **1,528/1,528** 字节一致；[check_flow.py](check_flow.py) 在 246 份策略 / 2,950 组预算上验证了全部相对 `v0.1.0` 的差异严格限于上述 Bug 3/4 改进（`staleDefaultDropped: 105`、`earlierRelatedLine: 53`、`addedReasons: 234`、`extraExpansion: 1`，0 未解释差异、0 空 `[]` 原因；历史逐字节模式保留为 `--strict`）。
- **已记录的性能退化陷阱（P1–P5）**：`adaptive=false` 全表重算悬崖（`budget-replay` 已实测）、宽区间/15 槽位 `multiport` 端口树复制（`wide-sport-same-dst` 已实测）、前置异构规则使选轴退回默认（`alternating-prefix-dst` 已实测）、窄到宽嵌套前缀 `covered_prefixes`、非 CIDR 线性回退及预算耗尽后上下文传播继续步进。

## 两轮 5 子代理红队审计与加固（2026-12-21）

在 `f7583ca`（Round 1）与 `d2262b1`（Round 2）上各并行拉起 5 个子代理（流分析、解析/词法、安全/CLI/桥/拓扑、动态 CLI 与随机差分、动态 Playwright 工作台）：

- **随机差分预言机**：Round 1（248 份策略 / 1,488 条追踪）与 Round 2（160 份策略 / 1,280 条追踪，`seed=20261222`，覆盖 `NFQUEUE`/`QUEUE`/`SYNPROXY`、`-i +`/`-o +`、`multiport`、取反、深链、`limit`）累计 **408 份完整策略、2,768 条追踪，0 反例**。
- **Round 1 修复（`d2262b1`）**：拒绝缩写 `--jump`/`--goto`、已知长选项 `=` 拼写与粘连短选项；将 `NFQUEUE`/`QUEUE`/`SYNPROXY` 纳入双向保守建模；按元素区分 `append_accepted_boxes` 的 `overflow_explicit`/`overflow_any` 并补齐无条件溢出与非 `Jump` 跳过溢出原因；`entry_audit.mbt` 按通道维护 `default_evidence` 并在提升为 `FW007` 时同步清除；`merge_flow_reasons` 保留关键截断/目标原因；支持 `! -i +` / `-i +`；修复异常 `*table` 头及 `COMMIT` 后 EOF 词法错误归属；`FW004` 按 `(u_idx, v_idx)` 去重；扩展 `control.mbt` 不可见/格式化字符；补齐 `table`/`chain` 与 `unmodeled_flags`/`modules` 128 字符上限、I/O 错误控制符转义、`worker.js` 错误脱敏、重复 `*table` `.goto` 切换及 `"追踪失败"` 状态。
- **Round 2 修复**：
  - **解析与词法**：先于 `=` 分支拦截 `-j=`/`-g=`/`-s=`/`-d=`/`-p=`/`-i=`/`-o=`/`-m=`（`R2-01`）；扩展建模长选项 GNU 前缀及前缀 `=` 拦截（避开 `--mark`/`--mac-source`/`--match-set`/`--connlimit`/`--ctstatus`/`--statistic`/`--string`）；拦截 `-j"ACCEPT"` 粘连引号及空白 `-j`/`-g`/`-m` 参数；`lexer.mbt` 在 `*table`/`:CHAIN` 改用 `is_word_stop`（含 `\v`/`\f`），校验表名属于五张标准表，要求计数器前后有空白，妥善归属 `COMMIT extra` 与表间裸错误；将 `QUEUE` 纳入 `is_builtin_verdict_target`；`is_established_return_heuristic` 配对要求 `-m conntrack`/`--ctstate` 与 `-m state`/`--state`。
  - **流分析与入口审计**：`eval_named_chain_for_flow` 传递 `is_jump` 对齐 `-g NFQUEUE`（`FW005` / `MissingTarget`），纳入 `CLUSTERIP`；补齐 `merge_sub_accept_exact`、`merge_exact_return`（含 `GOTO`）、链尾、`split_branch`、`return_matched` 与 `narrow_context_by_rule` 的溢出原因/跨度；规则级 `FW007` 同步清除 `default_uncertain`/`default_evidence`；`max_flow_depth` 不再屏蔽 `region_truncated`；`entry_audit.mbt` 改用 `merge_flow_reasons` 保持省略标记置尾；`is_critical_flow_reason` 补齐 `"flow region limit ("` 与 `is_builtin_target_extension`；`-o +`/`! -o +` 与 `trace_interface_matches` 按 hook（`INPUT`/`FORWARD`/`OUTPUT`）语义对齐。
  - **DoS 放大、Unicode 与工作台**：`merge_flow_reasons` 增设 `max_flow_reason_chars = 2048` 并覆盖 `caller_conditions`/`combined_conds`/`unknown_conds`（`10×100×128` 标志 + 1,800 叶规则 JSON 由 `~234 MiB` 降至 `4.36 MB` / `0.50s`）；`topology.mbt` 增设 `max_cycle_reports = 256` 与 `max_cycle_path_chars = 1024`（`clique120_120ch` SARIF 由 `38.06 MB / 10.08s` 降至 `433.5 KB / 1.73s`）；`worker.js` 改用 UTF-8 字节上限并校验响应信封；CLI `evaluate` 补齐 `16 MiB` UTF-8 输出上限、`--in-iface`/`--out-iface` 128 字符及控制符/空白校验、`Invalid` 错误控制符转义；`control.mbt` 补齐 `U+00A0`、`Zs` 空白、盲文/韩文填充符、变体选择符、非字符及遗漏 `Cf`；`bridge.mbt` 对 `unmodeled_flags`/`modules` 复用 `check_name` 并拒绝 `]`，同时导出 `table.line` 修复空重复表 `.goto`；`GATED_FW008_RE` 收紧为 `([^\[\]]+)`；`app.js` 脱敏 `new Worker`/`postMessage` 异常、防御 `null` 消息、用显式 `isTrace` 区分 SARIF 导出失败、用 `lastState` 保留失败态、同索引 `selectTable` 跳过 `onchange`；`#graphNote` 移入 flex 流避免 320px 重叠。
- **验证摘要**：`moon check --target all --deny-warn` 通过；`moon test --target wasm,wasm-gc,js`（调试与发布版）均为 `256/256`、`244/244`、`249/249`；`check_equivalence.py`（`d73a0ac` 与 `v0.1.0`）各 `142/142` 一致；`check_flow.py` 246 策略 / 2,950 预算全部为已验证改进差量（`staleDefaultDropped: 116`、`staleReasonDropped: 20`、`earlierRelatedLine: 53`、`addedReasons: 229`、`extraExpansion: 1`）；变异测试 **`136/136` killed**（`70/70` + `56/56` + `10/10`）；`graph.test.cjs`、`check_web.py`、`test_web.cjs`、`check_examples.py --release`、`check_dense.py`、`check_boundaries.py`、`crosscheck.py` 全部通过；`pkg.generated.mbti` 与 `a91052c` 字节一致。
- **该轮延后说明**：`--dports`/`--sports`/`--ports` 无 `-m multiport` 报错、`dangling !` 跨度指向 `!`、`multiport` 禁连字符范围、`is_established_return_heuristic` 解析层限制及点分十进制 IPv4-mapped IPv6（如 `::ffff:192.0.2.1`）仍保持既有契约，后续按需单独排期。

## 跨厂商复核与修复

据维护者交接，Anthropic Claude Opus 与 Google Gemini Neon 均评审了 `4fc09b0e206584a680830ed00a8955b9d71e9995`。Opus 披露可能参与过早期修复，双方都看过部分历史结论。这里计作跨厂商反馈，独立性有限。两份原报告、Opus 实验工具和 Neon 新增计时明细未入库。以下用本轮源码核对、翻译结果和本地测试区分可复现结论与报告自述。

### 接口通配

`7ad8c75` 修正了 `-i +`、`-o +` 和取反。原来 `INPUT` 经 `-j C` 进入 `-A C -o + -p tcp --dport 22 -j ACCEPT`，未指定出接口时可能走到默认 `DROP`。现在该包在 C 中放行，来源为全网时有 `FW007`。反过来，`! -o +` 不匹配。先按独立依据改写预期，旧实现的 12 项定向测试有 8 项失败。

1. [iptables 1.8.7](https://www.netfilter.org/projects/iptables/files/iptables-1.8.7.tar.bz2) 的 `libxtables/xtables.c` 中，`xtables_parse_interface` 先清零掩码，末尾为 `+` 时再设置前 `vialen - 1` 字节。因此单独的 `+` 不比较任何字节。
2. Linux 6.8 的 [ip_tables.c](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/netfilter/ip_tables.c) 对缺失接口使用 `nulldevname`。[ifname_compare_aligned](https://github.com/torvalds/linux/blob/v6.8/include/linux/netfilter/x_tables.h#L403) 将异或结果与掩码按位与，零掩码得到相等，再由调用方处理取反。
3. WSL 的 `iptables-translate` 与 `ip6tables-translate` 1.8.10 对用户链的 `-i +`、`-o +` 均省去接口条件。取反译为 `iifname "INVAL/D"` 或 `oifname "INVAL/D"`，非空 `eth+` 译为 `"eth*"`。这是离线翻译结果。未向真实内核加载规则，也未测 legacy 或 nft 的实际数据包。

正向空前缀在 [链内遮蔽判断](../../policy.mbt)中也不构成限制。命名接口和非空前缀继续参与约束求交，缺少必要接口时停止追踪。逐一检查了子链求值器的入口依赖，旧的 `required_entry` 仅由 `-o +` 设置。移除该条件后，同一表可按目标、协议、端口及完整输入区域复用已完成、无环的结果，入口审计和来源仍分开。双入口、两级调用和两个端口的[缓存回归](../../flow_entry_audit_wbtest.mbt)从 6 次执行、4 次命中变为 4 次执行、5 次命中。另有[自定义链和 PREROUTING 回归](../../trace_entry_test.mbt)。

### 输入与证据

- `9036638` 接受 [10 个协议别名](../../match_space_test.mbt)，数字和名称统一到 `Other(n)`。旧版本的 `-p esp` 会报 `PARSE006`，现在与 `-p 50` 等价。仅 TCP/UDP 建模端口。`sctp`、`dccp`、`udplite` 带端口匹配仍报错，ESP 的 `--espspi` 等未建模条件仍未裁决。工作台同步增加协议选项。
- 同一提交按 [RFC 4291 第 2.2 节](https://www.rfc-editor.org/rfc/rfc4291#section-2.2) 接受 IPv6 末尾的严格点分 IPv4。`::ffff:192.0.2.1` 原报 `PARSE005`，现在与 `::ffff:c000:201` 等价。仍按 IPv6 匹配，映射提示保留。[解析](../../ipv6_test.mbt)及[前缀范围](../../trie_test.mbt)均有回归。
- `399d389` 修复[混合端口范围](../../entry_scope_wbtest.mbt)漏报。例如 `INPUT` 默认丢弃，`0.0.0.0/2` 放行 TCP 22，`64.0.0.0/2` 由未建模的 `limit` 条件放行且未指定端口。两组分别不足半空间，合并才达到阈值。原来没有提示，现在只给通用 `FW008`，保留来源和条件，不推断具体服务。每个入口、协议和端口分别计算，重叠来源只计一次，已单独充分的证据沿用原有提示。六组测试中旧实现失败四组，未复跑报告提到的原始 50 套样例。
- CLI 的前导零策略保留当前契约。工作台按文案折叠的调整留待稳定结构化诊断字段时处理，进一步拆分分析器也单独排期，避免将本轮行为变更与架构调整混在一起。

另用同一 Wasm 发布工具链直接构建 `4fc09b0` 和 `399d389`，检查以下新增输入。前两项的子链 C 都只有一条放行 TCP 22 的规则，入口为默认丢弃的 `INPUT`。表中的退出码体现了解析和追踪状态，单看退出码会漏掉前两项变化。

| 测试输入 | `4fc09b0` | `399d389` |
|---|---|---|
| `-j C`，子链 `-o +` | 0，默认 DROP，无提示 | 0，ACCEPT，FW007 |
| `-g C`，子链 `! -o +` | 0，ACCEPT，FW007 | 0，默认 DROP，无提示 |
| 规则源 `::ffff:192.0.2.0/120`，包源 `::ffff:c000:201` | 2，PARSE005，表不完整 | 0，ACCEPT，保留映射 FW008 |
| 规则 `-p esp`，包协议 50 | 2，PARSE006，表不完整 | 0，ACCEPT |
| 两个 /2 的混合端口样例，包源 `65.0.0.1` | 3，未裁决，无提示 | 3，未裁决，通用 FW008 |

## 三版本复测

在 Ryzen 9 8945HX 上，以同后端、同一工具链分别构建 M6 `d73a0ac`、发布版 `a91052c` 和本轮 `399d3896b2170026662e885ccf8b02222a26d0d3`。每组预热 3 轮，计时 9 轮，每轮轮换首个版本。下表为毫秒中位数。[复现步骤与输入定义](README.md#三版本退化复测)列出计时范围。复跑归档时两条命令的 `--current-ref` 都指定 `399d389`。

Neon 在交接中报告双轴和混合回退分别为 M6 的 2.27 和 1.55 倍，相对发布版约为 +2% 和 −35%。本轮用新构造的样本检验相同机制。缺少原始样本和逐轮数据，无法逐项复现报告比值，也不能将其归因于最近一次重构。

### JS 库内分析

Windows 11，MoonBit `0.1.20261126`，Node.js `26.13.0`。每版同一输入只解析一次。计时包含规则分析和统计返回，不含节点重建、报告生成或 I/O。[18 行原始记录](measurements/review/js-review.jsonl)附完整提交、输入与报告摘要、逐轮数据及各链索引。`mixed-replay` 的规则总数为 n + 15，其他组为 n。

| 分布 | n | M6 | v0.1.0 | `399d389` |
|---|---:|---:|---:|---:|
| `dual-axis-duplicate` | 1,000 | 1.148 | 1.253 | 1.058 |
| `dual-axis-duplicate` | 5,000 | 5.439 | 5.313 | 5.152 |
| `dual-axis-unique` | 1,000 | 17.829 | 6.482 | 6.186 |
| `dual-axis-unique` | 5,000 | 461.831 | 61.289 | 64.321 |
| `mixed-replay` | 1,000 | 19.122 | 27.312 | 27.071 |
| `mixed-replay` | 5,000 | 300.287 | 419.387 | 411.669 |

### Native 库内分析

WSL2 Ubuntu 24.04，MoonBit `0.1.20261207`，Zig `0.14.1`，Python `3.12.3`。每次使用新进程，计时只包围 `analyze_table_rules_with_budget`。[Native 原始记录](measurements/review/native.json)包含库内 30 行和 CLI 12 行。两次完整运行的报告摘要一致，表中采用消除临时包依赖警告后重跑的数据。与 JS 共用的 18 项分别核对了输入摘要、预算、步数及三种候选与比较计数，均一致。两个后端的运行环境和计时边界不同。

| 分布 | n | M6 | v0.1.0 | `399d389` |
|---|---:|---:|---:|---:|
| `fixed-src` | 5,000 | 315.077 | 17.486 | 16.544 |
| `sport-mix` | 5,000 | 815.125 | 21.110 | 20.604 |
| `mixed-dport-sport` | 5,000 | 56.387 | 52.008 | 48.011 |
| `wide-sport-same-dst` | 5,000 | 8.692 | 11.001 | 10.656 |
| `dual-axis-duplicate` | 1,000 | 2.070 | 1.991 | 2.072 |
| `dual-axis-duplicate` | 5,000 | 9.002 | 10.874 | 10.609 |
| `dual-axis-unique` | 1,000 | 10.157 | 16.864 | 17.450 |
| `dual-axis-unique` | 5,000 | 253.341 | 98.514 | 97.317 |
| `mixed-replay` | 1,000 | 7.880 | 9.895 | 10.040 |
| `mixed-replay` | 5,000 | 210.154 | 240.627 | 241.250 |

### Native CLI 端到端

同一 Native 环境，调用未加探针的 `analyze - --format json`，含启动、读取 stdin、解析、拓扑、分析、序列化和读取 stdout。只比较相同模式、相同输入的三版输出，三版逐字节相同。

| 分布 | n | M6 | v0.1.0 | `399d389` |
|---|---:|---:|---:|---:|
| `fixed-src` | 5,000 | 351.662 | 48.546 | 48.502 |
| `sport-mix` | 5,000 | 836.148 | 46.661 | 45.141 |
| `mixed-dport-sport` | 5,000 | 77.493 | 74.777 | 71.317 |
| `wide-sport-same-dst` | 5,000 | 74.642 | 76.317 | 77.968 |

### 怎样解释退化

- **重复规则与真实写入量。** 5,000 条双轴重复输入只有 2 条进入遮蔽索引，存储 56 份端口段引用。目的地址各异时全部 5,000 条进入，存储 140,000 份引用，IP 前缀树有 279,944 个节点。两组端口树都是 115 个节点。探针在计时外逐链重建遮蔽索引，不含两套相反裁决索引、载荷字节和临时对象，不能换算整表内存。
- **双轴存在规模和后端差异。** 唯一目的地址组在 1,000 条时 Native 从 M6 的 10.157 ms 增至 17.450 ms，5,000 条却从 253.341 ms 降至 97.317 ms。此时遮蔽候选访问由 12,497,500 降为 0。更改全局切换门槛前，还需要覆盖真实宽区间与不同重复率。此次保留选轴逻辑。
- **预算回退确有代价。** 混合组中只有 `OUTPUT` 切换轴，预算 151 耗尽时要保留 `FW008` 中的旧计数，回退会再次扫描未切换的用户链 B。n 为 5,000 时，JS 与 Native 分别为 M6 的 1.37、1.15 倍，相对发布版分别为 −1.84%、+0.26%。返回的 4,685,000 次候选访问只表示最后一轮，耗时包含两轮。先保留计数契约，后续可单独评估只重算切换链的计数，并核对跨链预算与诊断顺序。
- 这些是合成样本的中位数。两次运行会受系统负载和运行时分配影响，小幅差异不能定位到某次重构。

### 本轮本地回归

| 检查范围 | 结果 |
|---|---|
| 严格检查、接口与测试 | Windows 的 Wasm 285、Wasm GC 271、JS 278，WSL 的 Native 278，调试与发布版均通过。`moon check --target all --deny-warn` 通过，默认覆盖率 4258/4497。所有 `.mbti` 与 `4fc09b0` 一致，根包及两命令包也与发布版一致。Zig 编译标准库的 async/fs 和 async/stdio 有未使用表达式警告 |
| 历史与新增用例 | Wasm 扩展对照与 `d73a0ac`、`a91052c` 各 1,528 份报告逐字节一致。新增通配、点分 IPv6 与混合端口行为由[边界脚本](check_boundaries.py)单独验证，保留旧对照集 |
| 跨链与计数 | [check_flow.py](check_flow.py) 的 246 份策略、2,950 组预算与 `86319e1` 的诊断和计数一致。相对发布版的五类已知差异仍为 116、20、53、229、1，顺序同上文 Round 2 |
| 独立参考与场景 | Wasm、Native 均通过示例、52 条 Python 参考追踪、108 条长链追踪与 [M8a 验收样例](../../docs/m8a.md)。独立源码调用方和 JS 私有探针构建通过 |
| 工作台与变异 | 工作台与 Wasm 的 JSON、SARIF 共 34 份报告一致，图布局 7 项、离线 Chromium 及项目子路径通过。两套 MoonBit 变异 70/70、56/56，工作台变异 10/10，均无幸存或错误。发布版补测对照 205/205 |
