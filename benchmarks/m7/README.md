# Moon-Fwcheck M7 初审

这份记录保留了优化前的判断和原始测量。近期三版本复测见 [JS](#三版本退化复测) 和 [Native](#native-复测)。后续实现、前后对照和复现步骤见[本轮等价性审查](review.md)。

基线为 [d73a0ac](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/d73a0acc2625b15c606409efc77947e7b31ac8d5)，对照 [#7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7)。本次只测现有实现，未改变分析器和公开接口。三个独立审查任务分别检查了剪枝、双栈边界、解析与追踪。尚未开展优化前后等价验收或不同模型的交叉验收。

## 初步判断

建议优先处理**同一目的端口内源端口互斥**和**同一非全网源前缀下目的地址互斥**。双栈 Radix Trie 已接入顺序规则分析，纯十六进制 IPv4 映射地址也已有 `FW008`。在这两类输入里，大量互不相干的规则共用同一个 Trie 节点。即使最后没有任何诊断，也会付出遍历成千上万个候选的代价。

## 优化前基线

Windows，AMD Ryzen 9 8945HX，MoonBit `0.1.20261126`，Node.js `26.13.0`，JS 发布构建。单位为毫秒。每个规模先解析一次，预热后测三次取中位数。仅测 `analyze_table_rules_with_budget` 连同返回五项统计的开销，排除文件读取、解析、拓扑诊断、追踪、报告序列化、网页和进程启动。这里直接测试库，绕开了工作台的 2000 行上限。

| INPUT 规则分布 | 1,000 | 5,000 | 10,000 | 万条时遮蔽索引端口树 / IP Trie 节点 | 原始候选访问 | 完整覆盖比较 | 重叠比较 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 单独变化目的端口 | 3.15 | 13.32 | 33.78 | 20,011 / 10,000 | 0 | 0 | 0 |
| 源为 /0，目的 IPv4 /32 各异 | 2.58 | 13.28 | 27.93 | 17 / 19,999 | 0 | 0 | 0 |
| 源 IPv6 /128 各异 | 3.62 | 17.15 | 42.23 | 17 / 19,999 | 0 | 0 | 0 |
| 源端口互斥，全部 ACCEPT | 15.40 | 341.89 | 1,318.70 | 17 / 1 | 49,995,000 | 0 | 0 |
| 固定源 /24，目的 IPv4 /32 各异 | 23.40 | 590.71 | 2,380.76 | 17 / 1 | 49,995,000 | 49,995,000 | 0 |
| 源端口互斥，交替 ACCEPT / DROP | 41.55 | 1,120.47 | 4,118.74 | 17 / 1 | 49,995,000 | 0 | 25,000,000 |

所有数据集都由互斥、精确、能终止当前链的 TCP 规则组成，18 个组合均产生零条诊断。末三列取 10,000 条规模。源端口区间从 `1000:1001` 起，每次加 2。除单独变化目的端口组外，目的端口均为 443。计数来自原引擎。节点数在计时外用同一批规则单独重建遮蔽候选索引后递归求和，涵盖所有已占用端口桶的源、目的、双栈 Trie，不含另外两套正反动作重叠索引、载荷和临时数组。节点少不能推出总内存少。

## 优先级与证据

1. **高，源端口剪枝太晚。** [analyzer.mbt 第 5614 行](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/d73a0ac/analyzer.mbt#L5614-L5685) 先生成 `raw`，再按源端口包含关系过滤。全放行时完整比较为零，访问数仍为 `N(N−1)/2`。动作交替时 `FW003` 还要处理相反动作的候选，1 万条时有 2500 万次重叠比较。4096 对的输出上限限制的是确认的冲突，碰不到真实冲突时并不能限制比较量。应分别为包含查询和相交查询验证源端口区间筛选，覆盖全端口、宽范围和离散端口集。
2. **高，目的地址分桶依赖源是否为 /0。** [第 5343 行附近](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/d73a0ac/analyzer.mbt#L5338-L5384) 在源为任意且目的受限时走目的 Trie。只把源从 /0 换成同一个 /24，万条同端口规则从 27.93 毫秒升至 2380.76 毫秒。可先验证高密度源节点下的第二级目的索引。务必覆盖更宽前缀、非 CIDR 回退路径、双栈及跨桶去重。
3. **中，连续头插与词法临时对象。** [parser.mbt 第 1415 行](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/d73a0ac/parser.mbt#L1415-L1419) 的 `-I INPUT 1` 需要挪动已有规则。独立测试解析 1 万条相同规则，`-A` 为 19.93 毫秒，带行首计数器的 `-A` 为 28.49 毫秒，`-I INPUT 1` 为 112.58 毫秒。每种轮换顺序，预热两轮后取七轮中位数。后续需分开测词法转换、行分组和计数器处理。当前耗时数据不能直接解释为堆分配量。
4. **待量化，追踪重复工作。** [trace.mbt 第 203–213 行](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/d73a0ac/trace.mbt#L203-L213) 每个包重新查入口、建链名索引。后续可用同一不可变策略上的批量查询单测，并对比开头即拒绝、末字段不匹配和连续 LOG。1 万条规则全部跳过再走到链尾需要 10001 步，基准要明确步数上限，防止误测 `stepLimit`。

## 不能丢掉的回归

- **执行顺序**。Wasm CLI 实测先写第 3 行全网 TCP 443 DROP，再用第 4 行 `-I INPUT 1` 插入 `192.0.2.0/24` 放行，第 5 行是该网段内单地址 DROP。第 5 行应为 `FW001`、`relatedLine=4`，追踪在第 4 行放行。按最小物理行号或首个 Trie 命中来选遮蔽者，会选错第 3 行。
- **完整报告**。`FW003` 的相反动作候选要按执行下标去重、排序，保持截断时首个省略对及后续诊断。`analyzer.mbt:659` 的流预算兜底提示含候选访问和比较计数。剪枝可能让输出原文变化，需要单独触发此分支验证，当前尚未观察到优化后的差异。`analyzer_wbtest.mbt:514` 也直接断言了旧访问量，后续应在保留诊断契约测试的同时另设性能上限。
- **映射 IPv6**。Wasm CLI 实测 `::ffff:0:0/96` 两个端点放行，前后各一个相邻地址和全 F 最大地址均默认丢弃，五次均保留映射提示。建议补 `/63`、`/64`、`/65` 分叉及低 64 位进借位。
- **已复现的诊断边界**。完整 IPv6 表中的 `-A INPUT -s ::ffff:c000:201 -s 2001:db8::/32 -j LOG` 没有静态映射提示。重复源选择器被归为不确定，追踪停在 `uncertainMatch`，没有给出错误放行。是否保留被覆盖的原始选择器用于告警，应作为单独语义决定，避免混进等价优化。

## 复现

从仓库根目录运行。需要 Git、本地可读取的基线提交 `d73a0ac`、Python 3.10+、Node.js 18+ 和 MoonBit。Windows 可用 `py -3` 替代 `python3`。

```sh
python3 benchmarks/m7/preflight.py
python3 benchmarks/m7/check_boundaries.py
python3 scripts/crosscheck.py --release --seed 20261219 --cases 4 --packets 4
```

[预检脚本](preflight.py) 从固定提交导出分析核心，在临时副本中加入[计数代码](probe.mbt)，运行[分析基准](benchmark.mjs)和[解析基准](parse.mjs)。新测量写入 `_build/m7-run/`。仓库中保留首次测量的[分析数据](baseline/results.jsonl)和[解析数据](baseline/parse.jsonl)。每次运行的耗时会有波动，可先核对诊断数、候选访问和比较次数。

[边界检查](check_boundaries.py)和交叉验证使用当前检出的 CLI。Wasm 发布版交叉验证通过 8 份策略、52 条路径，涵盖 `FW001`–`FW008`。正式优化需用相同数据复测，补齐其他目标、混合负载、分配剖析和独立模型复核。

## 三版本退化复测

下面的命令在同一台机器上交错测量 M6、`v0.1.0` 和本地 `HEAD` 的 JS 库内分析耗时。可把 `HEAD` 换成待验收提交的 SHA。

```sh
python3 benchmarks/m7/degradation.py --review --current-ref HEAD
```

省略 `--current-ref HEAD` 会测当前工作树，此时 `sha` 为 `null`，另记基准提交和源码摘要。每个版本独立构建 JS 发布探针，在同一个 Node 进程中各解析一次。按 M6、`v0.1.0`、待测版本的顺序开始，逐轮轮换起点。预热 3 轮，计时 9 轮。脚本逐字节核对诊断报告，将环境、版本、输入摘要、逐轮毫秒数、耗时中位数和索引统计写入 `_build/m7-run/degradation/js-review.jsonl`。

| 样本 | 核对项 |
|---|---|
| `dual-axis-duplicate` | 固定源 /24 和目的端口 443，两个宽源端口区间和两个目的 /32 同步交替。只有 2 条规则写入遮蔽索引 |
| `dual-axis-unique` | 保持相同端口条件，每条规则的目的 /32 各异。全部规则进入索引。两轴均切换时每条规则在 28 个端口段存储 |
| `mixed-replay` | `OUTPUT` 和用户链 `B` 各占 n 的一半，另有 15 条固定规则。只有 `OUTPUT` 能切换索引。预算固定为 151，要求出现含候选计数的 `FW008`，并检查启用自适应索引的版本用旧轴重算 |

每组的 n 取 1,000 和 5,000。`duplicateLines` 只数重复的规则文本。[探针](degradation_probe.mbt)在计时外用 `compute_chain_occlusion` 判定遮蔽，逐链重建首轮和回退时的遮蔽索引。`indexedRules` 是写入的规则数，`copies` 是各个端口段中的规则引用总数。节点数不含两套重叠索引，不能据此估算整表内存。回退时耗时包含两轮分析，候选计数来自最终返回的那轮。

## Native 复测

在带 C 编译器的 Linux 环境运行。归档环境使用 WSL Ubuntu 24.04、MoonBit `0.1.20261207` 和 Zig `0.14.1`，`PATH` 中的 `cc`、`ar` 分别调用 `zig cc`、`zig ar`。运行器从本地 Git 导出三个提交，在仓库外分别构建 Native 发布版。第三个版本默认取 `HEAD`，不会读入未提交的实现改动。

```sh
python3 benchmarks/m7/native.py --current-ref 399d389
```

每个样本按版本轮换起点，预热 3 轮后记录 9 轮。每次启动新进程，三版同一模式下的报告须逐字节相同。进程失败、标准错误有输出、计数不稳定或混合链缺少预算提示都会中止测试。结果写入 `_build/m7-run/degradation/native.json`。

- [库内探针](native_probe.mbt)只测 `analyze_table_rules_with_budget`，使用 `core/bench` 的单调时钟。解析、构建报告、进程启动和文件读写均在计时外。混合链预算为 151，其余使用默认预算。
- CLI 使用添加探针前构建的原始程序。计时从 Python 启动 `analyze - --format json` 前，到进程退出且 stdout、stderr 均读取完毕为止，包含标准输入、解析、拓扑、分析和报告输出。CLI 不指定私有预算。
- 两种模式都跑 5,000 条的 `fixed-src`、`sport-mix`、`mixed-dport-sport` 和 `wide-sport-same-dst`。库内另跑上面的 6 组退化输入，直接复用 [Python 生成器](degradation.py)。跨后端核对输入摘要和比较计数，计时仅在同一后端内比较。

## 核验归档与新测量

[Native 运行器](native.py)逐轮检查同一版本的所有计数是否稳定，并对同一输入、同一预算下的三个库版本比较流分析步数。不同索引可以改变候选访问、覆盖比较和重叠比较次数。CLI 没有这些内部计数，仍按相同输入核对报告。

```sh
python3 benchmarks/m7/test_measurements.py
python3 benchmarks/m7/check_measurements.py
```

[归档校验器](check_measurements.py)默认只读 [review 目录](measurements/review/)，不编译或计时。它重建输入摘要，检查 10 组 Native 库内样本的跨版本步数，再对齐两端共有的 18 对记录。每对须有相同提交、样本、规模、输入摘要和预算，步数及三种候选与比较计数均须一致。缺失、重复、错配或不一致都会失败。不会拿 JS 和 Native 的耗时做相等判断。

核对新测量时，先用相同的 `--current-ref` 分别运行 `degradation.py --review` 和 `native.py`。将 `js-review.jsonl` 与 `native.json` 放在同一目录，再把该目录作为位置参数传给校验器。两次测量在同一工作树完成时可直接运行下方命令。

```sh
python3 benchmarks/m7/check_measurements.py _build/m7-run/degradation
```
