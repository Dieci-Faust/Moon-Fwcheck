# ADR 001 · 在根包内拆分规则解析与分析

M6.5 采用此方案。[总任务 #9](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/9) 的兼容基线是已发布的 v0.1.0（`a91052c`），M7 优化前的 `d73a0ac` 继续用于历史比较。调用方无需更新导入路径。

## 依赖和边界

箭头表示左侧使用右侧。图中各层都是根包内的职责，CLI 和浏览器桥接层各自有独立包。

```mermaid
flowchart TD
  clients["CLI / 浏览器桥接 / 外部调用方"] --> parse["词法和规则行解析"]
  clients --> analyze["拓扑、链内冲突、跨链暴露分析"]
  clients --> trace["单包追踪"]
  clients --> report["Text / JSON / SARIF 渲染"]
  parse --> policy["策略数据 PolicyFile / Table / Chain / Rule"]
  parse --> positions["源码位置和诊断"]
  analyze --> policy
  analyze --> positions
  analyze --> index["私有候选索引"]
  index --> policy
  index --> net["地址、端口、协议、匹配空间和前缀树"]
  trace --> policy
  policy --> net
  policy --> positions
  report --> positions
  report --> results["TraceResult 和追踪步骤"]
  trace --> results
```

- 调用方通过 `parse_iptables_v4/v6` 获得策略和解析诊断，分别调用 `analyze_policy` 和 `trace_packet`。两者共享策略事实和表完整性判断。报告层只消费解析诊断、分析诊断和追踪结果。公开类型和其他入口以 [根包接口](../pkg.generated.mbti) 为准。
- 解析一行时先收集选项和位置，校验完成后再写入链。链内冲突根据执行下标选择证据。候选筛选只缩小搜索范围，完整匹配和截断次序由冲突检测负责。
- 同一张表的入口、子链和各敏感服务通道共享分析预算和缓存。特定的预算兜底提示会输出索引计数，切换过索引轴时须用原轴重算。接口条件、原因和证据位置随流量一起传递。
- `FlowEvalBudget`、`RuleCandidateIndex`、`analyze_table_rules_with_budget` 等只在实现、白盒测试及临时注入的 [JS 探针](../benchmarks/m7/probe.mbt) 中使用。探针只复制根包非测试源码、清单、README 和指定的 `internal/terminal` 文件。

同包拆文件可以保留私有类型和现有白盒测试，避免为了跨包调用而公开索引或预算。等到子模块有独立调用方、依赖单向且接口足够稳定，再评估分包。届时须同时验证根包兼容转发、白盒测试归属以及探针、CLI、浏览器和独立项目的构建成本。

## 如何复核

在仓库根目录运行。两条对照分别从本地 Git 历史导出固定提交，使用同一工具链构建 Wasm release。相同输入经 stdin 传入，逐字节比较 stdout，同时检查 stderr 为空、退出码符合用例预期。`--extended` 可以和任一基线组合。

```sh
python3 benchmarks/m7/check_equivalence.py
python3 benchmarks/m7/check_equivalence.py --baseline v0.1.0
python3 benchmarks/m7/test_equivalence.py
python3 benchmarks/m7/check_flow.py
python3 benchmarks/m7/preflight.py --current --build-only
python3 scripts/check_source.py
python3 scripts/check_package.py --version 0.1.0
moon info
git diff --exit-code a91052c -- pkg.generated.mbti
moon coverage analyze -- -f full_summary
```

在仓库外的空临时目录复测发布版覆盖率。不要把带有覆盖率数据的版本副本放进工作树，`moon_cove` 会递归读取同名文件的两套 `.trace.source`，导致 `conflicting trace metadata`。以下命令使用 Bash。

```sh
base=$(mktemp -d)
git archive a91052c | tar -xf - -C "$base"
(cd "$base" && moon coverage analyze -- -f full_summary)
```

### 拆分前的结果

Windows、MoonBit `0.1.20261126`、Python `3.12.14`。源码为 `d9ff87f`，根包接口与发布版一致。默认 Wasm 测试 190 项通过。发布版和工作树覆盖率均为 **3929/4435**。外部脚本的运行结果单列，不计入 MoonBit 覆盖率。

| 对照 | JSON | Text | SARIF | 结果 |
|---|---:|---:|---:|---|
| `d73a0ac` | 110 | 16 | 16 | 142 份一致 |
| `a91052c` | 110 | 16 | 16 | 142 份一致 |

负例只修改发布版临时副本中 SARIF 工具名的最后一个字母。输入为 `-A INPUT -j ACCEPT\n`，参数为 `analyze - --format sarif`。两侧退出码均为 0，`changed-driver` 在偏移 159 报告首个差异（`k` 变为 `X`）。测试在捕获预期差异后通过。

独立调用方通过临时 `moon.work` 引用工作树，并用 `moon tree --json` 核对依赖边的本地来源与路径。单独执行的发布包检查使用 `moon add` 安装 Mooncakes v0.1.0。两次运行 README 示例均得到 SARIF 2.1.0 的一条 `TRACE001`，TCP 443 在 `filter/INPUT` 第 3 行 `ACCEPT`。Linux CI 检查源码调用方和当前 JS 探针的编译，性能测量另行运行。

## 拆分后如何核对

### 验收记录

| 阶段 | 本地结果 |
|---|---|
| #10 对照（`56da70f`、`d24c07e`） | 两条默认对照、临时负例、独立调用方和 JS 探针构建通过 |
| #12 先补测试（`4f9f77c`） | 原分析器 195 项通过。24 步预算下第二个入口需要复核，32 步时两个入口均完成 |
| #11 候选索引（`d840de3`） | 200 项通过。头插后第 5 行关联第 4 行。达到 4,096 对上限时保留首个省略对及后续诊断 |
| #13 规则解析（`db40701`） | 204 项通过。双栈、行列、连续头插、错误恢复、独立表追踪和示例回放通过 |
| #12 预算（`f7708f4`）与状态（`ea96f51`） | 每步 204 项通过，分别复跑 52 条参考追踪和两条默认对照。白盒测试改用分组后的字段，保留原断言 |
| #12 单步、子链与入口（`b247b80`、`4cb47b6`） | 205 项通过，补充子链区域达到上限后的端口来源测试后共 206 项。预算对照及两条扩展对照通过 |

最终生成的 `.mbti` 与 `a91052c` 一致。默认测试比重构前多 16 项，其中链内冲突 5 项、解析 4 项、跨链 7 项。Windows 上 `moon test --target wasm,wasm-gc,js --release` 分别通过 206、194、199 项。Windows 缺 MSVC，另在 WSL Ubuntu 24.04 运行 `moon test --target native --release --deny-warn`，201 项通过。Native 使用 MoonBit `0.1.20261207` 和 Zig `0.14.1`，核心库的文件与标准流代码各有一处 C 编译器未使用值警告，发布版也能复现。

### 覆盖率变化

同一 Windows 工具链的默认 Wasm 测试从 **3929/4435** 变为 **4002/4279**。分母随控制流调整而变化，合并了重复的子链调用、返回和诊断构造分支。以下按原文件的职责合并统计，外部 Python、Node 和浏览器检查不计入覆盖率。

| 职责 | 发布版 | 拆分后 | 仍未覆盖的主要路径 |
|---|---:|---:|---|
| 解析和策略 | 470/539 | 515/539 | 保留的表恢复和模型辅助分支。规则行还有空插入数字、空端口集合和无法构造匹配空间的防御分支 |
| 分析器、索引与跨链 | 1869/2182 | 1897/2026 | 索引和冲突四个文件共 302/302，预算 39/39。其余涉及原分析器中的上下文、区间和证据处理以及下列跨链分支 |
| 其他文件 | 1590/1714 | 1590/1714 | 本轮未改动 |

新文件中的跨链缺口可用 `moon coverage analyze` 定位。分支之间会共享源码行，以下分数采用 `full_summary`。

- `flow_step.mbt` 103/116。匹配区间与接口分区合并超限、跳过未知条件后超限、未知端口放行和显式返回溢出。
- `flow_calls.mbt` 64/69。可能返回的流量超限，或带未知条件的 JUMP 恢复原范围时超限。
- `flow_state.mbt` 76/80。链尾合并确定或可能返回的流量超限，以及子链收到空输入时提前退出。
- `flow_accept.mbt` 76/90。子链放行合并超限、调用方提供显式目的端口时的溢出标记转移、未知调用条件下重新区分已知和未知端口。
- `entry_audit.mbt` 150/153。默认策略和组合放行已有接口条件、缺少来源原因时使用接口标签的回退。

### 外部对照

- 两条 `check_equivalence.py` 命令分别追加 `--extended`，每条均有 **1,528** 份输出一致，含 JSON 1,496 份、Text 和 SARIF 各 16 份。只对这些输入和工具链作出等价性结论。
- [跨链对照](../benchmarks/m7/check_flow.py)将同一份[探针](../benchmarks/m7/flow_probe.mbt)放入两个临时根包，比较 246 份双栈策略的完整静态诊断，再比较 2,950 组预算下的诊断和 12 项计数或状态。2,190 组预算耗尽，1,272 组命中缓存，2 组回退旧轴，26 组切换索引后耗尽预算且保留新轴。各项允许重叠。
- `python3 benchmarks/m7/preflight.py --current` 的 21 组分析数据与 [M7 优化后记录](../benchmarks/m7/measurements/after/results.jsonl)在节点、访问、比较、步数和诊断数上相同。万条互斥源端口交替裁决组的候选访问、覆盖和重叠比较均为 0，端口树与 Trie 分别有 20,015 和 10,000 个节点。计时受运行环境影响，单独留给 M7 评估。
- Wasm 和 Native 各通过 108 条长链追踪、52 条 Python 参考追踪和 12 条规则修改追踪。工作台与 Wasm 的 28 份报告一致，图布局、离线 Chromium 和本机子路径验收通过。
