# moon-fwcheck

欢迎大家使用喵~ 本项目将在 12 月黑客松期间持续开发，并在后续长期维护。

## 基本介绍

`moon-fwcheck` 是一款纯 MoonBit 实现的防火墙规则离线静态安全评估与模拟工具。**M1–M4** 已交付网络建模、规则解析、静态分析、数据包路径追踪和 Text / JSON / SARIF 报告。后续里程碑包括完整 CLI、交叉验证和离线交互工作台。

现在很多开发者会直接用 AI 生成服务器防火墙配置，但规则一多很容易出现隐蔽逻辑错误。本项目的核心目标包含两块：
1. **离线规则体检（已落地 M1–M3，省 AI Token、防配炸）**：自动揪出被前面规则挡死的阴影规则（Shadowing）、冗余规则（Redundancy）、策略冲突、公网高危端口暴露以及链跳转拓扑错误，把基础排错留在本地完成，避免反复烧 Token 让 AI 盲改。
2. **数据包路径模拟追踪与报告导出（M4）**。离线记录虚拟数据包经过的规则、裁决和不确定的停点，并导出 Text / JSON / SARIF 报告。

## 当前版本状态与可用接口（v0.1 · M1–M4）

- **当前已可直接调用的 MoonBit 库接口**（完整签名见 [`pkg.generated.mbti`](pkg.generated.mbti)）：
  - **网络建模与前缀树（M1）**：`Ipv4Addr` / `Ipv4Cidr` / `Ipv4Range`、`Ipv6Addr` / `Ipv6Cidr` / `Ipv6Range`、`PortRange` / `PortSet`、`Protocol`、`MatchSpace`、`Ipv4Trie[T]`、`Ipv6Trie[T]`；
  - **词法与语法解析（M2）**：`lex_iptables`、`parse_iptables_v4`、`parse_iptables_v6`（支持带 `*table`/`COMMIT` 的完整 `iptables-save` / `ip6tables-save`、`iptables-save -c` 行首计数器、`-g/--goto`、仅计数规则、`-m multiport --dports/--sports` 以及裸 `-A`/`-I` 规则片段）；
  - **链拓扑与规则静态分析（M3）**：`analyze_topology` / `analyze_table_topology`（`FW004`–`FW006`）、`analyze_rules` / `analyze_chain_rules`（`FW001`–`FW003`、`FW007`–`FW008`）、统一入口 `analyze_policy`。表级静态分析入口（`analyze_policy` / `analyze_rules` / `analyze_table_rules` / `analyze_topology` / `analyze_table_topology`）会识别表级不完整状态：保留局部诊断，但把不完整表上的 `FW007` 降级为 Info 级 `FW008`，把依赖缺失信息的拓扑结论（目标链未找到、无可达入边）降为 Info 级人工复核并保留 `FW005`/`FW006` 代码，同时追加空链名作用域的表级 `FW008` 待复核提示；`FW007` 仅对完整表作为确定暴露，明确的非法内置链 `-g` 等不依赖缺失数据的结论保持原级别。`analyze_chain_rules` 只接收单链，无法读取表的 `committed`/`has_parse_errors`，分析解析结果时应优先使用表级入口。拓扑分析中 Jump/Goto 指向本表内置链统一报 `FW005/Error`（与追踪器 `InvalidTarget` 对齐），无效边不参与 DFS/BFS；暴露求值器同样在访问链/查环/查缓存前拦截该目标，只保留带 `invalid target` 原因的待复核路径，不贡献确定暴露。
  - **路径追踪与报告（M4）**。`Packet::new` 校验虚拟数据包，`trace_packet` 返回逐步路径和停止原因，`render_report` 导出解析诊断、分析诊断和追踪结果。`trace_packet` 只对选中的表给出裁决：表缺少 `COMMIT` 或表内存在被拒绝的规则行时返回 `IncompletePolicy`，不会把可能被截断的规则集当成确定结论。
- **尚未交付的功能（见下方路线图）**：
  - `cmd/main` CLI 当前输出版本号 `moon-fwcheck 0.1.0`。完整 CLI 和 Python 交叉验证计划在 **M5** 交付。
- **v0.1 公开接口迁移说明（供早期库调用方参考）**：
  - **端口集合读取与构造**：`MatchSpace.src_port` / `dst_port` 已由单区间 `PortRange` 升级为私有封装的 `PortSet`；读取区间请改用 `.ranges()`（浅拷贝）或 `.contains_port(p)`，单区间构造仍可使用 `MatchSpace::new(..., PortRange, PortRange)`，多端口集合请使用 `MatchSpace::from_port_sets`。
  - **动作枚举模式匹配**：`PolicyAction` 新增了 `Count`（省略 `-j`/`-g` 的仅计数规则）与 `Goto(String)`（`-g/--goto`），对 `PolicyAction` 做穷举 `match` 的调用方需补齐这两个分支（或改用辅助方法 `target_chain()`、`terminates_current_chain()`、`is_terminal_verdict()`）。
  - **M4 追踪完整性**：`Table` 新增 `has_parse_errors : Bool`，`TraceOutcome` 新增 `IncompletePolicy(TraceIncompleteReason)`（`MissingCommit` / `ParseErrors`）。`trace_packet` 对未 `COMMIT` 或表内存在解析错误的表返回该非裁决结果；对 `TraceOutcome` 做穷举 `match` 的调用方需补齐分支。
  - **表感知内置入口链与纯事实 `Rule`**：原有的单参数 `is_builtin_chain(name)` 已替换为按表判定的 `is_builtin_chain_in_table(table_name, chain_name)` 及 `Chain::is_builtin_entry(table_name)`；`Rule` 不再暴露分析器策略字段 `is_established_return`，改为保留纯语法事实 `state_clauses : Array[StateMatchClause]`，`Table` 与 `Chain` 均携带 `is_ipv6 : Bool`（因为即便链内没有规则，空链依然有明确的地址族归属，单链审计 `analyze_chain_rules` 由此不再依赖从首条规则反推 IPv4/IPv6；后续 M4 追踪器与其他库调用方应直接使用解析结果中的 `Chain`，不要自行推断地址族）；分析单张表可调用新增的 `analyze_table_rules(table)`。

## 库调用示例

在调用方的 `moon.pkg` 中导入 `Dieci-Faust/moon_fwcheck`。下面的例子用 RFC 5737 地址发起一次离线追踪，并将解析、分析和追踪结果写入同一份报告。

```moonbit
let parsed = @moon_fwcheck.parse_iptables_v4(
  "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j ACCEPT\nCOMMIT\n",
)
let packet = @moon_fwcheck.Packet::new(
  @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap(),
  @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap(),
  @moon_fwcheck.Protocol::Tcp,
  49152,
  443,
).unwrap()
let trace = @moon_fwcheck.trace_packet(parsed.policy, packet, "filter", "INPUT")
let report = @moon_fwcheck.render_report(
  @moon_fwcheck.ReportFormat::Sarif,
  source_uri="fixtures/rules.v4",
  parse_diagnostics=parsed.diagnostics,
  diagnostics=@moon_fwcheck.analyze_policy(parsed.policy),
  traces=[trace],
)
```

`trace_packet` 默认最多记录 10,000 步，可用 `max_steps` 调整。涉及缺失接口或未建模扩展时，追踪停在首条无法判定的规则并保留此前路径。`source_uri` 是报告里用于定位规则文件的 URI 引用。

`trace_packet` 只对选中的表判断完整性：该表没有 `COMMIT`，或表内某行规则因语法错误被解析器丢弃时，返回 `IncompletePolicy`，Text / JSON / SARIF 报告也不会把它写成确定裁决。表级静态分析入口同样会标记不完整表：保留局部诊断，但把该表的确定曝光 `FW007` 降级为 Info 级 `FW008`，把可能因缺行/缺链而被误判的 `FW005`/`FW006` 降为 Info 级人工复核（保留原代码并标注 incomplete），并追加空链名作用域的表级 `FW008` 待复核提示，因此只传静态诊断的报告也能明确显示不完整状态。单链入口 `analyze_chain_rules` 不携带表完整性信息。建议始终把 `parsed.diagnostics` 一并传给 `render_report`。

## 实现流程

### First Step：读取文本，结构化拆分（Lexer / Parser）
防火墙规则文本整块不方便计算，先逐行读取数据，跳过空行与注释行，并记录每一行的**行号**（Source Span，方便后续精准报错）。
把 `-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT` 这类字符串拆成结构化的规则对象（AST，包含源 IP、目的 IP、协议、源端口、目的端口、动作），顺便揪出拼写和语法错误。

### Second Step：IP 网段与端口的闭区间建模
IPv4 地址本质上是一个 32 位无符号整数（`UInt`），像 `10.1.0.0/16` 这种 CIDR 网段可以精确表示为一个闭区间 `[起点, 终点]`（IPv6 同理为 128 位区间）；端口范围 `80:443` 同样是闭区间，缺省则为 `[0, 65535]`。
在此基础上构建一棵按二进制位分叉的**前缀查找树（Radix Trie）**，用于高效查询 IP 归属和网段覆盖关系。

### Third Step：顺序扫描 + 图搜索（DFS），查出规则弊病
- **顺序区间比对**：防火墙规则严格从上到下匹配。如果前面规则的五元组范围完全压住后面规则，后面那条就永远不会触发（动作不同报**阴影规则 Shadowing**，动作相同报**冗余规则 Redundancy**）；如果范围部分重叠且放行/拦截相反，则发出**策略冲突警告**；同时对高危端口对全网（`0.0.0.0/0`）开放给出风险提示。
- **候选索引边界**：`FW003` 的重叠查询按 allow/deny 极性分索引，只访问相反裁决；`FW001`/`FW002` 的遮蔽候选仍按协议、目的端口和 IP 检索，并在精确 `covers_match` 比较前用源端口包含关系剪枝。源端口本身尚未进入索引，因此候选发现仍可能遍历同目的端口桶，但不会对源端口互斥的候选逐对执行遮蔽比较。白盒预算把 `occlusion_candidate_visits`（原始候选访问）与 `occlusion_comparisons`（完整遮蔽比较）分开计量，避免只看后者误判增长趋势。
- **有向图搜索（DFS）**：规则可通过 `-j` 跳转到自定义链，天然构成一张有向图。用 DFS 进行拓扑核查，揪出跳往不存在的链、无用孤立链以及链间死循环（Cycle）等结构性弊病。

### Fourth Step：离线模拟发包 + 报告导出（便于人工排查与 AI 修复）
- **模拟追踪（Packet Trace）**：用户输入一个虚拟数据包（源 IP、目的 IP、协议与端口），程序按真实语义模拟它穿过哪些链、命中第几行规则、最终在哪里放行或拒绝。
- **多格式报告输出**：把诊断结果按「行号 + 规则编号 + 原因」打印成人类易读的文本，同时支持导出 **JSON / SARIF** 标准格式——既能接入 CI 流水线自动标红，也能直接喂回给 AI 做精准修复。

## 项目边界（Scope & Non-Goals）

- **纯 MoonBit 实现**：零外部 C/系统 FFI 依赖，支持编译运行于 Native 与 WebAssembly 目标。
- **明确不做（Non-Goals）**：不调用 Linux 内核 `netfilter` 修改宿主机真实防火墙配置；v0.1 专注静态 L3/L4 规则解析、冲突检测与路径模拟，不做完整动态连接追踪（conntrack）与 NAT 状态机仿真。

## 测试与验证计划

- **单元测试（`moon test`）**：覆盖 IPv4/IPv6 CIDR 边界（`/0`、`/32`、`/128`）、前缀树查找、语法报错定位、各类异常检测规则与包追踪场景。
- **Python 交叉验证**：编写 Python 脚本生成多链随机规则集与数据包查询，与 `moon-fwcheck` 的静态检测和追踪结果做交叉校验，确保核心逻辑正确。

## 开发里程碑（Roadmap）

- [x] **M1**：IPv4/IPv6 CIDR 闭区间模型、端口集合与 Radix Trie 前缀树（[#1](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/1)）
- [x] **M2**：带行号定位的 `iptables-save` / ACL 词法与语法解析器（[#2](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/2)）
- [x] **M3**：五元组区间静态冲突检测与链跳转 DFS 判环引擎（[#3](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/3)）
- [x] **M4**：数据包路径模拟追踪（Packet Trace）与 Text / JSON / SARIF 报告输出（[#4](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/4)）
- [ ] **M5**：Python 交叉验证测试集、可复现 CLI/Wasm 示例与文档完善（[#5](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/5)）
  - [ ] **M5.1**：脱敏真实靶场与典型生态防火墙场景集（UFW/Docker 多链、双栈遗漏与“AI 改炸”仿真案例，原生 `iptables-save` 格式存入 `examples/`，供 CLI 与 M6 工作台一键演练）
- [ ] **M6**：纯浏览器离线 Wasm/JS 可视化交互工作台（规则高亮、链拓扑图与发包步进演示）（[#6](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/6)）
- [ ] **M7**：等价算法性能优化（Radix Trie 与源端口互斥候选的基准压测，记录用时、原始候选访问与完整比较数）与多 AI 交叉审计（[#7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7)）

## 开发笔记与安全设计

- [开发者安全与工程学习笔记（M1–M3 篇：解析歧义、移位回绕、双栈隔离、规范化、Radix Trie、内核语义还原与 M3 静态分析/链拓扑/预算安全）](docs/security-learning-notes.md)

## License

Apache-2.0
