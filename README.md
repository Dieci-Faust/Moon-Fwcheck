# Moon-Fwcheck

[![三平台检查](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml/badge.svg?branch=main)](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml)
[![v0.1.0](https://img.shields.io/badge/release-v0.1.0-286bba)](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0)

**[打开在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/)** · [下载离线 HTML](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.1.0/index.html) · [Wasm 命令行与校验值](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0) · [Mooncakes 库文档](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck)

Moon-Fwcheck 用 MoonBit 检查 `iptables-save` 和 `ip6tables-save` 规则。它会标出被遮蔽、冗余或冲突的规则，也能跟着一个模拟数据包走过每条链。规则在本地处理，不发包，不修改主机防火墙。支持 Text、JSON 和 SARIF 报告。

## 第 7 行明明写了 DROP，Redis 怎么还通？

打开工作台，选择「加载示例 → Redis 规则顺序错误」。[示例文件](examples/ai-order.v4#L6-L8)第 6 行已经把 6379 和 22、443 一起放行。把这行改成 `-A INPUT -p tcp --dport 443 -j ACCEPT`，再点「开始追踪」。

| 修改前 · 第 6 行放行 TCP 6379 | 修改后 · 第 7 行丢弃同一个包 |
|---|---|
| [![工作台标出遮蔽、冗余与敏感端口暴露](docs/images/workbench.png)](docs/images/workbench.png) | [![同一个包跳过第 6 行，在第 7 行被丢弃](docs/images/workbench-fixed.png)](docs/images/workbench-fixed.png) |

接着把目的端口改成 443，确认 HTTPS 仍能通过。换成 22，分别用 `203.0.113.9` 和 `192.0.2.10` 追踪，只有管理网段能命中第 8 行。[三种修改、十二条路径的对照结果](examples/README.md)可以用脚本复跑。

追踪每次只走一张表。遇到缺失的接口、连接状态或未建模的条件，页面可能显示「未裁决」。实际服务是否可达还取决于路由、地址改写和服务监听等因素。

## 快速开始

### 用浏览器看一条规则为什么没生效

[在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/)随通过检查的 `main` 更新。要和同事复现同一次分析，可以都下载 [v0.1.0 的 index.html](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.1.0/index.html)，双击即可断网使用。

想从源码构建，先安装 MoonBit 和 Python 3.10+，在仓库根目录运行下面的命令。Windows 可以把 `python3` 换成 `py -3`。

```sh
python3 scripts/build_web.py
```

打开 `_build/web/index.html`，点第一条 `FW001`，编辑器会定位到看起来应该拦住 SSH 的那一行。再点下方的播放按钮，看看包在哪一步已经被放行了。整个工作台只有这一个文件，可断网使用。更多示例、静态部署和验证方法见 [M6 工作台说明](web/README.md)。

### 用命令行分析规则

如果已经下载 [main.wasm](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.1.0/main.wasm)，安装 [MoonBit 工具链](https://www.moonbitlang.com/download/) 后运行 `moonrun main.wasm -- analyze rules.v4`。把 `rules.v4` 换成你的规则文件路径。校验值和构建步骤见[发布说明](docs/release.md)。

从源码运行时，在仓库根目录执行以下命令。已验证 `moon 0.1.20261126` 和 `moonc v1.0.0-rc1`，需要包含 `core/argparse` 和 `core/async/fs` 的版本。默认使用 Wasm 和随工具链提供的 `moonrun`，不需要 Python、C 编译器或管理员权限。

```sh
moon version --all
moon test
moon run cmd/main -- --help
moon run cmd/main -- analyze examples/ai-order.v4
moon run cmd/main -- trace examples/ai-order.v4 --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 6379
```

预期第 6 行先放行 22 和 6379，触发 `FW007`。第 7 行的拒绝被遮蔽（`FW001`），第 8 行的放行冗余（`FW002`）。追踪在第 6 行返回 `ACCEPT`。这是刻意写错顺序的教学案例。

### 报告、标准输入和构建产物

```sh
moon run cmd/main -- analyze examples/dual-stack.v6 --family ipv6 --format json
moon run cmd/main -- analyze examples/ai-order.v4 --format sarif > report.sarif
echo "-A INPUT -p tcp --dport 443 -j ACCEPT" | moon run cmd/main -- analyze -
moon build cmd/main --target wasm --release
moonrun _build/wasm/release/build/cmd/main/main.wasm -- analyze examples/ufw.v4
moon run cmd/main --target native -- analyze examples/dual-stack.v4
```

`moonrun` 后面第一个 `--` 把参数交给程序。Wasm 示例使用 MoonBit 的文件与标准流运行时。Native 需要本机 C 工具链，Windows 需要 MSVC 环境。重定向机器报告时使用能保留 UTF-8 的终端，例如 PowerShell 7.4+ 或 Bash。

| 参数 | 用法 |
|---|---|
| `analyze FILE` | 分析文件里的所有表。`-` 读取标准输入。接受 UTF-8 和可选 BOM。 |
| `trace FILE` | 同时输出静态诊断和一条追踪。必须提供 `--src IP --dst IP --proto PROTO`。 |
| `--family` | 默认 `ipv4`。IPv6 规则需显式选择 `ipv6`，不会根据扩展名推断。 |
| `--format` | 默认 `text`，也可选 `json` 或 `sarif`。报告写入 stdout，参数和读写错误写入 stderr。 |
| `--sport`、`--dport` | TCP 和 UDP 都必须提供两个十进制端口，范围 0–65535。其他协议省略端口。协议可用名称或数字，不能用通配符。 |
| `--table`、`--chain` | 追踪默认从 `filter` 表的 `INPUT` 链开始。 |
| `--in-iface`、`--out-iface` | 可选的实际接口名。命中依赖未知接口的规则时可能无法继续裁决。 |
| `--max-steps` | 默认 10000，CLI 接受 1–100000。每次判断一条规则或到达链尾都算一步。 |
| `--fail-on` | 默认 `none`，可设 `error`、`warning` 或 `info`，达到该级别或更严重就返回 1。 |

**退出码按优先级判定**。参数、读取、输入限制或解析错误返回 `2`。有解析诊断时仍输出报告。追踪没有确定裁决时返回 `3`。静态发现达到阈值时返回 `1`。其他情况返回 `0`，包括确定的 `DROP` 或 `REJECT`。CI 可用 `moon run cmd/main -- analyze examples/ai-order.v4 --fail-on warning` 验证非零退出。

**输入约定**。正式表要有 `COMMIT`，被规则使用的内置链要声明默认策略。裸片段自动建立的内置链默认 `ACCEPT`，请勿将这一假设当成主机的实际策略。跳转参数使用空格分隔，如 `-j ACCEPT`。不完整表、同名表、缺省策略与未建模条件的处理见 [审计报告](docs/m5-audit.md)。

CLI 每次接收最多 4 MiB、20000 行，单行最多 16384 个 Unicode 码点。空输入、NUL 和无效 UTF-8 均被拒绝。表名、链名、跳转目标、接口名及未建模的模块和选项名最多 128 个码点，不接受控制字符和空白。追踪查询中的表、链和接口名也会校验。

Text、JSON 和 SARIF 单份报告按 UTF-8 计算，最多 16 MiB。超限时请缩小输入或查询范围。SARIF 另有重复引用来源 URI 的 16 MiB 合计上限，触发该限制时可改用较短的相对路径或 JSON。

## 当前版本状态与可用接口（v0.1 · M1–M6）

- **浏览器接口（M6）**　[桥接包](cmd/web/bridge.mbt) 只导出 `run(String) -> String`。请求和响应使用 JSON，诊断、单包追踪和 SARIF 由同一套 MoonBit 核心生成。

- **当前已可直接调用的 MoonBit 库接口**（完整签名见 [`pkg.generated.mbti`](pkg.generated.mbti)）：
  - **网络建模与前缀树（M1）**：`Ipv4Addr` / `Ipv4Cidr` / `Ipv4Range`、`Ipv6Addr` / `Ipv6Cidr` / `Ipv6Range`、`PortRange` / `PortSet`、`Protocol`、`MatchSpace`、`Ipv4Trie[T]`、`Ipv6Trie[T]`；
  - **词法与语法解析（M2）**：`lex_iptables`、`parse_iptables_v4`、`parse_iptables_v6`（支持带 `*table`/`COMMIT` 的完整 `iptables-save` / `ip6tables-save`、`iptables-save -c` 行首计数器、`-g/--goto`、仅计数规则、`-m multiport --dports/--sports` 以及裸 `-A`/`-I` 规则片段）；
  - **链拓扑与规则静态分析（M3）**：`analyze_topology` / `analyze_table_topology`（`FW004`–`FW006`）、`analyze_rules` / `analyze_chain_rules`（`FW001`–`FW003`、`FW007`–`FW008`）、统一入口 `analyze_policy`。表级静态分析入口（`analyze_policy` / `analyze_rules` / `analyze_table_rules` / `analyze_topology` / `analyze_table_topology`）会识别表级不完整状态：保留局部诊断，但把不完整表上的 `FW007` 降级为 Info 级 `FW008`，把依赖缺失信息的拓扑结论（目标链未找到、无可达入边）降为 Info 级人工复核并保留 `FW005`/`FW006` 代码，同时追加空链名作用域的表级 `FW008` 待复核提示；`FW007` 仅对完整表作为确定暴露，明确的非法内置链 `-g` 等不依赖缺失数据的结论保持原级别。`analyze_chain_rules` 只接收单链，无法读取表的 `committed`/`has_parse_errors`，分析解析结果时应优先使用表级入口。拓扑分析中 Jump/Goto 指向本表内置链统一报 `FW005/Error`（与追踪器 `InvalidTarget` 对齐），无效边不参与 DFS/BFS；暴露求值器同样在访问链/查环/查缓存前拦截该目标，只保留带 `invalid target` 原因的待复核路径，不贡献确定暴露。
  - **路径追踪与报告（M4）**。`Packet::new` 校验虚拟数据包，`trace_packet` 返回逐步路径和停止原因，`render_report` 导出解析诊断、分析诊断和追踪结果。`trace_packet` 只对选中的表给出裁决：表缺少 `COMMIT` 或表内存在被拒绝的规则行时返回 `IncompletePolicy`，不会把可能被截断的规则集当成确定结论。
- **v0.1 公开接口迁移说明（供早期库调用方参考）**：
  - **端口集合读取与构造**：`MatchSpace.src_port` / `dst_port` 已由单区间 `PortRange` 升级为私有封装的 `PortSet`；读取区间请改用 `.ranges()`（浅拷贝）或 `.contains_port(p)`，单区间构造仍可使用 `MatchSpace::new(..., PortRange, PortRange)`，多端口集合请使用 `MatchSpace::from_port_sets`。
  - **动作枚举模式匹配**：`PolicyAction` 新增了 `Count`（省略 `-j`/`-g` 的仅计数规则）与 `Goto(String)`（`-g/--goto`），对 `PolicyAction` 做穷举 `match` 的调用方需补齐这两个分支（或改用辅助方法 `target_chain()`、`terminates_current_chain()`、`is_terminal_verdict()`）。
  - **M4 追踪完整性**：`Table` 新增 `has_parse_errors : Bool`，`TraceOutcome` 新增 `IncompletePolicy(TraceIncompleteReason)`（`MissingCommit` / `ParseErrors`）。`trace_packet` 对未 `COMMIT` 或表内存在解析错误的表返回该非裁决结果；对 `TraceOutcome` 做穷举 `match` 的调用方需补齐分支。
  - **表感知内置入口链与纯事实 `Rule`**：原有的单参数 `is_builtin_chain(name)` 已替换为按表判定的 `is_builtin_chain_in_table(table_name, chain_name)` 及 `Chain::is_builtin_entry(table_name)`；`Rule` 不再暴露分析器策略字段 `is_established_return`，改为保留纯语法事实 `state_clauses : Array[StateMatchClause]`，`Table` 与 `Chain` 均携带 `is_ipv6 : Bool`（因为即便链内没有规则，空链依然有明确的地址族归属，单链审计 `analyze_chain_rules` 由此不再依赖从首条规则反推 IPv4/IPv6；后续 M4 追踪器与其他库调用方应直接使用解析结果中的 `Chain`，不要自行推断地址族）；分析单张表可调用新增的 `analyze_table_rules(table)`。

## 库调用示例

在调用方的 MoonBit 模块目录运行 `moon add Dieci-Faust/moon_fwcheck@0.1.0`，并在 `moon.pkg` 中导入 `Dieci-Faust/moon_fwcheck`。下面的例子用 RFC 5737 地址发起一次离线追踪，并将解析、分析和追踪结果写入同一份报告。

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
- **候选索引边界**。`FW003` 的相交查询只访问相反裁决。`FW001` 和 `FW002` 使用完整的遮蔽索引。部分长链会根据地址和端口分布改用源端口或目的地址索引。索引只缩小候选范围，最终仍按完整匹配条件和链内执行顺序判断。[基准报告](benchmarks/m7/review.md)分别记录原始候选访问和完整比较次数。
- **有向图搜索（DFS）**：规则可通过 `-j` 跳转到自定义链，天然构成一张有向图。用 DFS 进行拓扑核查，揪出跳往不存在的链、无用孤立链以及链间死循环（Cycle）等结构性弊病。

### Fourth Step：离线模拟发包 + 报告导出（便于人工排查与 AI 修复）
- **模拟追踪（Packet Trace）**：用户输入一个虚拟数据包（源 IP、目的 IP、协议与端口），程序按真实语义模拟它穿过哪些链、命中第几行规则、最终在哪里放行或拒绝。
- **多格式报告输出**：把诊断结果按「行号 + 规则编号 + 原因」打印成人类易读的文本，同时支持导出 **JSON / SARIF** 标准格式——既能接入 CI 流水线自动标红，也能直接喂回给 AI 做精准修复。

## 项目边界（Scope & Non-Goals）

- **分析核心**使用纯 MoonBit 实现。浏览器工作台使用 MoonBit 的 JS 后端，界面用原生 HTML、CSS 和 JavaScript 编写，核心包不依赖浏览器。
- **明确不做（Non-Goals）**：不调用 Linux 内核 `netfilter` 修改宿主机真实防火墙配置；v0.1 专注静态 L3/L4 规则解析、冲突检测与路径模拟，不做完整动态连接追踪（conntrack）与 NAT 状态机仿真。

## 复现测试与交叉验证

```sh
moon check --target all --deny-warn
moon test
moon test --target all --release
moon coverage analyze -- -f full_summary
python3 scripts/check_examples.py
python3 scripts/check_source.py
python3 scripts/crosscheck.py --seed 20261219 --cases 4 --packets 4
python3 scripts/crosscheck.py --target native --release
python3 scripts/build_web.py
python3 scripts/check_web.py
node --test web/graph.test.cjs
python3 benchmarks/m7/check_equivalence.py
python3 benchmarks/m7/check_equivalence.py --baseline v0.1.0
python3 benchmarks/m7/check_flow.py
python3 benchmarks/m7/check_dense.py
```

`--target all` 测试需要 Node.js 和本机 C 工具链。库覆盖 Wasm、Wasm GC、JS、Native，文件 CLI 支持 Wasm 和 Native。脚本使用 Python 3.10+ 标准库，Windows 可把 `python3` 替换为 `py -3`。脚本自动构建一次并直接调用产物。

[场景回放](scripts/check_examples.py) 检查五份文件、七条示例路径、12 次规则修改对照、三种报告和进程退出码。[交叉验证](scripts/crosscheck.py) 先生成规则模型，再分别交给 Python 参考实现与 MoonBit CLI。`--cases` 是每个地址族的策略数，`--packets` 是每套策略附加的随机查询数，另有定向查询。默认种子覆盖 8 套策略、52 条追踪和 `FW001`–`FW008`。失败时输出种子、地址族、序号、数据包和规则文本。参考模型只覆盖生成子集，详细边界见 [审计报告](docs/m5-audit.md)。

## 开发里程碑（Roadmap）

**当前发布版为 [v0.1.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0)。[M6.5 核心重构](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/9) 已通过兼容性检查和变异测试。** 重跑开头的 Redis 示例，修改前第 6 行放行 6379，改完后第 7 行丢弃 6379，HTTPS 仍能通过。后续计划见[总路线图](ROADMAP.md)。

### 已交付

- [x] **M1**：IPv4/IPv6 CIDR 闭区间模型、端口集合与 Radix Trie 前缀树（[#1](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/1)）
- [x] **M2**：带行号定位的 `iptables-save` / ACL 词法与语法解析器（[#2](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/2)）
- [x] **M3**：五元组区间静态冲突检测与链跳转 DFS 判环引擎（[#3](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/3)）
- [x] **M4**：数据包路径模拟追踪（Packet Trace）与 Text / JSON / SARIF 报告输出（[#4](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/4)）
- [x] **M5**：Python 交叉验证测试集、可复现 CLI/Wasm 示例与文档完善（[#5](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/5)）
  - [x] **M5.1**　[场景集](examples/README.md) 包含基于公开规则导出脱敏重建的 Docker 双网桥、UFW 多链仿真、双栈遗漏和生成式修改顺序错误（[#8](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/8)）。
- [x] **M6**　[离线工作台](web/README.md) 支持规则编辑与诊断定位、链拓扑、单包步进和 JSON / SARIF 导出（[#6](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/6)）
- [x] **M6.1**　[发布与验收](docs/release.md) 包括在线部署、离线 HTML、Wasm 命令行、[工作台修复](docs/ui-exploration.md)和独立项目安装验证。v0.1.0 覆盖 M1–M6，也包含已完成的索引优化。

### M6.5 · 拆分分析器和解析器

解析、候选索引、链内冲突、跨链状态和入口审计已在根包内按职责拆分，原有导入路径和公开接口保持不变。两条扩展对照各有 1,528 份完整报告与基线逐字节一致。新增 27 项回归在发布版和重构后均通过，能与原有测试一起检出全部 70 个[定向变异](docs/adr-001-architecture-split.md#变异测试)。

| 任务 | 要保住的行为 |
|---|---|
| [#10 固定基线与模块边界](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/10) | 同一份规则能与发布版逐项对照，调用方示例和基准程序都能编译。 |
| [#11 候选索引与链内冲突](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/11) | 用 `-I INPUT 1` 插到链首的规则先执行。遮蔽提示仍指向实际先命中的那一行。 |
| [#12 跨链状态与分析预算](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/12) | 从子链返回时保留接口条件和来源位置。预算耗尽时，报告仍能说明哪些路径需要复核。 |
| [#13 规则行解析](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/13) | 一行写错，下一行仍能解析。追踪会标出表不完整，避免给出错误裁决。 |

### 并行跟进

- [x] **工作台 [#14](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/14)**　已在页面按同表（表名唯一且非不完整表）、同链、同 `cidr`、同服务集合和 `gated by unmodeled condition(s)` 原因折叠重复的 `FW008`。[Docker 示例](examples/docker-bridges.v4#L14-L17)折叠后显示 `2 条`，展开可分别以鼠标或键盘跳到第 14、17 行并保留完整原文与接口条件；顶部计数与 JSON / SARIF 导出仍保留两条原始记录。
- [ ] **M7 [#7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7)**　已完成索引优化、1,000–10,000 条规则的[基准测量](benchmarks/m7/review.md)、退化基准与 Wasm CLI 计时。已修复首轮审查发现的五项遗留问题，后续两轮补充了回归测试。当前跨链诊断与 v0.1.0 存在差异，详见[最新审计](docs/audit-86319e1.md)。跨厂商模型独立复核和 Native 耗时表仍待补充。

复现 M7 优化前后的对照需要本地 Git 历史包含 `d73a0ac`。M6.5 以已发布的 [`a91052c`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/a91052c93dd3eb0881a28e608c5b683d1f0d1899) 为重构前的基线。[跨链对照](benchmarks/m7/check_flow.py) 默认逐项核对审计基线 `86319e1` 的报告和预算计数，并检查相对发布版的已知差异。加 `--strict` 可直接与发布版逐字节比较，已知差异会使检查失败。

## 开发笔记与安全设计

- [开发者安全与工程学习笔记](docs/security-learning-notes.md)。可以跟着 [M4 追一次 SSH 丢包](docs/security-learning-notes.md#m4)，再看 [M5 为什么要保留一条「冗余」规则](docs/security-learning-notes.md#m5)，或在 [M6 里对照拓扑和实际路径](docs/security-learning-notes.md#m6)。[M7 审查笔记](docs/security-learning-notes.md#m7) 还原了“比较次数为零，为什么还这么慢”的排查过程。
- [M5 审计记录、验证证据和剩余风险](docs/m5-audit.md)

## 开发与复核

项目使用 AI 辅助编写代码、构造测试和整理审查记录。提交前可复跑单测、独立 Python 对照、浏览器验收和历史版本报告比较。涉及真实网络的变更仍需由管理员结合环境人工复核。已验证的边界和未覆盖的情况见 [M5 审计记录](docs/m5-audit.md) 与 [M7 审查报告](benchmarks/m7/review.md)。

## License

Apache-2.0
