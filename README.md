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

**协议和地址**　当前源码接受 `igmp` (2)、`ipencap` (4)、`dccp` (33)、`gre` (47)、`esp` (50)、`ah` (51)、`ospf` (89)、`vrrp` (112)、`sctp` (132) 和 `udplite` (136)，忽略大小写，报告统一使用协议号。只有 TCP 和 UDP 支持端口匹配。比如 `-p sctp --dport 443` 仍报 `PARSE006`，`-p esp -m esp --espspi 250` 的扩展条件仍可能使追踪未裁决。IPv6 的末 32 位可用点分十进制，`::ffff:192.0.2.1` 和 `::ffff:c000:201` 表示同一 IPv6 地址。以上新增语法需从源码构建，v0.1.0 的下载附件未更新。

**输入约定**。正式表要有 `COMMIT`，被规则使用的内置链要声明默认策略。裸片段自动建立的内置链默认 `ACCEPT`，请勿将这一假设当成主机的实际策略。跳转参数使用空格分隔，如 `-j ACCEPT`。不完整表、同名表、缺省策略与未建模条件的处理见 [审计报告](docs/m5-audit.md)。

CLI 每次接收最多 4 MiB、20000 行，单行最多 16384 个 Unicode 码点。空输入、NUL 和无效 UTF-8 均被拒绝。表名、链名、跳转目标、接口名及未建模的模块和选项名最多 128 个码点，不接受控制字符和空白。追踪查询中的表、链和接口名也会校验。

Text、JSON 和 SARIF 单份报告按 UTF-8 计算，最多 16 MiB。超限时请缩小输入或查询范围。SARIF 另有重复引用来源 URI 的 16 MiB 合计上限，触发该限制时可改用较短的相对路径或 JSON。

## 公开接口

| 任务 | 推荐入口 | 会得到什么 |
|---|---|---|
| 读取策略 | `parse_iptables_v4`、`parse_iptables_v6` | 规则表、链、执行顺序和解析诊断。需要查看词元时可单独调用 `lex_iptables` |
| 审查整份策略 | `analyze_policy` | 链内遮蔽、冗余和冲突（`FW001`–`FW003`），拓扑问题（`FW004`–`FW006`），敏感服务暴露和待复核项（`FW007`、`FW008`） |
| 分项分析 | `analyze_rules`、`analyze_topology` | 只分析规则或拓扑。单表可用 `analyze_table_rules`、`analyze_table_topology` |
| 追踪和导出 | `Packet::new`、`trace_packet`、`render_report` | 逐步路径、裁决或停止原因，以及 Text、JSON、SARIF 报告 |
| 浏览器集成 | [桥接包](cmd/web/bridge.mbt) 的 `run(String) -> String` | JSON 请求和响应，见[桥接协议](web/README.md#桥接协议) |

[公开接口清单](pkg.generated.mbti)还列出了 IPv4 / IPv6 地址、CIDR、区间、端口集合、协议、匹配空间和前缀树类型。解析器接受完整的规则表、带行首计数器的导出和裸 `-A` / `-I` 片段，支持 `-g`、仅计数规则和 `multiport`。

<details>
<summary>早期库调用方迁移到 v0.1 时要检查的地方</summary>

- `MatchSpace.src_port` 和 `dst_port` 使用 `PortSet`。通过 `.ranges()` 读取区间副本，或用 `.contains_port(p)` 判断端口。单区间沿用 `MatchSpace::new`，多区间使用 `MatchSpace::from_port_sets`。
- 穷举 `PolicyAction` 时补齐 `Count` 和 `Goto(String)`，也可用 `target_chain()`、`terminates_current_chain()` 和 `is_terminal_verdict()`。
- `Table.has_parse_errors` 标记解析错误。`TraceOutcome` 需要处理 `IncompletePolicy(MissingCommit)` 和 `IncompletePolicy(ParseErrors)`。
- 用 `is_builtin_chain_in_table` 或 `Chain::is_builtin_entry` 判断入口。`Table` 与 `Chain` 的 `is_ipv6` 也适用于空链。`Rule.state_clauses` 保留状态匹配事实，分析器负责判断是否属于已建立连接的回包。

</details>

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

建议把 `parsed.diagnostics` 传给 `render_report`。选中的表缺少 `COMMIT` 或存在解析错误时，追踪返回 `IncompletePolicy`。表级分析保留局部诊断，给出整表的 `FW008` 提示，并把该表的 `FW007` 降为 `FW008`。依赖缺失信息的 `FW005`、`FW006` 保留编号，级别降为 Info。明确跳转到内置链仍报 `FW005/Error`。单链入口 `analyze_chain_rules` 看不到整表的完整性标记。

## 实现流程

命令行和工作台共用 MoonBit 根包。两端先校验输入，再把解析结果交给静态分析或单包追踪，最后由同一套报告代码输出。库调用方自行控制输入和资源上限。

| 修改哪项行为 | 代码入口 | 需要保留的约定 |
|---|---|---|
| 输入与解析 | [共用校验](internal/terminal/input.mbt) · [词法](lexer.mbt) · [解析](parser.mbt) | 两端按 Unicode 码点计行宽，CRLF 只换一次行。字节限额、行数限额和提示文案由各端决定。解析失败保留原始行列 |
| 链内冲突与拓扑 | [候选索引](candidate_index.mbt) · [冲突判断](rule_conflicts.mbt) · [拓扑](topology.mbt) | 地址和端口索引只筛选候选。最终判断仍按链内执行顺序比较完整条件。无效跳转不参与可达性和环路判断 |
| 跨链匹配 | [匹配与范围拆分](flow_match.mbt) · [逐条执行](flow_step.mbt) | 直接 `ACCEPT` 和进入子链的 `JUMP`、`GOTO` 共用接口、目的地址、协议和端口的求交逻辑。单独的 `+` 匹配空前缀 |
| 返回与放行 | [链状态](flow_state.mbt) · [调用与返回](flow_calls.mbt) · [放行证据](flow_accept.mbt) · [入口审计](entry_audit.mbt) | 先处理确定路径，再处理可能路径。保留来源行、条件和端口范围。达到[预算](flow_budget.mbt)上限时明确提示复核 |
| 追踪与报告 | [单包追踪](trace.mbt) · [报告](report.mbt) · [工作台](web/app.js) | 追踪按选中的表定位。工作台统一处理 Worker 完成、失败和取消，导出错误不会改写上一次分析结果 |

查遮蔽和冗余时，`FW001`、`FW002` 使用完整索引。查冲突时，`FW003` 只查相反裁决。长链可能根据地址和端口分布切换索引轴。[基准报告](benchmarks/m7/review.md)区分候选访问和完整比较次数。

`-i +` 和 `-o +` 不限制接口。即使从 `INPUT` 跳到带 `-o +` 的子链，或直接从用户链开始且没填接口名，这个条件也成立。`! -i +`、`! -o +` 恒不成立。`eth+` 等非空前缀仍需实际接口名。相同输入可跨入口复用子链结果，输入中的具体接口约束仍参与[缓存匹配](flow_budget.mbt)。详见[回归用例](flow_entry_audit_wbtest.mbt)和[验证依据](benchmarks/m7/review.md#接口通配)。

`FW008` 表示需要复核。对同一入口和同一协议、端口，如果已知端口和未知端口的可能放行来源各自不足一半，合并去重后才覆盖至少一半源地址空间，程序会给出通用的端口范围未知提示，保留两侧来源行。它不会据此断言 SSH 等具体服务暴露。[示例和边界](entry_scope_wbtest.mbt)涵盖 IPv4、IPv6、跨链及默认策略。

## 项目边界

- **分析核心**使用纯 MoonBit 实现。浏览器工作台使用 MoonBit 的 JS 后端，界面用原生 HTML、CSS 和 JavaScript 编写，核心包不依赖浏览器。
- **分析范围**限于静态 L3/L4 规则、冲突检测和单表路径模拟。程序不会修改主机防火墙，也不会完整模拟连接跟踪（conntrack）和 NAT 地址改写。

## 复现测试与交叉验证

```sh
moon check --target all --deny-warn
moon test --enable-coverage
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

改动跨链逻辑后，可用下面的命令跑两组定向变异和扩展报告对照。工作台变异需要先按[浏览器验证说明](web/README.md#验证)配置 Playwright 和 Chrome。

```sh
python3 benchmarks/m7/check_mutations.py
python3 benchmarks/m7/check_extra_mutations.py
python3 benchmarks/m7/check_equivalence.py --extended --baseline v0.1.0
node scripts/test_web.cjs
python3 benchmarks/m7/check_web_mutations.py
```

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
- [ ] **M7 [#7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7)**　已完成索引优化、退化基准和 Wasm CLI 计时。收到 Opus 与 Neon 的评审后，已修正接口通配、输入兼容性和混合端口范围提示，补充了 [JS 与 Native 三版本计时](benchmarks/m7/review.md#三版本复测)。发布版与当前源码在部分诊断和追踪上有已知差异。最终提交仍需按[交接清单](agent.md)验收。
- **M8a 提案**　[双版本对比样例](docs/m8a.md)已可通过 `python3 scripts/check_m8a.py --release` 复跑。对比功能尚未接入 CLI 和工作台。

复现 M7 优化前后的对照需要本地 Git 历史包含 `d73a0ac`。M6.5 以已发布的 [`a91052c`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/a91052c93dd3eb0881a28e608c5b683d1f0d1899) 为重构前的基线。[跨链对照](benchmarks/m7/check_flow.py) 默认逐项核对审计基线 `86319e1` 的报告和预算计数，并检查相对发布版的已知差异。加 `--strict` 可直接与发布版逐字节比较，已知差异会使检查失败。

## 开发笔记与安全设计

- [开发者安全与工程学习笔记](docs/security-learning-notes.md)。可以跟着 [M4 追一次 SSH 丢包](docs/security-learning-notes.md#m4)，再看 [M5 为什么要保留一条「冗余」规则](docs/security-learning-notes.md#m5)，或在 [M6 里对照拓扑和实际路径](docs/security-learning-notes.md#m6)。[M7 审查笔记](docs/security-learning-notes.md#m7) 还原了“比较次数为零，为什么还这么慢”的排查过程。
- [M5 审计记录、验证证据和剩余风险](docs/m5-audit.md)

## 开发与复核

项目使用 AI 辅助编写代码、构造测试和整理审查记录。提交前可复跑单测、独立 Python 对照、浏览器验收和历史版本报告比较。涉及真实网络的变更仍需由管理员结合环境人工复核。已验证的边界和未覆盖的情况见 [M5 审计记录](docs/m5-audit.md) 与 [M7 审查报告](benchmarks/m7/review.md)。

## License

Apache-2.0
