# M8b · 单表策略验证

用事先声明的要求检查一份规则。所有验证只模拟指定地址族的一张 `filter` 表。结论受限于[单包模型](../README.md#输入约定与限制)，不推断真实连接状态、路由、NAT 或服务是否可达。

## 运行和回放

下面的命令在源码目录运行。使用 [v0.2.0 附件](release.md)时，将 `moon run cmd/main --` 换成 `moonrun main.wasm --`。先对照 [A 版](../examples/ai-order.v4) 与 [C 版](../examples/compare/after.v4)，再重放 A 的第一个范围反例。A 的两条验证命令都应返回 4，C 的两条均返回 0。

```sh
moon run cmd/main -- verify examples/ai-order.v4 examples/verify/requirements.json
moon run cmd/main -- verify examples/compare/after.v4 examples/verify/requirements.json
moon run cmd/main -- verify examples/ai-order.v4 examples/verify/ranges.json --mode ranges
moon run cmd/main -- verify examples/compare/after.v4 examples/verify/ranges.json --mode ranges
```

[范围文件](../examples/verify/ranges.json)的最后一条要求如下。它声明 4 个源地址、2 个目的端口，一共 8 个组合。

```json
{"src":"203.0.113.8/30","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[22,23],"expect":"DROP"}
```

在 A 的报告中，`checks[2].counterexample` 为 `0`。读取 `checks[2].regions[0].trace`，代表包是 `203.0.113.8:42000 → 198.51.100.20:22`，第 6 行意外放行。该分区覆盖整个 `203.0.113.8/30` 的 TCP 22。用同一份规则、地址族、入口链、接口和步数限制重放即可。

```sh
moon run cmd/main -- trace examples/ai-order.v4 --src 203.0.113.8 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 22 --max-steps 10000 --format json
```

对比 `traces[0]` 和上述 `trace`，路径和停止位置应一致。其他请求如有接口，要传入 `--in-iface` 和 `--out-iface` 的相应值。单包 `trace` 按表名查找，无法按序号访问第二张同名表。这类表保持未裁决，可用原来的 `verify --table-index N` 核对原因。 接口名以连字符开头时使用等号写法，如 `--in-iface=-eth0`。查询中的 `+` 和 `eth+` 都是实际名字，只有规则中的末尾 `+` 表示前缀匹配。

## M8b.1 具体包

### 判定与边界

每条要求包含具体包、入口链、步数上限和预期。只接受 [`trace_packet`](../trace.mbt) 的规则裁决与默认策略作为实际裁决。精确预期分别比较 `ACCEPT`、`DROP` 和 `REJECT`。禁止放行允许后两者。不能确定裁决时，任何预期都保留未裁决，包括禁止放行。

选表沿用 [M8a](../internal/compare/compare.mbt)。显式表序号从 0 开始，越界或指向其他表是输入错误。按名称找不到表、表不完整、缺少入口、条件未知、单包耗尽步数等情况保留原始追踪、停止原因与位置。单包步数与整批资源限制分开，整批超限不返回部分结论。

### 独立预期与最小回归

先手写[四行策略](../ROADMAP.md#第一轮验收)的期望表。两个包都从 `203.0.113.9:42000` 进入 `INPUT`，目的地址为 `198.51.100.20`。

| TCP 目的端口 | 应有的追踪 | 禁止放行 | 必须 DROP |
|---|---|---|---|
| 22 | 第 3 行规则 REJECT | 符合 | 违反 |
| 23 | 第 2 行默认 DROP | 符合 | 符合 |

两种要求只改变判断，不能改变追踪。按[四包顺序](../examples/compare/packets.json)要求丢弃、放行、丢弃、放行。A 应在第 1、3 包违反，B 仅第 3 包违反，C 全部符合。管理网 SSH 在 A 与 C 的停止行分别为 6 和 8。另用 [Docker 第 12 行](../examples/docker-bridges.v4#L12)检查未知状态。对反例重放单包追踪，比较裁决、停止位置和步骤。

### 兼容性与复测

校验在内部 MoonBit 包中完成。保留根包接口、原始单包追踪和 `compare` 输入契约。执行 `moon test internal/verify`，核对根包接口与 `a91052c` 一致，并按[依赖与体积基线](ecosystem.md#体积与依赖验收)检查交付产物。

## M8b.2 命令行和 JSON

### 输入

`verify FILE REQUIREMENTS` 读取一份规则和一份 JSON 数组。每项沿用[单包查询](m8a.md#准备自己的输入)，另加必填的 `expect`，只接受 `ACCEPT`、`DROP`、`REJECT` 或 `NO_ACCEPT`。新字段只用于 `verify`。默认选 IPv4 和第一张 `filter` 表，可用 `--family ipv6` 和 `--table-index N` 指定。最多一份输入用 `-` 从标准输入读取。 表序号按十进制读取，允许前导零，`--table-index 00` 与 `--table-index 0` 等价。

### 报告与退出码

输出紧凑 JSON，保留 `sourceUri`、`family`、`tableIndex`、完整文件的 `parseDiagnostics` 和 `diagnostics`。按输入顺序在 `checks` 中保留每项的零基 `index`、`expect`、`actual`、`status`、`maxSteps` 和原始 `trace`。未裁决时 `actual` 为 `null`，原因见 `trace.outcome`。汇总 `summary` 按 `satisfied`、`violated`、`undecided` 计数。

两种模式仅在有以下前提时输出 `checks[i].assumptions` 字符串数组。它按表中顺序列出适用项，提醒读者核对模拟条件。它不改变裁决或退出码。

| 值 | 触发条件 |
|---|---|
| `implicitDefaultAccept` | 至少一次追踪使用了裸规则片段推定的默认 ACCEPT。显式声明的 ACCEPT 不触发 |
| `inputWithOutputInterface` | 从 INPUT 开始且查询指定了出接口 |
| `outputWithInputInterface` | 从 OUTPUT 开始且查询指定了入接口 |
| `literalInterfacePlus` | 查询中任一接口名以 `+` 结尾 |

接口提示取决于查询本身，即使范围预算已用尽也会保留。模拟器使用提供的接口值，不判断该组合在真实路径中能否出现。

按下表从上往下取第一个适用的退出码。范围模式把 `UNKNOWN` 计作未裁决，资源预算耗尽后的处理见下文。

| 退出码 | 含义 |
|---|---|
| 2 | 参数、读取、输入格式、硬性限额或规则解析错误。规则解析诊断随报告返回，其他错误不输出部分报告 |
| 4 | 至少有一条要求确定违反，即使另有未裁决项 |
| 3 | 有未裁决项且没有确定违反 |
| 1 | 全部符合，但静态发现达到 `--fail-on` 指定的阈值 |
| 0 | 全部符合，未触发阈值 |

### 验收与兼容

最小失败用例是同一 TCP 22 包写两次，仅改变 `expect`。应保序返回一项符合、一项违反，退出 4。对照前述手写预期表，使用原 `trace` 命令逐条重放反例，比较 Wasm 和 Native 的完整 JSON 与退出码。空数组、字段误拼、重复键、错误预期及错误类型须拒绝，能定位到条目的错误指明零基序号。

复用[规则文件限制](../README.md#输入约定与限制)、单包校验和 JSON 追踪格式。要求文件最多 1 MiB，允许开头有一个 UTF-8 BOM。具体包模式每批 1 至 256 项，合计超过 50,000 步时拒绝整批。两种模式只输出 JSON，含末尾换行最多 16 MiB。单包 `maxSteps` 默认为 10,000，可指定 1 至 100,000。 `maxSteps` 约束一次追踪，调高它不会增加整批的 50,000 步。任一模式报告超过 16 MiB 时，整批退出 2，标准输出为空。即使前面的要求已有反例，也须保留输入、拆小批次并重跑。

## M8b.3 有限范围

### 声明范围

`verify FILE REQUIREMENTS --mode ranges` 为整批要求显式选择范围模式。每批 1 至 16 项。每项与具体包一样声明入口、接口、具体协议和预期，允许 `src`、`dst` 使用同一地址族的 CIDR 或单个地址，TCP/UDP 的 `sport`、`dport` 可用整数或两个整数构成的闭区间。未指定接口表示信息缺失。其他协议省略端口。原有具体包模式不接受范围。 非对齐 CIDR 会按掩码清除主机位，如 `203.0.113.9/30` 表示 `203.0.113.8` 到 `203.0.113.11`。

### 为什么可以追踪代表包

[分区器](../internal/verify/partition.mbt)从指定入口沿可执行的 `Jump` 和 `Goto` 收集规则。返回只会回到已访问的链。先按单包语义规范化协议，再检查地址、端口、取反和固定接口。只有确定与整个请求不相交的规则才能因条件不符被排除。歧义字段不能单独排除匹配。对缺失接口或未建模条件，保留可能触发未裁决的分界。

不会沿非法目标或不能执行的跳转进入子链。覆盖整个请求且终止当前链的规则之后也无需再切分。`Jump` 成功返回后可执行下一条，`Goto` 返回时则离开当前链。这里仅排除能确定无关的切点，不追求最少分区。

对可能匹配的规则，分别检查源地址、目的地址、源端口、目的端口四个轴。将每段匹配区间与声明范围求交，在交集起点和终点之后切分，终点已达声明上界时不取后继。每个轴上相邻切点之间，任意两个值对各段区间的归属相同。多段端口集合是各段的并集，取反也保持恒定。入口和接口固定，未建模字段沿用[追踪器](../trace.mbt)的未知处理。

因此在四个轴的子区间组成的每个矩形中，从同一入口执行的每一步都有相同匹配结果、跳转、返回和停止条件。用各轴下端点组成的包重放即可。按源地址、目的地址、源端口、目的端口的顺序遍历，不展开全部地址或完整笛卡尔积。超过每条要求 256 个分区的部分按剩余区间记录。整批 50,000 步耗尽后，其余区域也保留为未知。单包 `maxSteps` 导致的未裁决另有原始追踪。

范围模式按输入顺序共享整批步数。前一项用完预算时，后面的要求可能完全没有追踪。若把一步就能发现的违反放到耗尽预算的要求之前，整批退出码可从 3 变成 4。已发现的违反优先于未知。重要要求可先查或单独运行。追踪因整批剩余步数不足而中断时标记 `stepBudget`，不返回无法按声明参数重放的半条路径。

筛选只影响分区，执行追踪时仍使用原表。例如 `INPUT` 默认丢弃，另有 128 条丢弃 UDP 奇数目的端口 1 至 255 的规则。验证 TCP 目的端口 0 至 256 时，一个分区就够，追踪仍记录跳过 128 条规则和到达链尾的 129 步。换成 UDP 后，257 个分区中的最后一个因限额保留为未知。见[预算回归](../internal/verify/range_wbtest.mbt)。

### 判断与报告

每条要求的 `context` 记录入口链、规范化的协议和接口假设。`regions` 列出不重叠的分区。每个分区由 `src`、`dst`、`sport`、`dport` 的闭区间端点表示，非 TCP/UDP 的两个端口区间为 `null`。已追踪分区有 `status`、`actual`、`trace`。因预算无法完成追踪的分区标记 `undecided`，`actual` 和 `trace` 为 `null`，`reason` 区分 `regionLimit` 与 `stepBudget`。违反分区中的追踪即反例。

每项 `checks[i]` 保留 `index`、`expect`、`maxSteps`、`status`、`regions` 和 `counterexample`。存在确定违反时为 `VIOLATED`，`counterexample` 是第一条违反分区的零基序号。其余情况下反例为 `null`，仅完整覆盖且全部符合才为 `PROVEN`，否则为 `UNKNOWN`。汇总按 `proven`、`violated`、`unknown` 统计要求条数。沿用具体包的文件诊断、报告字节上限和退出码。

### 独立对照与最小用例

先在 Python 中独立枚举[16 个组合](../ROADMAP.md#范围验证的判定规则)。A 的 4 个违反组合都来自第二个网段访问 22，C 的 16 个组合均符合。最小回归用一个闭区间，只在最右端违反要求，漏掉该端点会错误地返回 `PROVEN`。另查分区互斥、并集覆盖、IPv6 进位、否定条件、跨链返回、未知和违反并存、资源耗尽。只扩展内部包和验证命令，保留具体包模式、根包和既有三个命令。

## 本地验收

```sh
moon test internal/verify
moon test cmd/main
python3 scripts/check_m8b.py --release
python3 scripts/check_m8b.py --target native --release
python3 scripts/test_m8b_mutations.py
python3 scripts/check_m8b_mutations.py
```

[命令行对照](../scripts/check_m8b.py)逐条核对预期、原始追踪、全文件诊断和退出码。另查 256 个包成功、257 个包拒绝以及两种模式下 50,000 步与 50,001 步的差异。[范围模型](../scripts/check_m8b_ranges.py)对小范围逐点确认每个组合恰好落入一个分区，对 IPv6 `/63` 检查两个 `/64` 的端点，完整回放全部违反分区，并按每条要求的裁决种类、结果及停止行抽查其余分区。Native 模式把 13 份具体包和 15 份范围报告与 Wasm 比较，要求 JSON 类型、字段值和退出码一致。 另测 16 MiB 报告字节边界、输入行宽和要求顺序。详见[修复复测](m8b-retest.md)。

[反向检验](../scripts/check_m8b_mutations.py)在独立临时目录里一次只改一处源码，分别用指定的 MoonBit 用例或真实 CLI 验证错误能被检出。编译失败、超时、用例缺失或其他异常不会算作检出。运行前后都要通过正常对照。2026-12-23 本地检出 14/14，包含审计中漏掉的入口链、选表、解析诊断、符合分区的追踪步骤、包数上限和范围步数上限。这是定向回归结果，覆盖范围限于这些变异。

使用与[稳定基线](ecosystem.md#体积与依赖验收)相同的 Windows MoonBit `0.1.20261126`、发布模式和调用方入口，分别在稳定标签的干净归档与开发源码副本中重建，记录未压缩的字节数。

| 产物 | M8a.1 | M8b 开发版 |
|---|---:|---:|
| 独立 IP 区间调用方，Wasm | 21,901 | 21,901 |
| 同一调用方，JS | 48,001 | 48,001 |
| Wasm 命令行 | 691,381 | 739,365 |
| 工作台 JS 桥 | 1,325,633 | 1,326,925 |
| 离线 HTML | 1,473,322 | 1,475,503 |

新增验证逻辑只接入命令行。与 M8a.1 相比，Wasm 命令行增加 47,984 字节。共用输入检查、追踪和工作台导入也有改动，JS 桥增加 1,292 字节，HTML 增加 2,181 字节。根包接口与 `a91052c` 一致。两种模式都会保留整批追踪和最终字符串，单条追踪及诊断先序列化再检查字节数。范围模式按表建立分区索引，逐条要求收集相关切点。单包追踪只在本次调用中复用跳转目标。报告字节上限不限制进程峰值内存或耗时。远端提交、三平台与部署状态以[交接记录](../agent.md#接手状态)为准。
