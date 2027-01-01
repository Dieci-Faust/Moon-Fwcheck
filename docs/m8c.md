# M8c · 追踪入站首包的目的改写和过滤路径

**[v0.3.0 命令行](release.md) · [Issue #16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) · 技术验收 4/4**　`trace-path` 已接入命令行。[`518ee12`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/518ee12acb0f5450b0ba99b2dfac22da41009463) 已通过[本地验证](#m8c4-独立验收)和[三平台与 Pages 验收](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777)。已发布的 `v0.2.0` 附件不含此命令。

```sh
moon run cmd/main -- trace-path examples/path/ingress.v4 examples/path/local.json
moon run cmd/main -- trace-path examples/path/ingress.v4 examples/path/forward.json
```

先看 `ignoredTables`，再读顶层 `verdict` 与 `stop`。例如第二条命令返回 `ACCEPT`，停止在 `filter/FORWARD` 第 9 行。`nat.rewrite.before` 和 `nat.rewrite.after` 给出第 3 行改写前后的包，`routing` 说明为何转发，`filter.packet` 还带有出接口。

## 一个目的端口，两次判断

客户端连接 `198.51.100.9:443`，端口转发规则把目的改为 `198.51.100.20:8080`。按原包查过滤表会错过只匹配 8080 的规则。要解释过滤结果，需要知道改写是否发生、路由把改写后的包交给哪条链，以及那条链实际收到的地址、端口和接口。

首版只推演一个 IPv4 TCP 或 UDP 入站包。调用方声明它是新连接的首包，提供原始包和**目的改写之后**的路由决定。模型固定为下列三步。

1. 在 `nat/PREROUTING` 应用第一条能确定命中的单目标 DNAT，或确认目的保持原样。
2. 核对调用方给出的路由是否适用于此时的目的地址。
3. 本机接收走 `filter/INPUT`，转发走 `filter/FORWARD`，只执行其中一条路径。

结论只描述给定前提下这两个表的处理。模型不读取主机路由、连接跟踪或内核规则。它假设其他钩子不改变所测包或阻止执行，且指定映射可用。暂不覆盖 IPv6、OUTPUT、本机发包、已有连接、回程、SNAT、地址池、端口分配冲突、策略路由推导、批量验证和工作台。过滤表的 ACCEPT 不证明目标服务可用。

## 两条手写预期

[十行规则](../examples/path/ingress.v4)只用于离线推演。第 3 行匹配从 `eth0` 进入、目的为 `198.51.100.9:443` 的 TCP 包。第 8 行允许本机 SSH，第 9 行允许转发到指定地址的 TCP/8080。两个过滤入口均默认 DROP。两份查询都从 `203.0.113.9:42000` 发出。

| 查询 | NAT 路径，表序号 0 | 路由采用的目的 | 过滤路径，表序号 1 | 总步数 |
|---|---|---|---|---:|
| [本机接收](../examples/path/local.json) | 跳过第 3 行，在第 2 行声明的链尾按默认 ACCEPT 继续 | `198.51.100.9:22`，本机 | INPUT 第 8 行 ACCEPT | 3 |
| [容器转发](../examples/path/forward.json) | 第 3 行命中 DNAT，将 `198.51.100.9:443` 改为 `198.51.100.20:8080` | `198.51.100.20:8080`，经 `br-app` 转发 | FORWARD 第 9 行 ACCEPT | 2 |

反例只改变转发查询中的路由。将 `route` 换为 `{"kind":"local","dst":"198.51.100.20"}`，把 `maxSteps` 提到 3。改写仍发生，但 INPUT 跳过第 8 行，在第 6 行的默认策略处 DROP。若保留原来两步上限，结果应为步数耗尽，不能提前返回 DROP。

### 用原单表命令复核两段

第一条命令把改写前的包交给单表追踪器，在第 3 行得到 `uncertainMatch`，退出 3。第二条使用已改写的包，在第 9 行得到 ACCEPT，退出 0。第二条的 `--max-steps 1` 取自转发示例的 `nat.stepsRemaining`。

用原包、只改地址的包、只改端口的包分别重放 FORWARD，三者都会跳过第 9 行，在第 7 行默认 DROP。复核这些反例时用充足的步数，上限 1 步只能看到跳过规则。

```sh
moon run cmd/main -- trace examples/path/ingress.v4 --table nat --chain PREROUTING --src 203.0.113.9 --sport 42000 --dst 198.51.100.9 --dport 443 --proto tcp --in-iface eth0 --format json
moon run cmd/main -- trace examples/path/ingress.v4 --table filter --chain FORWARD --src 203.0.113.9 --sport 42000 --dst 198.51.100.20 --dport 8080 --proto tcp --in-iface eth0 --out-iface br-app --format json --max-steps 1
```

## 输入与报告

`trace-path FILE QUERY` 读取一份规则与一个 JSON 对象。规则文件和查询至多一个从 `-` 读取。报告仅支持 JSON，可显式指定 `--format json`。沿用[规则文件的原始字节限制](usage.md#输入约定与限制)，查询至多 1 MiB，开头可有一个计入限额的 UTF-8 BOM。拒绝重复键、未知字段、显式 `null` 及错误类型。查询不接受 `chain`、表序号、`expect` 或范围。

```json
{
  "firstPacketOfNewConnection": true,
  "packet": {
    "src": "203.0.113.9", "sport": 42000,
    "dst": "198.51.100.9", "dport": 443,
    "proto": "tcp", "inIface": "eth0"
  },
  "route": {"kind": "forward", "dst": "198.51.100.20", "outIface": "br-app"},
  "maxSteps": 2
}
```

| 字段 | 约定 |
|---|---|
| `firstPacketOfNewConnection` | 布尔值。省略或为 false 时停止推演，分别说明缺少前提或连接场景超出范围。即使为 true，也不能据此判定 `--ctstate` 或 `--state` |
| `packet` | 必填。按[单包解析](../internal/compare/input.mbt)校验具体 IPv4 地址、协议和 0–65535 的整数端口。`proto` 是字符串，规范化后只允许 TCP 或 UDP。端口 `sport` 与 `dport` 均必填。可选入接口 `inIface`，不在这里接受出接口或步数 |
| `route` | 可省略，执行到路由阶段才会需要。若给出，必须有 `kind` 与单个 IPv4 地址 `dst`。仅允许 `local` 或 `forward`。本机路由不得带 `outIface`，转发路由可带出接口。接口名按字面解释 |
| `maxSteps` | 单个正十进制整数，默认 10,000，范围 1–100,000。两表共享。每次评估规则或到达链尾各计一步，DNAT 改写与路由核对不额外计步 |

报告按 UTF-8 输出单个紧凑 JSON 对象，含末尾 LF 最多 16 MiB。以下字段适用于确定裁决和未裁决两类结果。

- `sourceUri`、`family`、`parseDiagnostics`、`diagnostics` 保留来源、地址族与全文件诊断。`query` 使用规范化的地址、协议、有效步数上限和输入时的短字段名。缺省的首包声明、路由和接口仍省略。`stepsUsed` 与 `stepsRemaining` 的和等于 `query.maxSteps`。
- `ignoredTables` 按原文件顺序列出 `nat` 和 `filter` 之外的所有表，每项包含 `table` 与零基 `tableIndex`，无其他表时为 `[]`。即使首包前提不成立也列出。它只说明模型范围，不判断这些表是否会改变包或裁决。例如在示例开头插入能丢弃该包的 `raw` 表，结果仍为两表模型内的 ACCEPT，报告会带 `[{"table":"raw","tableIndex":0}]`。
- `nat`、`routing`、`filter` 未进入时为 `null`。两张表的报告沿用单表追踪字段，新增文件中的零基 `tableIndex` 和该段结束后的 `stepsRemaining`。缺表或重表时表号为 `null`。
- `nat.result` 是 `unchanged`、`dnat`、`drop` 或 `unknown`。只有前两种有 `outputPacket`。仅在确认改写时，`nat.rewrite` 含链名 `chain`、位置 `span`、改写前后包 `before` 和 `after`。保留原单表 `steps` 和 `outcome` 以便对照，因此成功改写时仍能看到单表的 `uncertainMatch`。判断是否改写看 `nat.result`。
- `routing.dst` 是实际送到路由阶段的目的地址，`routing.route` 是给定路由。只有两者匹配时才有 `routing.entryChain`。
- `verdict` 仅在确有终止裁决时为 `ACCEPT`、`DROP` 或 `REJECT`，其余为 `null`。`stop.stage` 为 `entry`、`nat`、`routing` 或 `filter`。`stop.reason` 记录原因，无法定位的 `chain` 和 `span` 为 `null`。未知时保留已走的步骤。支持用同一文件与报告中的 `query` 重放全程，按相同步数核对停止位置。
- 用原 `trace` 回放过滤段时，要求文件有唯一显式的 `*filter`，`nat.stepsRemaining` 大于零，且过滤段没有停在 `missingSeparator`。把这份余额交给 `--max-steps`，同时使用 `filter.packet` 和 `filter.entryChain`。即使 `steps` 为空，也可复核缺入口、缺 COMMIT 或解析错误。余额为零、重复表、隐式表或词元缺分隔时只重放全程。旧入口不接受零步，且允许裸片段，不做路径特有的分隔检查。
- 沿用追踪命令的退出优先级。参数、读取、输入格式或硬限额错误退出 2 且不输出部分报告。规则存在解析诊断时报告保留诊断，退出 2 优先。其余情况下未裁决退出 3，确定裁决退出 0，包括 DROP 和 REJECT。首版只输出 JSON，不接入静态阈值或预期判定。

### 从报告重放

在仓库根目录运行以下命令。Python 从第一份报告中提取查询，第二次调用从标准输入读取它。使用同一个规则路径可以保留相同的 `sourceUri`。

```sh
moon run cmd/main -- trace-path examples/path/ingress.v4 examples/path/forward.json | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["query"]))' | moon run cmd/main -- trace-path examples/path/ingress.v4 -
```

## 实现边界

### M8c.1 保留目标证据

当前[选项解析](../parser_options.mbt)对不支持的选项只记录名字，[公开规则类型](../pkg.generated.mbti)未保存 DNAT 目标参数。[单表追踪](../trace.mbt)可在这类规则处停为 `UncertainMatch`。改变目的、重复参数和缺值可能产生完全相同的单表 JSON。仅凭 `Jump("DNAT")` 或最终报告无法可靠还原改写。

最小失败组从第 3 行的目标 `198.51.100.20:8080` 出发。分别保留原值、改为 `198.51.100.21:8081`、删掉参数值、重复同一个选项和值。旧入口对这四例的输出相同。新入口必须提取前两个不同的改写目标，并将后两例标为不支持。核对 NAT 阶段时先不提供路由，避免把错误归因于后续分流。

[目标识别](../internal/path/evidence.mbt)在同一份已校验的源文本上复用 `lex_iptables` 和 `parse_iptables_v4`。按原表序号、链名和规则起始位置核对最后一个追踪事件，保留行首计数器和 `-I` 的真实位置。关联不唯一时保持未知。引号内的注释不会被当作动作。

首轮只接受单一目标形式 `-j DNAT --to-destination A[:P]`，目标部分位于规则末尾且不带引号。`A` 为单个 IPv4 地址，`P` 为 1–65535 的单个十进制端口，不带前导零。指定端口时规则须无歧义地限定 TCP 或 UDP。缺值、重复、范围和额外映射选项均不能触发确定改写。与用户链同名或使用 `-g DNAT` 时不得按扩展执行。保留现有用户链解析优先级。

### M8c.2 串联三个阶段

| 到达位置 | 处理及停止条件 |
|---|---|
| 入口 | 先校验输入并保留全文件诊断，再检查首包前提。缺少声明停在入口，记录 `missingFirstPacket`。声明为 false 时为 `unsupportedConnection` |
| 进入表 | 每次进入时检查显式表头、表唯一性、COMMIT、解析错误和显式入口声明。分别用 `implicitTable`、`duplicateTable`、`missingCommit`、`parseErrors`、`missingEntryChain` 等报告原因。缺表为 `missingTable`。不会推定默认 ACCEPT。其他表不参与执行，报告表号沿用原文件顺序 |
| 规则分隔 | 两张表按实际执行顺序检查。若双引号闭合后或独立的 `!` 后紧跟另一词元，如 `"tcp"--dport`、`!-s`，停在首条此类规则之前，记 `missingSeparator`。即使单表入口会跳过或命中该行，也只保留此前的步骤和剩余预算。该行不扣步，不使用后续改写或裁决。未到达的规则不影响结果。部分离线转换器接受闭引号后紧接选项，本入口有意采用更保守的约定 |
| PREROUTING | 只传入入接口。复用单表的确切不匹配、跳转、返回、循环与未建模条件语义。只有原追踪的停止规则与已验证目标唯一对应、匹配无歧义、唯一未知来自该目标选项且所需接口已知时，才在新入口解释这一事件为 DNAT。存在其他不确定条件时优先保留原原因。若失败仅因目标，裸 `-j DNAT` 的 `UnmodeledTarget` 和选项缺值的 `UncertainMatch` 均归为 `unsupportedDnat`，保留原始事件 |
| NAT 终止 | 命中 DNAT 后更新目的地址和可选端口，源、协议与未指定的端口不变，退出整次 NAT，不能回到调用者再改一次。显式或默认 ACCEPT 只表示原包继续。默认策略 DROP 在此终止。命中 NAT 表内规则的 `-j DROP` 或 `-j REJECT` 时，原始 `nat.outcome` 保留单表裁决，`nat.result` 为 `unknown`，顶层 `verdict` 为空，停在 `unsupportedNatAction`。其他未建模目标保留原原因 |
| 路由 | 仅在有后续包时核对。缺失为 `missingRoute`，地址不符为 `routeDestinationMismatch`。保留 NAT 证据，过滤段为空。禁止根据是否改写或目的地址外观推断路由 |
| 过滤 | 使用改写后的包。本机只传入入接口，转发才可传出接口。接口缺失仅在实际规则需要且其他条件未排除时产生未知，沿用 `+` 的空前缀语义。PREROUTING 与 INPUT 不提供出接口。若共享子链需要比较具体出接口，沿用单表的 `uncertainMatch`，不把缺失值当成空字符串。未建模的状态匹配保持未知。最终裁决来自此段或更早的明确丢弃 |
| 步数耗尽 | 先处理最后一步已产生的动作。若还需评估规则或链尾，记 `stepLimit` 和下一位置。NAT 结束后即使剩余为零也可核对路由，但不能在过滤表重新获得预算。此时若入口有效，过滤段记空步骤、`stepLimit` 及下一位置，区别于路由未决时的 `null` |

### M8c.3 兼容与回放

命令只接入 CLI。[根包接口](../pkg.generated.mbti)与 `v0.1.0` 一致，新增[内部包接口](../internal/path/pkg.generated.mbti)。[共享词法器](../lexer.mbt)已修正垂直制表符、换页符和引号内转义，见[输入约定](usage.md#输入约定与限制)。这些输入也会影响旧命令与工作台。单表追踪本身的动作和接口逻辑保持不变。历史版本的[导出清单](../benchmarks/m7/check_equivalence.py)与 [Native 探针](../benchmarks/m7/native.py)共用 `CLI_HELPERS`。后续新增依赖根包的 CLI 内部包时同步更新。

### M8c.4 独立验收

[MoonBit 路径回归](../internal/path/path_wbtest.mbt)固定两条样例及反例。[Python 模型](../scripts/check_m8c.py)独立求值手写映射、路由与过滤条件。对照 2 个端口（22、443）× 2 个路由方向 × 2 个入接口（eth0、eth1），每次路由绑定手算的 NAT 输出地址，转发固定 `br-app`，上限 10 步。核对包、逐步事件、停止行和剩余预算。实测 2 组 ACCEPT，其余 6 组 DROP。

同一入接口和目的端口各配两种路由，这是在检验调用方改变前提时的推演。比如从 `eth1` 进入的 TCP/22，给定本机路由会停在 INPUT 第 6 行，给定转发路由会停在 FORWARD 第 7 行，两者均为默认 DROP。仅比较最终裁决无法验证走过哪条链。

| 额外对照 | 要捕获的错误 |
|---|---|
| 不带端口的目标、UDP 单端口、两条重叠 DNAT、子链 DNAT 后调用者另有匹配 | 丢失原端口、协议串用、后命中覆盖前命中、改写后错误返回 |
| 原包、只改地址、只改端口分别手动送进 FORWARD | 三种均应跳过第 9 行，由第 7 行默认 DROP。误用任一旧字段都应被检出 |
| 地址仍为改写前的路由、缺路由、缺出接口、入接口确定不符 | 路由错误不执行过滤。缺出接口且其他条件匹配时在第 9 行未知。明确不符不能变成未知 |
| 链名冲突、同名表、表次序颠倒、伪装为目标的注释、歧义选择器、缺值和重复目标 | 不按名字猜测扩展或表号，不使用第一项或最后一项猜测目标 |
| 非首包、缺首包声明、状态匹配、缺 COMMIT、链循环 | 不把未知当作原样继续或确定放行。区分规则解析错误与输入错误 |
| 本机 3 步对 2 步，转发 2 步对 1 步 | 恰足时裁决，少一步时在过滤入口停止。不得重置预算或把 DNAT 算作两步 |
| 子链 `-j` 与 `-g` 分别遇到 RETURN | 逐一核对从 1 步到终止后多 1 步的路径。前者回到调用处执行 DNAT，最终 ACCEPT。后者按入口策略继续处理原包，最终 REJECT |
| 被跳过的黏连选择器、过滤子链中带计数器的插入规则 | 已访问的歧义规则阻止后续改写或确定裁决。停止位置指向原指令，计步只涵盖可信的部分 |

在仓库根目录运行以下命令。Native 模式同时构建 Wasm，比较两端完整报告和退出码，并在两端分别执行全程重放与过滤段回放。只测 Wasm 时可省略 `--target native`。

```sh
moon test internal/path cmd/main
python3 scripts/check_m8c.py --target native --release
python3 scripts/check_m8c_mutations.py
```

`518ee12` 验收时，Windows 与 WSL Ubuntu 的 Native 和 Wasm 各对照 85 份报告，内容和退出码均一致。当前脚本用[共享词法表](../examples/tokenization-cases.json)逐项检查 LF 和 CRLF，新增 7 份报告，共 92 份。每端全程重放 91 组，用单表命令另查 52 个过滤段。最后一份用 25,460 步测试 16 MiB 输出边界，含末尾 LF 恰好达标，多 1 字节时退出 2 且标准输出为空。

[定向变异](../scripts/check_m8c_mutations.py)覆盖地址和端口、分链、提前放行、未知转放行、预算、路由及改写证据、分隔与转义、NAT 动作、目标端口和重复选项、忽略表清单和显式空表。18 项均触发指定 MoonBit 断言，前后各 65 项路径和 CLI 测试通过。编译失败、进程异常和超时不计为检出。详见[外审复测](m8c-review.md#外审复测)。

按[体积与依赖约定](ecosystem.md#体积与依赖验收)在 Windows MoonBit `0.1.20261126` 发布模式复测。下表为未压缩字节数，`97853e7` 和 `v0.2.0` 的结果相同。

| 产物 | M8b 与 v0.2.0 | M8c 开发版 |
|---|---:|---:|
| 独立 IP 区间调用方，Wasm | 21,901 | 21,901 |
| 同一调用方，JS | 48,001 | 48,001 |
| Wasm 命令行 | 739,365 | 770,598 |
| 工作台 JS 桥 | 1,326,925 | 1,326,717 |
| 离线 HTML | 1,475,503 | 1,475,292 |

Wasm 命令行增加 31,233 字节。共享词法变更也影响工作台产物。报告限额约束输出大小。解析后另做一次词法分析。遇到缺分隔的规则时，按此前已用步数再次追踪以提取可信步骤。序列化时仍会在内存中保留追踪与报告片段，未测峰值内存。三平台 CI 仅验证离线模型。[M9 的三例内核试验](m9.md#内核试验先选三例)尚未执行，独立样本评测留给 [M10](history/roadmap.md#集成与独立验证)。

[语义参考与适用范围](ecosystem.md#语义依据与参考实现) · [路线图](history/roadmap.md#m8c--给多表追踪单独的入口)
