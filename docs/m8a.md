# M8a · 两版 filter 规则对同一批包的影响

用同一批测试包对照修改前后的规则，查看**哪一步首次不同，最后由哪一行决定**。每侧只追踪一张 `filter` 表。结果限于所测包，不推断整机连通性、NAT、动态连接状态或策略是否符合业务要求。

## 复现

下面的命令在源码目录运行。使用 [v0.2.0 附件](release.md)时，将 `moon run cmd/main --` 换成 `moonrun main.wasm --`，保留同版本的示例文件。

```sh
moon run cmd/main -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json
moon run cmd/main -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json --format sarif
```

也可用 `python3 scripts/build_web.py` 构建离线工作台，打开 `_build/web/index.html`，点「双版对比」。选择第 4 个包，从右侧「首次不同」定位到第 6 行，再从「最终裁决」定位到第 8 行。见[双侧回放与导出](../web/README.md#比较两版-filter-规则)。

### 准备自己的输入

`compare LEFT RIGHT PACKETS` 读取两份 UTF-8 规则和一份 UTF-8 JSON 数组，三个路径中最多一个可以用 `-` 从标准输入读取。规则和查询文本开头都允许一个 BOM，计入各自的字节限额。默认 `--family ipv4`，两份 IPv6 规则用 `--family ipv6`。默认 `--format json`，也支持 `--format sarif`。以下是[查询文件](../examples/compare/packets.json)的第 4 个包单独组成的批次。

```json
[
  {"src":"192.0.2.10","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":22}
]
```

- `src` 和 `dst` 为所选地址族的具体地址。`proto` 使用协议名或协议号字符串，如 `"tcp"` 或 `"6"`。TCP、UDP 要同时给出 0–65535 的 `sport` 和 `dport`，其他协议须省略端口。
- `chain` 默认 `INPUT`。可提供实际的 `inIface`、`outIface`。`maxSteps` 默认 10000，范围 1–100000。端口和步数使用无符号十进制整数，不接受小数、指数、字符串或 `null`。拒绝未知字段和重复键。数组保序，重复包单独计数。
- 每侧默认选该文件首张 `filter` 表。可用 `--left-table-index` 和 `--right-table-index` 单独指定，按原文件中**所有表**从 0 开始计数。若 `nat` 在前，紧随其后的 `filter` 序号为 1。越界或指向其他表会拒绝请求。指定序号只影响定位，重复表仍未裁决。
- 两侧都保留整份文件的解析诊断和静态诊断。缺少 `filter`、缺入口链、表不完整或单侧追踪到达步数上限时，保留该侧停止原因和另一侧的完整路径。空文件或只有注释时拒绝请求。

## 先固定输入，再比较结果

每次只比较一对规则文件中的 `filter` 表。两侧使用相同的地址族、入口链、源和目的地址、协议、适用的端口、接口和步数上限。按输入次序为每个包保留两份完整追踪，包括事件、停止原因、停止位置和不确定条件。输入参数无效时单独报告参数错误。

按下表从上到下选择第一项符合的结果。

| 分类 | 判定条件 |
|---|---|
| 未裁决 | 任一侧未得到确定裁决。即使两侧都在同一步因同一原因停止，也保留两侧原因 |
| 裁决改变 | 两侧均有确定裁决，且 `ACCEPT`、`DROP`、`REJECT` 的取值不同 |
| 路径改变 | 裁决相同，执行步骤、停止链或结束方式有变化 |
| 相同 | 所测包的裁决、执行步骤、停止链和结束方式都相同 |

执行步骤逐项比较链名、事件种类（命中、跳过、条件未知、链尾）、动作种类和跳转目标。保留跳过的规则，区分 `JUMP`、`GOTO`。结束方式区分规则直接裁决和入口链默认策略。行列号只用于两侧分别定位。注释、计数器和不改变本次执行步骤的条件改写不会单独引起路径改变。CLI 对确定的放行和丢弃均可返回 0，必须读取实际裁决。

## 第一组验收

用 [ai-order.v4](../examples/ai-order.v4) 作为 A。只把第 6 行的 `-m multiport --dports 22,443,6379` 改为 `--dport 443` 得到 C。四个包均从 IPv4 `INPUT` 进入，源端口 42000，目的地址 `198.51.100.20`。

| 源地址 | TCP 目的端口 | A | C | 预期分类 |
|---|---|---|---|---|
| 203.0.113.9 | 6379 | 第 6 行放行 | 第 7 行丢弃 | 裁决改变 |
| 203.0.113.9 | 443 | 第 6 行放行 | 第 6 行放行 | 相同 |
| 203.0.113.9 | 22 | 第 6 行放行 | 第 3 行默认丢弃 | 裁决改变 |
| 192.0.2.10 | 22 | 第 6 行放行 | 第 8 行放行 | 路径改变 |

管理网段的 SSH 在 C 中依次跳过第 6、7 行，再命中第 8 行。HTTPS 在两侧都只执行一次匹配并立即放行，因此归为相同。结论只覆盖所测的包。

## 边界样例

- 在 A 前面添加一行注释。外部 SSH 的放行位置从第 6 行移到第 7 行，结果仍为相同。
- 同一包从命中 `ACCEPT` 改为入口默认 `ACCEPT`，属于路径改变。把显式 `DROP` 改为 `REJECT`，属于裁决改变。
- 对 TCP 包，跳过的 UDP 规则从 `-j A` 改成 `-j B` 或 `-g A`，两侧最终均由入口默认放行，属于路径改变。
- [Docker 双桥](../examples/docker-bridges.v4) 使用 `FORWARD`、`eth0 → br-app` 和外部 TCP 8080。第 12 行需要连接状态，保留 `uncertainMatch` 和该步的 `unmodeledMatch`。无论另一侧是确定丢弃还是同样未知，均为未裁决。没有状态信息时不推断为新连接。
- 同一文件重复 `*filter` 时，两个表均不能给出确定裁决。按名称查询的 CLI 定位到首表，原因是 `parseErrors`。另一文件若缺少 `COMMIT`，保留它自己的表头位置和 `missingCommit`。即使两边原因不同，分类仍为未裁决。

## 如何读报告

JSON 先看 `summary`。四项之和应等于输入包数。上例四包的汇总如下。

```json
{"undecided":0,"verdictChanged":2,"pathChanged":1,"same":1}
```

| 字段 | 复核方法 |
|---|---|
| `left`、`right` | 各自保留 `sourceUri`、`tableIndex`、`parseDiagnostics`、`diagnostics`。表不存在时序号为 `null` |
| `packets[i]` | `index` 从 0 开始，`classification` 使用汇总中的四种标签。包内的 `left` 和 `right` 各为一份与单包 `trace` 相同结构的追踪 |
| `packets[i].firstDifference` | `index` 为首次不同的零基步骤序号。两侧各有 `kind` 和 `span`。若一侧先结束，对照该侧 `stop` 和另一侧下一步 `step`。仅结束原因或默认裁决改变时，两边都取 `stop`。无位置时 `span` 为 `null` |
| `packets[i].right.outcome` 等 | 读 `verdict` 或停止原因，按 `stopChain` 和 `stopSpan` 定位。位置的行列从 1 开始。未裁决时还可查看最后一步的 `event.reasons` |

当两侧步骤和停止结果完全相同时，`firstDifference` 为 `null`。两侧都遇到相同未知条件时也可能如此，分类仍为 `undecided`。第 4 个包的首次差异是 `index = 0`，两侧均在第 6 行，最终停止位置分别是第 6、8 行。

**未知条件的边界**　比较会检查追踪实际记录的原因。缺入接口与缺出接口会产生首差。对于未建模的扩展，追踪可能只记录模块和选项名。例如只把 `--ctstate NEW` 改成 `--ctstate ESTABLISHED` 时，两侧仍可能只记录 `conntrack` 与 `--ctstate`，因而都未裁决且没有可定位的首差。此时需要核对原规则，不能据此判定两版等价。

**回放定位**　无首差时，工作台从第一个实际步骤开始，零步时显示停止原因。如果共同的最后一步是 `RETURN` 而入口默认策略不同，点击任一侧「首次不同」会同时定位两侧的入口链声明。若一边已停止而另一边仍有步骤，分别定位停止处和对侧的下一步。

SARIF 2.1.0 按左、右组织两个 `runs`。各自的 `properties` 保留 `side`、`sourceUri`、`tableIndex`。每个包每侧各有一个 `TRACE001`，其 `properties` 另含 `packetIndex`、`classification`、`firstDifference` 和单包停止信息。用包序号关联两侧，即使同一文件与自身比较也能区分方向。主位置记录停止处，`codeFlows` 记录逐步事件。零步骤时省略 `codeFlows`。

命令行按主机文件系统规则转换路径。POSIX 文件名中的反斜线写成 `%5C`，Windows 扩展长度路径先去掉前缀再转换盘符或 UNC 主机名。调用[工作台桥](../web/README.md#批量对比请求)时，`sourceUri` 使用 1–128 字符的 ASCII URI 引用，保留已有的合法转义。例如 `左.v4` 写成 `%E5%B7%A6.v4`，文件名中的百分号写成 `%25`。

### 退出码与资源限制

按[命令行优先级](../README.md#如何读追踪结果)，任一文件有解析诊断时输出报告并返回 2。否则任一包未裁决返回 3，再检查任一侧是否达到 `--fail-on` 阈值，达到时返回 1。其余返回 0，包括预期的裁决改变。查询、索引、读取或批量限制错误返回 2，错误写入 stderr，不输出部分报告。

| 入口 | 每侧规则 | 查询列表 | 双侧累计步骤 | 单份输出 |
|---|---|---|---|---|
| CLI | 4 MiB、20000 行 | 1 MiB、1–256 包 | 50000 | 16 MiB，含 stdout 的末尾换行 |
| 工作台 | 256 KiB、2000 行 | 256 KiB、1–64 包 | 30000 | Worker 回复含表选择信息最多 12 MiB。复制和下载的紧凑报告也各限 12 MiB |

判定一条规则或到达一次链尾计一步。单包步数上限分别作用于两侧。整批按两侧实际执行的步骤相加，先触发整批限制时需要缩小批次。输出按 UTF-8 计，SARIF 会重复记录来源和步骤，超限时可使用较短的路径、减少包数或切换到 JSON。工作台另有 10 秒超时和[重试约定](../web/README.md#分析或追踪失败时)。

## 后续实现与验收

[比较核心](../internal/compare/compare.mbt)和[报告组装](../internal/compare/report.mbt)供 [CLI](../cmd/main/main.mbt) 与[工作台桥](../cmd/web/compare.mbt)共用。每次请求先校验整批查询，每个包只构造一次。每侧只解析和静态分析一次，按原始顺序保留诊断。选中表的原始完整性标记随追踪保留。结构化比较在报告渲染前完成，根包[公开接口](../pkg.generated.mbti)不变。

双版报告按片段累计 UTF-8 字节数，整批通过才交给调用方。单包渲染器生成的步骤和 `codeFlows` 直接写入缓冲区，只解析需要补充属性的 SARIF 追踪头。此实现依赖[单包紧凑输出](../report.mbt)中数组的位置。调整字段顺序或空白时，应同时检查[报告组装测试](../internal/compare/report_wbtest.mbt)以及下列脚本，避免丢失步骤或诊断。

```sh
python3 scripts/check_m8a.py --release
python3 scripts/check_m8a.py --target native --release
python3 scripts/check_examples.py --release
python3 scripts/check_web.py
```

- [验收脚本](../scripts/check_m8a.py)保留 `--reference-only`，仅运行单包命令与 Python 分类。默认再检查 18 组双版请求，包括双方分别先停止的场景，以及 7 组左侧 LF、右侧 CRLF 的[词法对照](../examples/tokenization-cases.json)。每侧用 `analyze` 独立核对 JSON 两类诊断与 SARIF 非追踪结果，显式选表也保留整份文件的诊断。另核对每个包的首次不同、事件顺序和源码行列。Native 模式对照 Wasm 的 36 份双版结果。
- [桥接对照](../scripts/check_web.py)检查相同请求的 JS 与 Wasm 报告，双版对照保留 URI。[浏览器测试](../scripts/test_web.cjs)验证两处定位、断网运行、重试与导出。运行条件见[工作台验证](../web/README.md#验证)。
- [示例脚本](../scripts/check_examples.py)复核 A、B、C 各自的追踪和静态诊断。后续为具体包声明预期时，仍要分别报告裁决改变和未知状态。未测地址、端口和连接状态不在结论范围内。
