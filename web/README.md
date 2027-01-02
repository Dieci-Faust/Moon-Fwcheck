# Moon-Fwcheck 离线工作台

[直接打开工作台](https://dieci-faust.github.io/Moon-Fwcheck/) · [保存 v0.3.0 离线版](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.3.0/index.html) · [发布验收与文件校验](../docs/release.md)

工作台是一个独立的 HTML 文件。可以拷到另一台机器上，用支持 Web Worker 的现代浏览器直接打开。运行时不用启动本地服务，也不用安装 Python、Node.js 或 MoonBit。

## 从源码构建

准备好 [MoonBit 工具链](https://www.moonbitlang.com/download/) 和 Python 3.10+，在仓库根目录执行。Windows 可用 `py -3` 替代 `python3`。

```sh
python3 scripts/build_web.py
```

打开 `_build/web/index.html`。这是自动生成的文件，修改源码后重新构建。`web/index.template.html` 仅供打包脚本使用。

需要放到 GitHub Pages 或其他静态站点时，用 `_build/web/` 作为发布目录，只需发布 `index.html`。页面没有外部脚本、字体或 CDN 依赖。托管环境需要允许脚本自身的 SHA-256 哈希和 `blob:` Worker，不要让服务改写内联脚本。点击页面上的「保存离线版」能下载一份只带内置示例的副本。

## 评委 3 分钟验收捷径

**[直接打开范围比较](https://dieci-faust.github.io/Moon-Fwcheck/#range)**，也可从开发源码构建后打开 `_build/web/index.html#range`。[SSH 示例](../examples/range-demo/README.md)使用同一组规则计算四个样本和整个网段。点样本 `.10`，再点区间 `.11–.255`，查看代表包两侧经过的原文行。两段共 255 个来源失去放行。关闭演示回到原先的编辑内容。已发布的 v0.3.0 和 v0.4.0 网页不含此入口。

切换「预算与未知」查看另一组 32 个组合。12 步时新版尚未完成首个未知格，13 步确认两个包新增放行，但仍有 24 个未知。到 41 步，再点 `.2–.3 → 22` 复核收回放行。格中数字是来源与目的端口的组合数。预算不足的格只显示已消耗的步数和中断侧。该演示只使用内置输入，自有规则的范围比较请使用 [CLI](../docs/m12.md)。

[直达第 4 包](https://dieci-faust.github.io/Moon-Fwcheck/#demo)，或点工作台顶栏的「3 分钟演示」（小屏显示「演示」）。也可从「使用说明」启动同一演示。

两版都放行来自 `192.0.2.10` 的 SSH。点右版「首次不同」看第 6 行只匹配 TCP 443，再点「最终裁决」看第 8 行按管理网段放行。改选第 3 包，外部 SSH 的裁决则从 `ACCEPT` 变为 `DROP`。

[查看网页和 VS Code 盾牌的定位演示](../docs/images/ssh-replay.gif)。两端使用同一组示例，互不传输数据。网页验收无需安装扩展。`v0.3.0` 离线版可点「双版对比」手选第 4 包。

「使用说明」还提供 [GitHub 主仓](https://github.com/Dieci-Faust/Moon-Fwcheck)、[VS Code 扩展下载页（Playgrounds v0.12.0）](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.12.0)和[生态说明](../docs/ecosystem.md)的链接。打开这些链接需要联网，分析规则和运行内置演示均可离线完成。

## 三分钟走一遍

1. 打开默认的 [SSH 规则遮蔽](samples/ssh-shadow.v4)。点 `FW001` 定位到第 16 行，点右侧信息图标看原始诊断。第 15 行已放行发往 TCP 22 的包，第 16 行的 `DROP` 就用不上了。
2. 下方播放路径或点某一步，看同一张表中 `INPUT → PUBLIC → ADMIN` 的实际经过。把目的端口改成 `443` 再点「开始追踪」，这回在 `PUBLIC` 链就结束了。改成 `80` 则回落到 `INPUT` 默认的 `DROP`。
3. 用「加载示例」选择[链路循环与孤立链](samples/chain-loop.v4)。红色表示环路，灰色表示从内置入口到不了的链。点击节点回到源文件。图表示表里的跳转关系，具体包会走哪条路要看追踪。
4. 再试「Docker 连接状态未知」。接口已经给定，连接状态仍然未知。页面会停在第 12 行并显示「未裁决」。这里没有可以复制成确定放行或拒绝的答案。

导入自己的 UTF-8 规则时，`.v4` 和 `.v6` 文件名会切换地址族，其他文件沿用当前选择。文本修改后按 Ctrl / ⌘ + Enter 分析。先在拓扑区选表，再选追踪入口链。接口按钮会显示当前生效的入、出接口，可以点开清空。裸片段自动创建的内置链默认 `ACCEPT`。正式表应包含完整链声明与 `COMMIT`。

「复制 JSON」与旁边的下拉菜单提供 JSON / SARIF 复制和下载。剪贴板不可用时可以手动复制。修改数据包参数会清除旧的路径，修改规则会使整个报告失效。浏览器不会自动保存编辑内容。要保留规则，用文件名旁的下载按钮。

### 比较两版 filter 规则

从当前源码构建页面后，点页首「双版对比」即可运行[规则顺序示例](../examples/ai-order.v4)。左版第 6 行放行 TCP 22、443 和 6379，右版只放行 443。四个包中，外部 Redis 和 SSH 改为丢弃，HTTPS 相同，管理网 SSH 的路径改变。

1. 选第 4 个包。点「首次不同」定位第 6 行，左侧命中，右侧跳过。点「最终裁决」，左右两侧分别定位第 6 行和第 8 行。用箭头同步逐步回放，或点任意步骤查看相同序号上的两条规则。路径相同时从首步开始。当首次差异只在默认裁决时，计数器显示「停止」，两边高亮各自的入口链声明。
2. 将两份规则粘贴到编辑器，也可用「从单版载入」复制单版编辑器中的文本。选择共同的地址族，展开「编辑测试包」修改 JSON 数组，按 Ctrl / ⌘ + Enter 或点「对比规则」。修改任一侧、表选择或查询后，两侧旧结果一起失效。返回单版仍可查看先前的单版分析。
3. 初次使用各自第一张 `filter` 表。出现同名表时，可按表头行号分别选择，再运行对比。重复表保持未裁决。没有源码位置时只显示停止原因。连接状态未知时不会推断为新连接。
4. 当前源码的双侧回放区按文件显示解析错误和静态诊断的数量，点击提示可定位到该侧首条诊断。即使选中的 `filter` 路径相同，其他表也可能有解析错误。
5. 双侧回放区可以复制或下载整批 JSON 和 SARIF。报告使用 `left.v4`、`right.v4` 或相应的 `.v6` 作为来源名。报告包括两侧诊断、所有输入包的追踪和首次不同位置。请单独保留实际规则文件和查询数组。结论仅适用于所测包。

### 验收双版诊断

在当前源码构建的工作台里点「双版对比」，保留默认四个测试包。把下方七行全部贴到左版，右版只贴最后三行（从 `*filter` 开始），点「对比规则」。

```text
*raw
:PREROUTING ACCEPT
-A PREROUTING -p tcp --dport BAD -j DROP
COMMIT
*filter
:INPUT ACCEPT
COMMIT
```

两侧所选表的路径一致，汇总显示「相同 4」。左版 `raw` 表里的 `BAD` 仍会触发「有解析错误」。点击「左版解析错误 1 · PARSE006 · L3」应定位左侧第 3 行。把 `BAD` 改成 `443` 后重新对比，解析错误提示应消失。其他静态诊断仍可独立查看。

### 分析或追踪失败时

- 同一份输入重试失败后，页面显示失败状态，保留上一次完整报告、表选择和暂停的追踪步骤。此时复制或下载得到的是上次成功的结果。
- 首次分析失败时可以直接重试。没有完整报告时禁用导出。编辑规则会清除旧报告，修改包参数会清除旧追踪。
- 复制或下载报告失败只提示导出错误。迟到的旧请求或下载错误不会覆盖新结果。
- 同一批对比重试失败时，保留上次成功的两侧路径、计数、选中包和可导出报告。首次失败可直接重试。切换工作模式会取消进行中的计算。显示双侧回放前会核对请求中的包、分类、首差和路径。导出 SARIF 还会对照当前报告的诊断、逐步事件和来源位置，核对失败时停止导出。

## 数据范围和限制

- [构建脚本](../scripts/build_web.py) 按 `CASES` 和 `range_examples()` 的清单打包教学输入。范围演示不内嵌报告。临时粘贴、导入的规则和结果只供当前页面使用。导出的报告可以含有地址、接口名和链名，分享前请自行脱敏。
- 工作台在 Worker 内调用 [MoonBit 桥](../cmd/web/bridge.mbt)，使用 JS 后端复用解析器、分析器、追踪器和报告生成器。分析在本地完成，页面策略禁止脚本发起网络请求。工作台不会模拟主机的真实连接表或完整 NAT 改写。
- 规则最大 256 KiB、2,000 行。每行正文最多 10,238 个 UTF-8 字节，首行计入可选 BOM，行尾 LF 或 CRLF 不计。拒绝孤立 CR、NUL 和无效 UTF-8。表、链、跳转目标、接口以及未建模的选项和模块名最多 128 个码点，不允许控制字符或空白。单版和双版编辑器另拒绝名称中的 `]`。单次计算限时 10 秒，工作线程检查的序列化结果按 UTF-8 计算，最多 12 MiB。更大的文件可改用 [CLI](../README.md#快速开始)。
- 为核对原始换行，优先直接导入文件。粘贴或拖动文本时，页面会检查浏览器提供的内容。若系统或浏览器已把孤立 CR 改成 LF，编辑器无法还原。
- 对比时每侧分别执行规则输入限制。查询列表最多 256 KiB、1 至 64 个包。单包每侧默认上限 10000 步，`maxSteps` 可设 1 至 100000。单侧耗尽步数时保留此前步骤并标记未裁决。双版复制和下载使用紧凑 JSON，最大 12 MiB。两侧整批累计超过 30000 步或报告超限时，请缩小批次后再试。
- [拓扑布局](graph.js) 先在整张表上计算强连通分量和可达性，再限制图形显示到 32 个节点、64 条边。超限会标注子图。命中 `FW008`、解析错误或分析预算上限时，请阅读具体诊断。详见 [M5 审计边界](../docs/m5-audit.md)。

## 桥接协议

唯一导出 `run` 接收 JSON 字符串，返回 JSON 字符串。下面是最小的 TCP 追踪请求。

```json
{
  "family": "ipv4",
  "rules": "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j ACCEPT\nCOMMIT",
  "packet": {
    "src": "203.0.113.9", "dst": "198.51.100.20", "proto": "tcp",
    "sport": 42000, "dport": 443, "table": "filter", "chain": "INPUT"
  }
}
```

省略 `packet` 只做静态检查。`packet.inIface` 和 `packet.outIface` 可选。TCP / UDP 需要两个整数端口，其他协议省略端口。`family` 为 `ipv4` 或 `ipv6`，`format` 默认为 `json`，也可选 `sarif`。正常响应包含 `report` 和 `tables`。规则解析诊断保存在报告中。请求不合法或超出输入限制时返回 `{"error":"…"}`。

当前源码的协议下拉框还支持 AH、DCCP、ESP、GRE、IGMP、IPENCAP、OSPF、SCTP、UDPLITE 和 VRRP。选择这些协议时禁用两个端口输入框。可用 IPv6 点分尾部地址，例如 `::ffff:192.0.2.1`。桥接报告用协议号和规范化的 IPv6 文本表示它们。

遇到同名表时，追踪请求可在 `packet.table` 之外传入 `packet.tableIndex`，对应响应中 `tables` 数组从 0 开始的下标。索引须在范围内且与表名一致。省略时沿用按名称查找首张表的行为。重复表仍然未裁决，页面、JSON 和 SARIF 会标出选中表的起始行。静态诊断和拓扑始终保留全部表。

### 批量对比请求

```json
{
  "operation": "compare",
  "family": "ipv4",
  "left": {"sourceUri": "left.v4", "rules": "*filter\n:INPUT ACCEPT\nCOMMIT"},
  "right": {"sourceUri": "right.v4", "rules": "*filter\n:INPUT DROP\nCOMMIT"},
  "packets": [
    {"src": "192.0.2.10", "dst": "198.51.100.20", "proto": "tcp", "sport": 42000, "dport": 22}
  ]
}
```

- 两侧可分别填写 `tableIndex`，使用各自文件中所有表的从零开始的索引。响应的 `tables` 仅列出 `filter` 表，每项含 `side`、`index`、`name`、`line`，其中 `index` 是原文件的表索引。
- `sourceUri` 须为 1 至 128 个字符的 ASCII URI 引用。中文、空格等按 UTF-8 字节用百分号编码，例如 `dir/%E5%B7%A6.v4`。错误转义会被拒绝。
- `packets` 接受有序数组或该数组的 JSON 文本。界面直接发送文本以检出重复字段，允许文本开头有一个 UTF-8 BOM。可选 `chain`、`inIface`、`outIface`、`maxSteps`，入口链默认为 `INPUT`。每项复用上面的协议与端口约定。无效查询导致整批报错。
- `report.summary` 汇总 `verdictChanged`、`pathChanged`、`same`、`undecided`。每项 `report.packets` 含从零开始的 `index`、`classification`、两侧追踪和 `firstDifference`。找不到不同处时该字段为 `null`。两侧即使因相同原因停止，仍可能都未裁决。
- 指定 `"format": "sarif"` 时，`report.runs` 按左、右排列。`TRACE001` 结果通过 `properties.packetIndex` 关联同一个包，并保留 `side`、`sourceUri`、`tableIndex`、`classification` 和 `firstDifference`。详见 [M8a](../docs/m8a.md)。

### 范围演示请求

该入口只供内置的单链示例使用。规则和查询各允许一个开头的 UTF-8 BOM，均计入字节限额。名称校验沿用 `compare-range`，不会额外拒绝 `]`。界面会先核对各样本和各已判区域的 INPUT 路径、跳过的规则、停止位置和动作字段，再允许选择路径。

内部操作 `range` 收取 `left`、`right` 两份规则原文与 `query` 查询原文，均为字符串。使用全局分区，限制为 IPv4 TCP INPUT、固定目的地址和源端口、最多 256 个来源和 16 个目的端口。查询最多 16 KiB，总预算最多 50,000 步、256 格，报告上限 1 MiB。演示只显示 ACCEPT、DROP 与共享步数中断。响应的 `report` 保留 [范围报告](../docs/m12.md)，额外的 `regions` 按原顺序标明每格的变化类别和组合数。

## 验证

```sh
python3 scripts/build_web.py
node --test web/graph.test.cjs
python3 scripts/check_web.py
```

拓扑测试和桥接对照使用 Node.js 18+。对照脚本将 31 组单版输入（含 14 组词法用例）的 JSON 和 SARIF 与 Wasm 命令行输出逐项比较，忽略不同输入方式产生的来源 URI。另对照 18 组双版输入的 36 份报告，逐侧核对来源 URI。

另有可选的[断网浏览器测试](../scripts/test_web.cjs)。在能加载 `playwright` 的 Node 环境中执行 `node scripts/test_web.cjs`，默认使用 Playwright 的 Chromium，也可用环境变量 `CHROME_PATH` 指定已安装的 Chrome。测试会打开生成的本地文件，禁用网络，检查示例、编辑、定位、轨迹、导入、导出和移动布局。[异常恢复测试](../scripts/test_web.cjs)还模拟渲染中断、缺字段响应、取消后迟到的结果与异步下载失败，核对按钮、暂停步骤、编辑器标记和可导出内容。测试替换了剪贴板写入函数，避免改动系统剪贴板。

断网浏览器测试还覆盖延迟导入、剪贴板授权、键盘定位、窄屏长图和追踪回放等交互。

双版浏览器测试复核了管理网 SSH 的两处定位、左右不同表索引、JSON 和 SARIF 来源、重复字段拒绝、第二侧缺字段或渲染失败、迟到响应、异步下载失败、窄屏布局与返回单版。范围演示另对照五份 JS 和 Wasm 报告及逐格计数，并在浏览器复核 `#range` 直达、三档预算、代表包路径、键盘退出和草稿保留。
