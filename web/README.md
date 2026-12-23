# Moon-Fwcheck 离线工作台

[直接打开工作台](https://dieci-faust.github.io/Moon-Fwcheck/) · [保存 v0.1.0 离线版](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.1.0/index.html) · [发布验收与文件校验](../docs/release.md)

工作台是一个独立的 HTML 文件。可以拷到另一台机器上，用支持 Web Worker 的现代浏览器直接打开。运行时不用启动本地服务，也不用安装 Python、Node.js 或 MoonBit。

## 从源码构建

准备好 [MoonBit 工具链](https://www.moonbitlang.com/download/) 和 Python 3.10+，在仓库根目录执行。Windows 可用 `py -3` 替代 `python3`。

```sh
python3 scripts/build_web.py
```

打开 `_build/web/index.html`。这是自动生成的文件，修改源码后重新构建。`web/index.template.html` 仅供打包脚本使用。

需要放到 GitHub Pages 或其他静态站点时，用 `_build/web/` 作为发布目录，只需发布 `index.html`。页面没有外部脚本、字体或 CDN 依赖。托管环境需要允许脚本自身的 SHA-256 哈希和 `blob:` Worker，不要让服务改写内联脚本。点击页面上的「保存离线版」能下载一份只带内置示例的副本。

## 三分钟走一遍

1. 打开默认的 [SSH 规则遮蔽](samples/ssh-shadow.v4)。点 `FW001` 定位到第 16 行，点右侧信息图标看原始诊断。第 15 行已放行发往 TCP 22 的包，第 16 行的 `DROP` 就用不上了。
2. 下方播放路径或点某一步，看同一张表中 `INPUT → PUBLIC → ADMIN` 的实际经过。把目的端口改成 `443` 再点「开始追踪」，这回在 `PUBLIC` 链就结束了。改成 `80` 则回落到 `INPUT` 默认的 `DROP`。
3. 用「加载示例」选择[链路循环与孤立链](samples/chain-loop.v4)。红色表示环路，灰色表示从内置入口到不了的链。点击节点回到源文件。图表示表里的跳转关系，具体包会走哪条路要看追踪。
4. 再试「Docker 连接状态未知」。接口已经给定，连接状态仍然未知。页面会停在第 12 行并显示「未裁决」。这里没有可以复制成确定放行或拒绝的答案。

导入自己的 UTF-8 规则时，`.v4` 和 `.v6` 文件名会切换地址族，其他文件沿用当前选择。文本修改后按 Ctrl / ⌘ + Enter 分析。先在拓扑区选表，再选追踪入口链。接口按钮会显示当前生效的入、出接口，可以点开清空。裸片段自动创建的内置链默认 `ACCEPT`。正式表应包含完整链声明与 `COMMIT`。

「复制 JSON」与旁边的下拉菜单提供 JSON / SARIF 复制和下载。剪贴板不可用时可以手动复制。修改数据包参数会清除旧的路径，修改规则会使整个报告失效。浏览器不会自动保存编辑内容。要保留规则，用文件名旁的下载按钮。

### 分析或追踪失败时

- 同一份输入重试失败后，页面显示失败状态，保留上一次完整报告、表选择和暂停的追踪步骤。此时复制或下载得到的是上次成功的结果。
- 首次分析失败时可以直接重试。没有完整报告时禁用导出。编辑规则会清除旧报告，修改包参数会清除旧追踪。
- 复制或下载报告失败只提示导出错误。迟到的旧请求或下载错误不会覆盖新结果。

## 数据范围和限制

- [构建脚本](../scripts/build_web.py) 只打包 `CASES` 中列出的九份教学文件，对应十组参数。请保留这些示例文件的教学内容。临时粘贴、导入的规则和结果只供当前页面使用。导出的报告可以含有地址、接口名和链名，分享前请自行脱敏。
- 工作台在 Worker 内调用 [MoonBit 桥](../cmd/web/bridge.mbt)，使用 JS 后端复用解析器、分析器、追踪器和报告生成器。没有请求分析服务器的步骤，页面策略禁止网络连接。它不会模拟主机的真实连接表或完整 NAT 改写。
- 规则最大 256 KiB、2000 行，单行最多 16384 个 Unicode 码点。表、链、跳转目标、接口以及未建模的选项和模块名最多 128 个码点，不允许控制字符、空白或 `]`。单次计算限时 10 秒，工作线程检查的序列化结果按 UTF-8 计算，最多 12 MiB。更大的文件可改用 [CLI](../README.md#快速开始)。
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

## 验证

```sh
python3 scripts/build_web.py
node --test web/graph.test.cjs
python3 scripts/check_web.py
```

拓扑测试和桥接对照使用 Node.js 18+。对照脚本将 17 组输入的 JSON 和 SARIF 与 Wasm 命令行输出逐项比较，忽略不同输入方式产生的来源 URI。

另有可选的[断网浏览器测试](../scripts/test_web.cjs)。在能加载 `playwright` 的 Node 环境中执行 `node scripts/test_web.cjs`，默认使用 Playwright 的 Chromium，也可用环境变量 `CHROME_PATH` 指定已安装的 Chrome。测试会打开生成的本地文件，禁用网络，检查示例、编辑、定位、轨迹、导入、导出和移动布局。[异常恢复测试](../scripts/test_web.cjs)还模拟渲染中断、缺字段响应、取消后迟到的结果与异步下载失败，核对按钮、暂停步骤、编辑器标记和可导出内容。测试替换了剪贴板写入函数，避免改动系统剪贴板。

[UI 探索性测试记录](../docs/ui-exploration.md)列出了延迟导入、复制授权、键盘定位、窄屏长图和追踪回放的复现步骤与检查结果。
