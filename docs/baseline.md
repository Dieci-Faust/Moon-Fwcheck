# 外部基线：真实内核与仓库示例

2026-12-26（UTC），在无外网的一次性 WSL2 用户和网络命名空间中，用与
[M10.2 试评](m10-pilot.md)相同的无特权探针，对仓库示例做了一次真实内核对照。
这份基线回答两个问题：示例中可经回环到达的 `filter/INPUT` 查询，内核裁决与停止行是否与
Moon-Fwcheck 一致；示例规则文件是否被 `iptables-restore --test` 与 Moon-Fwcheck 同时接受。

**适用范围**　第 1–3 节的实测只包含下表列出的 4 份示例规则、13 个查询和 7 份示例文件的接受性检查；
第 4 节只记录相邻生态工具的定位与本环境可执行的翻译/语法检查，不是与 Batfish、nft 等第三方工具的功能或性能基准对比，也不是独立来源留出集或生产正确率。

## 1. 逐包裁决

| 规则文件 | 查询数 | 内核与 Moon-Fwcheck 的裁决、outcome kind、终止行 |
|---|---:|---|
| [ai-order.v4](../examples/ai-order.v4) | 4 | 4/4 一致：四个包都在第 6 行 `ACCEPT` |
| [compare/after.v4](../examples/compare/after.v4) | 4 | 4/4 一致：Redis `DROP` 第 7 行；HTTPS `ACCEPT` 第 6 行；网段外 SSH 默认 `DROP` 第 3 行；管理网 SSH `ACCEPT` 第 8 行 |
| [dual-stack.v4](../examples/dual-stack.v4) | 3 | 3/3 一致：网段外 SSH 默认 `DROP` 第 3 行；管理网 SSH `ACCEPT` 第 6 行；HTTPS `ACCEPT` 第 7 行 |
| [dual-stack.v6](../examples/dual-stack.v6) | 2 | 2/2 一致：SSH `ACCEPT` 第 6 行；HTTPS `ACCEPT` 第 7 行 |

合计 13 个查询，10 个 `ACCEPT`、3 个 `DROP`；内核记录的裁决、`ruleVerdict` / `defaultPolicy`
类型与一基终止行，均与 `moon run cmd/main -- trace ... --format json` 的 `verdict`、`outcome.kind`
和 `stopSpan.line` 相同；不比较步骤、诊断或其它字段。`ai-order.v4` 与 `compare/after.v4` 的四个查询取自
[compare/packets.json](../examples/compare/packets.json)；`dual-stack` 的 SSH 查询来自
[示例说明](../examples/README.md#复现命令)，另按相同规则补充管理网 SSH 与 HTTPS 查询。示例文件未修改。

### 测量方法

- 每个查询独占一个 `unshare -Urn` 的用户和网络命名空间，由非特权用户（uid 1000）启动，
  与父进程网络命名空间不同；只存在 `lo`，加载前没有规则、没有非回环路由。给 `lo` 配置源和目的地址，
  并用 `ip route get` 确认目的地址走 `lo`。
- 先对整份规则执行 `iptables-restore --test`（或 `ip6tables-restore --test`），再加载规则。
  加载后的每条规则按链名和链内序号与源文件逐行核对；`iptables-save` 会补写 `-m tcp`/`-m udp`，
  探针在比较时把两侧的这两个匹配模块写法归一。
- 在 `filter/OUTPUT` 末尾追加两条观察规则：只放行本次查询的精确五元组（源、目的、协议、端口和 `lo`），
  其余全部丢弃，避免回环返回的 RST / ICMP 再次进入 `INPUT`。前后各读一份带计数的 `iptables-save -c`，
  发送恰好一个 TCP SYN 或 UDP 数据报（TCP 用一次非阻塞连接，UDP 单发）。离线复核从原始表要求所有计数增量都是 0 或 1、
  唯一终止规则（或 `INPUT` 默认策略）命中一次、`OUTPUT` 放行规则计数增量为 1，并重算记录的裁决与终止行。
- 探针不接收人工预期或模型裁决，只接收五元组和规则文本。没有根据超时推断裁决。
  计数器只能核对命中规则集合与终止规则，不能证明跳转、返回的先后次序；这批示例也恰好都是没有用户链的
  扁平 `INPUT` 链（无 `-i`、conntrack 或 `REJECT`），因此只覆盖首个终止规则或默认策略的裁决与行号。

### 原始记录与离线复核

- [manifest.json](../benchmarks/baseline/manifest.json)：固定的 13 个查询（全部为 TCP）和 7 份接受性检查文件。
- [kernel.json](../benchmarks/baseline/kernel.json)：13 个查询的完整前后计数表和逐项前置条件，
  以及 7 份文件的 `restore --test` 退出码与标准错误；`environment` 记录系统、内核、iptables、
  ip6tables、nftables、Python 版本及脚本 SHA-256（按 LF 归一化计算，不含主机名）。
- [probe_examples.py](../benchmarks/baseline/probe_examples.py)：采集脚本，复用
  [M10.2 探针](../benchmarks/m10/probe/probe.py)的 worker；[check_baseline.py](../benchmarks/baseline/check_baseline.py)
  离线从原始计数表重算每个裁决、匹配行和终止行，核对隔离前提、规则文本、精确五元组 guard 与摘要，
  再构建并运行当前 CLI 对比 13 个查询和 7 份文件的解析接受性。Linux CI 每次执行这个检查。

```sh
python3 benchmarks/baseline/check_baseline.py
```

离线重算只能证明记录内部一致；`kernel.json` 没有外部签名或时间戳锚点，内核来源由采集脚本、无特权隔离前提和
原始计数表背书。需要重新采集时，在 WSL2/Linux 以非特权用户运行 `python3 benchmarks/baseline/probe_examples.py`；
`iptables-save` 的时间戳会使原始文本摘要变化，但裁决和终止行应保持一致；重新采集会原地覆盖 `kernel.json`，请先备份。

## 2. 规则接受性

| 示例文件 | `iptables-restore --test` | Moon-Fwcheck `analyze` 的 `parseDiagnostics` |
|---|---|---|
| `examples/ai-order.v4` | 退出 0 | 空 |
| `examples/compare/after.v4` | 退出 0 | 空 |
| `examples/dual-stack.v4` | 退出 0 | 空 |
| `examples/dual-stack.v6` | 退出 0（`ip6tables-restore`） | 空 |
| `examples/ufw.v4` | 退出 0 | 空 |
| `examples/docker-bridges.v4` | 退出 0 | 空 |
| `examples/path/ingress.v4` | 退出 0 | 空 |

7/7 一致。`probe_examples.py` 按文本读取规则文件（CRLF 归一为 LF）后交给 `restore --test`；工作副本中 `examples/path/ingress.v4` 是 CRLF（Git 索引内容为 LF），所以 §4 直接按文件路径执行翻译时会看到该差异。
这 7 份文件两边都接受，因此只能说明模型不误拒这些示例，没有用应当被拒的样例检验模型不误收。
接受性也只说明两边都不拒绝这些文本，**不**证明逐包语义等价，也不覆盖接受之后的解释差异。

## 3. 没有覆盖的示例与边界

- 3 个 `DROP` 中有 2 个是默认策略（`after-ssh-outside`、`dual-v4-ssh-outside`），规则级 `DROP`
  只有 `after-redis` 一条；13 个查询全部为 TCP，UDP 分支未在本清单执行。
- `ACCEPT` 观测到的是隔离命名空间中 `filter/INPUT` 的裁决与计数；目的端口没有监听服务，
  回程 RST 被 `OUTPUT` guard 主动丢弃，这不代表真实服务可达。
- [ufw.v4](../examples/ufw.v4) 的查询都指定入口 `eth0`。回环探针只能从 `lo` 到达 `INPUT`，
  没有建立 veth 等非回环接口，因此只做了规则接受性检查，没有做逐包裁决对照。
- [docker-bridges.v4](../examples/docker-bridges.v4) 需要 `FORWARD`、两个网桥接口和连接状态匹配；
  [path/ingress.v4](../examples/path/ingress.v4) 需要 `nat/PREROUTING` 的 DNAT 与路由改写。
  两者都超出当前回环探针的模型，只做了接受性检查。
- 环境只有 WSL2 内核 `6.18.54.1-microsoft-standard-WSL2` 与 iptables 1.8.10 的 nf_tables 后端，
  未覆盖 legacy 后端、其他内核版本或真实部署；结果也不能外推到生产配置。独立来源留出集仍按
  [M10](m10.md#下一步) 与 [路线图](../ROADMAP.md#集成与独立验证) 的要求等待封存。

## 4. 与成熟工具/策略工具的横向定位对照（非基准）

下表只比较**定位、输入、能回答的问题、输出/依赖和本环境的实测情况**，不是准确率或性能基准。
翻译器、语法检查器和内核 oracle 与静态分析器不是同一类工具：表中逐一写出各自能做什么、不能做什么，
不做优劣排名。除标注“本环境实测”的行外，能力描述依据公开文档或[生态边界](ecosystem.md#语义依据与参考实现)，
本轮没有下载或运行对应软件。

| 工具 | 类别与输入 | 静态检查与策略分析 | 逐包/范围裁决、变更对比 | 输出与依赖 | 本环境证据（2026-12-26） |
|---|---|---|---|---|---|
| **Moon-Fwcheck 0.3.0**（本项目） | iptables-save / ip6tables-save 离线分析器；单表命令每次选一张表（`trace` 默认 `filter` 并可用 `--table` 选表，`compare`/`verify` 默认首张 `filter` 或按表序号选表）；`trace-path` 仅处理给定路由的 IPv4 TCP/UDP 入站首包与单目标 DNAT | `FW001`–`FW008`：遮蔽、冗余、冲突、跳转、敏感端口暴露和待复核项 | `trace` 单包（含自定义链）；`compare` 双版；`verify` 具体包与有限范围（`PROVEN`/`VIOLATED`/`UNKNOWN` 与反例）；`trace-path` 多表路径；不推断真实路由、连接跟踪或服务监听 | `analyze`/`trace` 支持 Text/JSON/SARIF，`compare` 支持 JSON/SARIF，`verify`、`trace-path` 仅 CLI 且输出 JSON；离线工作台不含后两项；退出码 0/1/2/3/4；分析核心纯 MoonBit（库支持 Wasm/JS/Native，文件 CLI 支持 Wasm/Native），工作台界面为 HTML/CSS/JS | 默认 Wasm 405 项测试；MoonBit 代码覆盖率 95.35%（5,600/5,873，Linux CI 重测）；M10.2 240 查询两轮内核对照全一致；本页外部基线 13/13 查询、7/7 接受性 |
| **Batfish / PyBatfish** | 通用多厂商网络配置静态分析框架（Java 服务 + Python 客户端）；公开文档的快照格式允许把 host 的 `iptables-save` 文件放入快照（见 [Batfish](https://github.com/batfish/batfish)、[PyBatfish formats](https://pybatfish.readthedocs.io/en/latest/formats.html)） | ACL/防火墙分析问题（如 `testFilters`、`searchFilters`、`compareFilters`、`filterLineReachability`）及可达性/差分问询；具体问题集以所用版本为准（另见[生态参考](ecosystem.md#语义依据与参考实现)） | 可做过滤器问询和快照间比较，需要网络快照/主机模型；没有同名的 `FW001`–`FW008` 编号，与这些不可达行/差异诊断的对应关系、范围反例语义、iptables 覆盖和版本差异本轮未核验 | Batfish questions / PyBatfish 结果；需要 Java 与本地或容器服务 | **未在本环境运行**（环境无 Java/Batfish，本轮未下载）；表中能力为公开文档口径，未核验其 iptables 语义细节和版本差异 |
| **iptables-translate / iptables-restore-translate**（iptables 1.8.10） | iptables 官方 nftables 语法翻译器；单条规则或 `iptables-save` 文件（v6 用 `ip6tables-restore-translate`） | 语法翻译/导出；不做规则冲突、冗余、暴露面诊断 | 无逐包追踪、无范围证明、无策略对比 | 输出 nft 脚本或单条 `nft ...` 语句，供 `nft` 使用；本环境已装 | **本环境实测**：单条规则 `-A INPUT -p tcp -m multiport --dports 22,443,6379 -j ACCEPT` 转为 `nft 'add rule ip filter INPUT ip protocol tcp tcp dport { 22, 443, 6379 } counter accept'`（退出 0）；直接按工作副本文件翻译 6/7 退出 0，`ingress.v4` 因工作副本为 CRLF 报 `table name 'nat\r' invalid`；读入文本并按 LF 归一后 7/7 退出 0；7/7 翻译产物都通过下面的 `nft -c -f` |
| **nft**（nftables 1.0.9） | nftables 规则集 CLI/检查器；`nft -c -f <file>` 检查 nft 语法，可加载规则集 | 只校验 nftables 语法/规则集，不解析 iptables-save，不做静态诊断 | 不提供逐包裁决、范围验证或双版对比 | 检查/加载 nft 规则集；本环境已装，检查在 `unshare -Urn` 非特权网络命名空间内执行 | **本环境实测**：对 `iptables/ip6tables-restore-translate` 生成的 7 份 nft 脚本 `nft -c -f` 均退出 0；直接对原始 `examples/ai-order.v4` 执行报 `syntax error, unexpected *` 与 `unexpected colon`，说明它不能直接读取 iptables-save 文本 |
| **iptables-restore --test / 真实内核**（iptables/ip6tables 1.8.10 nf_tables） | 外部解析与语义 oracle；对应工具的规则接受性检查，以及隔离 netns 中的逐包裁决 | 只判规则能否被相应工具接受，不产出静态诊断 | 本仓库仅用于接受性对照（7 份示例）和 M10.2/外部基线的逐包裁决对照 | 退出码与计数表；由 `probe.py` / `probe_examples.py` 调用；本环境已装 | 本环境实测：7/7 示例 `restore --test` 退出 0；M10.2 240 查询两轮一致；本页外部基线 13/13 查询一致 |

**怎样读这张表**

- 与本项目定位最接近的是 Batfish 的 ACL/防火墙分析，但它是面向多厂商网络快照的通用框架；本项目是
  iptables-save 专用、纯 MoonBit 的离线分析器，重点是 `FW001`–`FW008` 诊断、范围验证、双版 compare 和浏览器工作台。
  本轮**没有**把 Batfish 安装并放到同一输入上实测，因此这里不比较两者的裁决差异、覆盖范围或性能，也不据此判断优劣。
- `iptables-translate` / `iptables-restore-translate` 只做语法翻译，`nft` 只做 nftables 语法/规则集检查；
  它们能接受或翻译这些示例，不代表能给出规则遮蔽、暴露面、逐包裁决或范围证明。上面这些翻译和检查结果
  只作为本环境可执行的翻译/语法接受性记录，不证明依赖引入、互操作性或逐包等价（与[生态边界](ecosystem.md#语义依据与参考实现)一致的未验证范围）。
- M10.2 与外部基线使用真实内核作为外部 oracle，这属于验证手段，与“静态分析工具”不是同一类能力。
  若要继续与 Batfish 对比，应先固定 Batfish 版本、快照布局和问题集，在相同 13 个查询（4 份示例规则）或独立留出集上
  分别记录可判定数、正确数与未判定原因；本轮不做这种声明。
