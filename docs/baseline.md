# 外部基线：真实内核与仓库示例

2026-12-26（UTC），在无外网的一次性 WSL2 用户和网络命名空间中，用与
[M10.2 试评](m10-pilot.md)相同的无特权探针，对仓库示例做了一次真实内核对照。
这份基线回答两个问题：示例中可经回环到达的 `filter/INPUT` 查询，内核裁决与停止行是否与
Moon-Fwcheck 一致；示例规则文件是否被 `iptables-restore --test` 与 Moon-Fwcheck 同时接受。

**适用范围**只包含下表列出的 4 份示例规则和 13 个查询，以及 7 份示例文件的接受性检查。
这不是与 Batfish、nft 静态分析器等第三方工具的功能或性能对比，也不是独立来源留出集或生产正确率。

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

7/7 一致。这 7 份文件两边都接受，因此只能说明模型不误拒这些示例，没有用应当被拒的样例检验模型不误收。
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
