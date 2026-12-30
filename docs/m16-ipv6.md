# M16.2 · IPv6 范围比较

**运行 `compare-range LEFT RIGHT RANGE --family ipv6` 可比较两版 IPv6 规则。** 省略 `--family` 时采用 IPv4。每次选择一个地址族和一个 TCP 或 UDP 范围，两侧默认从 `filter/INPUT` 进入，也可[指定另一个内置入口](m18.md)。可用[预发布版 v0.3.7](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.7)复现下方示例。旧版 `v0.3.5` 的 `compare-range` 仅接受 IPv4。

## 回放 IPv6 SSH 变化

[旧版](../examples/dual-stack.v6)漏掉了 SSH 来源限制。[新版](../examples/compare/ssh-limited.v6)在第 6 行只允许管理网段 `2001:db8::/64`，第 7 行的 HTTPS 放行保持不变。在仓库根目录用[这份查询](../examples/compare/ssh-ipv6.json)检查相邻的两个 `/64`。

```sh
moon run cmd/main -- compare-range examples/dual-stack.v6 examples/compare/ssh-limited.v6 examples/compare/ssh-ipv6.json --family ipv6
```

预期退出 **4**，报告为 `DIFFERENT`。两版共用 6 格，合计 26 步。源端口固定为 42000，目的地址固定为 `2001:db8:2::20`。

| 源网段 | TCP 22 | TCP 23–442 | TCP 443 |
|---|---|---|---|
| `2001:db8::/64` | 两版第 6 行放行 | 两版第 3 行默认丢弃 | 两版第 7 行放行 |
| `2001:db8:0:1::/64` | 旧版第 6 行放行，新版第 3 行默认丢弃 | 两版第 3 行默认丢弃 | 两版第 7 行放行 |

`firstDifference` 为 `3`。用 `cells[3]` 的四个下界、`model.family`、`model.proto` 和 `budget.maxSteps` 分别回放，两次均应退出 0。旧版 `traces[0]` 与 `cells[3].left` 对应。新版跳过第 6、7 行后执行默认策略，`traces[0]` 与 `cells[3].right` 对应。比较只覆盖指定范围内的静态动作，无法据此判断 SSH 服务是否可达。

```sh
moon run cmd/main -- trace examples/dual-stack.v6 --format json --family ipv6 --src 2001:db8:0:1:: --dst 2001:db8:2::20 --proto tcp --sport 42000 --dport 22 --max-steps 10000
moon run cmd/main -- trace examples/compare/ssh-limited.v6 --format json --family ipv6 --src 2001:db8:0:1:: --dst 2001:db8:2::20 --proto tcp --sport 42000 --dport 22 --max-steps 10000
```

把查询的 `maxTotalSteps` 设为 15，右侧还没执行默认策略，结论为 `UNKNOWN`。第 16 步才有双侧差异证据，最后两格仍为未知。见[交付复验](VERIFICATION.md#m1624-交付复验)。

## M16.2.1 覆盖校验

[覆盖检查](../internal/verify/comparison.mbt)按目的端口、源端口、目的地址、源地址的顺序检查进位。端口使用 `Int32`，IPv4 使用 `UInt32`，IPv6 使用保留高低两个 64 位字的 `Ipv6Addr`。分区器与校验器共用 [`next_ipv6`](../internal/verify/partition.mbt)，仅在当前上界小于域上界时求后继。到达上界时，内层轴回到起点，向外层轴进位。整个过程无需求出包数。

以 `2001:db8::/62` 为例，首格覆盖 `2001:db8::/64`，下一格应从 `2001:db8:0:1::` 开始。如果误从 `2001:db8:0:2::` 开始，两个起点的低 64 位都是零，实际却漏掉了一个完整的 `/64`。在源和目的地址上分别手写这两种分区，合法相邻格通过，缺口被拒绝。

运行 `moon test internal/verify/m162_coverage_wbtest.mbt` 可复验[四项测试](../internal/verify/m162_coverage_wbtest.mbt)。在全域 `::/0` 中，即使前面每个地址都已判定相同，若最大地址这一格仍未分配，结论依然是未知。漏掉该格则直接拒绝这份覆盖。见[复验记录](VERIFICATION.md#m1621-ipv6-覆盖校验复验)。

## 单表基线与双版结果

2026-12-28（UTC）在仓外副本用 Windows MoonBit RC3 运行下列命令，再各加 `--release` 重跑。[M14 的 `dab07f1`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/dab07f122c6300f21980fc70dc8b86546da772f5) 和 M15.2 工作区副本均为每组 6 项通过。覆盖[地址与 CIDR](../ipv6_test.mbt)、[进位和借位](../internal/verify/partition_wbtest.mbt)、[子链取反与返回](../internal/verify/range_wbtest.mbt)及[报告端点](../internal/verify/report_wbtest.mbt)。

```sh
moon test ipv6_test.mbt --target wasm
moon test internal/verify --filter 'IPv6*' --target wasm
```

另在该 M14 提交的 Wasm 发布版用 `verify --family ipv6 --mode ranges` 检查三份合成规则，预期动作均填 `DROP`。目的地址固定为 `2001:db8:2::20`，源端口为 42000。每份都有一格放行，均退出 4。用 `trace --family ipv6` 逐格回放，10 份完整追踪均一致。全程离线，未运行内核试验。

| 源范围与目的端口 | 单表规则 | 单表实测 | M16.2.2 双版实测 |
|---|---|---|---|
| `2001:db8::/63`，TCP 22 | 仅放行源 `2001:db8::/64` | 低半段放行，高半段丢弃。第 2 格从 `2001:db8:0:1::` 开始 | 2 格 5 步，`Different(0)` |
| `::/0`，UDP 53 | 仅放行源 `ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128` | 首格到最大地址的前一个地址，末格仅最大地址放行 | 2 格 5 步，`Different(1)`。共享 4 步或只给 1 格时未知 |
| `2001:db8::/126`，TCP 22–24 | 沿用[子链测试](../internal/verify/range_wbtest.mbt)中 `SUB` 的取反与返回规则 | 仅 `2001:db8::3` 的 23 端口放行，路径为第 4、6、7、5 行 | 6 格 24 步，`Different(4)`。共享 18 步时未知，19 步能确认差异，最后一格仍未知 |

末列与原手算预期一致。[双版测试](../internal/verify/m162_cases_wbtest.mbt)使用同一组输入。左版为空的 `INPUT` 链，右版用实测规则，两版均为显式 `filter` 表和默认 `DROP`。左版每格只走一步，差异索引从 0 起。前两例已交换源与目的地址条件复测。三例在完整预算下共检查 14 格，逐格回放 28 条单侧路径。

## M16.2.2 双版接入

沿用[现有协议选择](m16.md)以及 256 格、50,000 步的默认预算。一次请求固定一个地址族和一种传输协议。ICMPv6 留给 M17。

1. **固定地址族。** 沿用 `compare` 的 `--family ipv6`，默认 IPv4，JSON 仍不接受 `family`。[命令行](../cmd/main/args.mbt)将选择传给[范围解析](../internal/verify/comparison_query.mbt)，用 `IpRange::parse_cidr` 核对两轴。混用、与所选族不符或前缀越界均在读取两份规则前退出 2。`::ffff:192.0.2.1` 属 IPv6。两侧[预检](../internal/verify/iptables_adapter.mbt)统一调用所选族的[解析器](../parser.mbt)，遇异族地址保留原始 `PARSE005`、侧别和位置。无地址条件的规则也按所选族解释。
2. **核对代表包和回放证据。** [平面规则](../internal/verify/ordered_input.mbt)用 `MatchSpace::matches_v6`，[用户链及排除条件](../internal/verify/comparison_chains.mbt)用 `Rule::matches_v6` 并单独核对网卡。即使预算为零，[逐格追踪](../internal/verify/comparison_regions.mbt)也会拒绝与已解析策略地址族不符的内部范围。复用 [`first_ip`](../internal/verify/range.mbt) 和 [`ip_bounds`](../internal/verify/range_report.mbt)。[报告](../internal/verify/comparison_report.mbt)按查询填写 `model.family`，两侧代表包必须取同一格的四轴下界，协议与网卡相同。
3. **回放。** 将 `model.family`、`model.proto` 和 `budget.maxSteps` 传给两次 `trace` 的 `--family`、`--proto` 和 `--max-steps`。用 `model.chain` 设置 `--chain`，按需传入 `model.inIface` 和 `model.outIface` 对应的 `--in-iface` 和 `--out-iface`。从 `cells[firstDifference]` 取四个下界，分别对照原始追踪的步骤和停止行。见[本地复验](VERIFICATION.md#m1622-ipv6-双版接入复验)。

## M16.2.3 独立复核

[逐包测试](../internal/verify/m162_grid_wbtest.mbt)用两份默认丢弃的规则对照。左版直接在 `INPUT` 判断，右版的 `-i eth+` 匹配 `eth1`，此时源地址落在 `2001:db8:1::2/127` 的包通过 `-g X` 转到子链。子链再按目的地址和两种端口做排除。执行 `RETURN` 或走到链尾时，追踪的最后一步在 `X`，停止位置却是 `INPUT` 第 2 行的默认策略。

源 `2001:db8:1::/126` 与目的 `2001:db8:2::/126` 的低 64 位都取 0–3。左版第 3 行把目的网段写在源条件里，任何包都不应命中。源端口为 0–3，目的端口为 52–55。每组共 256 个包，预期路径由手写条件和[递归参考实现](../internal/verify/chain_oracle_wbtest.mbt)生成。格号从 0 开始。

| 协议与网卡 | 完整格数 | 完整步数 | 动作变化 | 确认首差所需的共享步数 |
|---|---:|---:|---|---|
| TCP，`eth1` | 36 | 248 | 全部相同 | 无差异 |
| TCP，`lo` | 36 | 250 | 4 个包由放行改为丢弃 | 第 180 步，格号 25 |
| UDP，`eth1` | 108 | 752 | 4 个包由丢弃改为放行 | 第 591 步，格号 85 |
| UDP，`lo` | 36 | 250 | 全部相同 | 无差异 |

两组变化都发生在源 `2001:db8:1::2` 或 `2001:db8:1::3`、目的 `2001:db8:2::1`、源端口 0 或 1、目的端口 53 的组合上。例如 UDP 从 `eth1` 进入时，给 590 步只能得到未知。第 591 步可确认格号 85 的差异，后面的格子仍保留预算中断原因。给足 752 步时，格号 89 也有差异，首差仍应指向 85。

复验时用下列命令核对[逐包结果与进程报告](VERIFICATION.md#m1623-ipv6-独立复核)。后者含原有 IPv4 回归、IPv6 的 128 位端点及首差两侧的原包回放。

```sh
moon test internal/verify/m162_grid_wbtest.mbt
python3 scripts/check_m12.py --target native --release
```
