# M16 · IPv6 范围比较评估

**当前 `compare-range` 仍限 IPv4。** IPv6 可复用单表 `verify` 的切分与追踪。双版比较还需让两份规则、查询和回放共用同一地址族，并将[覆盖检查](../internal/verify/comparison.mbt)从 32 位地址扩展到 128 位。建议先用下列三例验证边界，再开放命令行。

**建议列入 M16.2。** 实现风险集中在地址运算和证据校验。`Region::comparison_bounds` 当前把四个轴统一存为 `UInt32`，若只扩展解析器，在高 64 位不同、低 64 位相同的两个地址之间就可能漏判空隙。建议保留现有按轴进位的检查顺序，让地址和端口分别使用本类型的比较与后继操作。测试应先验证跨界缺口能被拒绝，再验证正确分区通过。沿用[现有协议选择](m16.md)以及 256 格、50,000 步的默认预算，暂不扩大到 ICMPv6 或一次请求内混合两种地址族。

## 已复验的单表能力

2026-12-28（UTC）在仓外副本用 Windows MoonBit RC3 运行下列命令，再各加 `--release` 重跑。[M14 的 `dab07f1`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/dab07f122c6300f21980fc70dc8b86546da772f5) 和 M15.2 工作区副本均为每组 6 项通过。覆盖[地址与 CIDR](../ipv6_test.mbt)、[进位和借位](../internal/verify/partition_wbtest.mbt)、[子链取反与返回](../internal/verify/range_wbtest.mbt)及[报告端点](../internal/verify/report_wbtest.mbt)。

```sh
moon test ipv6_test.mbt --target wasm
moon test internal/verify --filter 'IPv6*' --target wasm
```

另在该 M14 提交的 Wasm 发布版用 `verify --family ipv6 --mode ranges` 检查三份合成规则，预期动作均填 `DROP`。目的地址固定为 `2001:db8:2::20`，源端口为 42000。每份都有一格放行，均退出 4。用 `trace --family ipv6` 逐格回放，10 份完整追踪均一致。全程离线，未运行内核试验。

| 源范围与目的端口 | 单表规则 | 单表实测 | 双版手算预期 |
|---|---|---|---|
| `2001:db8::/63`，TCP 22 | 仅放行源 `2001:db8::/64` | 低半段放行，高半段丢弃。第 2 格从 `2001:db8:0:1::` 开始 | 2 格 5 步，`Different(0)` |
| `::/0`，UDP 53 | 仅放行源 `ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128` | 首格到最大地址的前一个地址，末格仅最大地址放行 | 2 格 5 步，`Different(1)`。共享 4 步或只给 1 格时未知 |
| `2001:db8::/126`，TCP 22–24 | 沿用[子链测试](../internal/verify/range_wbtest.mbt)中 `SUB` 的取反与返回规则 | 仅 `2001:db8::3` 的 23 端口放行，路径为第 4、6、7、5 行 | 6 格 24 步，`Different(4)`。共享 18 步时未知，19 步能确认差异，最后一格仍未知 |

末列供未来验收。左版为空的 `INPUT` 链，右版用实测规则，两版均为显式 `filter` 表和默认 `DROP`。左版每格只走一步，差异索引从 0 起。前两例还应交换源与目的地址条件，单独检验目的轴。

## 建议的修改与验收

1. **固定地址族。** 建议沿用 `compare` 的 `--family ipv6`，默认 IPv4，JSON 仍不接受 `family`。[命令行](../cmd/main/args.mbt)将选择传给[范围解析](../internal/verify/comparison_query.mbt)，用 `IpRange::parse_cidr` 核对两轴。混用、与所选族不符或前缀越界均在读取两份规则前退出 2。`::ffff:192.0.2.1` 属 IPv6。两侧[预检](../internal/verify/iptables_adapter.mbt)统一调用所选族的[解析器](../parser.mbt)，遇异族地址保留原始 `PARSE005`、侧别和位置。无地址条件的规则也按所选族解释。
2. **核对代表包和回放证据。** [平面规则](../internal/verify/ordered_input.mbt)用 `MatchSpace::matches_v6`，[用户链及排除条件](../internal/verify/comparison_chains.mbt)用 `Rule::matches_v6` 并单独核对网卡。即使预算为零，[逐格追踪](../internal/verify/comparison_regions.mbt)也应拒绝与已解析策略地址族不符的内部范围。复用 [`first_ip`](../internal/verify/range.mbt) 和 [`ip_bounds`](../internal/verify/range_report.mbt)。[报告](../internal/verify/comparison_report.mbt)按查询填写 `model.family`，两侧代表包必须取同一格的四轴下界，协议与网卡相同。
3. **检查 128 位覆盖。** 复用[分区器](../internal/verify/partition.mbt)的闭区间切点和 [`Ipv6Addr`](../ipv6.mbt) 的高、低两个无符号 64 位整数。低位全 1 时后继向高位进 1，低位为 0 时前驱向高位借 1。仅在小于域上界时取后继，零地址不取前驱。沿用[四轴顺序](m12.md#如何检查覆盖)检查相邻格与合并的未知后缀，无需计算全域包数。故意在 `/64` 边界漏格、制造重叠或回绕、混入异族证据，均应被拒绝。
4. **独立复核。** 用手写条件枚举小网段，逐包核对两版动作和停止行。[进程检查](../scripts/check_m12.py)用 IPv6 整数比较端点，另查八组小写十六进制输出。Native 与 Wasm 都要用原地址族、协议、网卡和单包上限回放首个差异，并复测原 IPv4 报告与退出码。
