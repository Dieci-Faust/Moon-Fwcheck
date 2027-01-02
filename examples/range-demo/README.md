# 四个样本都没变，为什么仍有 255 个来源失去放行？

一条 SSH 规则把来源从 `192.0.2.0/24` 收窄到 `192.0.2.10/32`。[四个样本](../compare/packets.json)中只有一个来自这个网段，恰好就是保留放行的 `.10`。固定 TCP 源端口 42000、目的地址 `198.51.100.20` 和目的端口 22，检查整个网段才会看到另外 255 个来源的变化。

以下命令从本仓源码根目录执行。开发源码也可[在工作台查看代表包](../../web/README.md#评委-3-分钟验收捷径)，或用[独立 MoonBit 程序](../../docs/m12.md#独立调用)审核是否收回放行。示例只比较离线 `filter` 模型中的动作。组合数不能推算真实连接数、服务中断或受影响的用户数。

## 抽样、范围和要求

对照[旧版第 8 行](../compare/after.v4#L8)和[新版第 8 行](candidate.v4#L8)。先运行前两条命令，也可以直接查看表里的原始 JSON。

```sh
moon run cmd/main -- compare examples/compare/after.v4 examples/range-demo/candidate.v4 examples/compare/packets.json
moon run cmd/main -- compare-range examples/compare/after.v4 examples/range-demo/candidate.v4 examples/range-demo/ssh.json --partition global
moon run cmd/main -- verify examples/range-demo/candidate.v4 examples/verify/ranges.json --mode ranges --fail-on error
```

| 命令 | 要回答的问题 | 结果 | 退出码 |
|---|---|---|---:|
| [compare](reports/sampled.json) | 这四个包的动作或路径变了吗？ | `summary.same = 4`，两侧停止行依次为 7、6、3、8 | 0 |
| [compare-range](reports/ssh.json) | [指定的 256 个来源](ssh.json)中哪些动作变了？ | `DIFFERENT`，3 格、20 步，首差索引 0 | 4 |
| [verify](../../docs/m9.md#四个包都通过时还会漏掉什么) | 新版是否满足[三条独立要求](../verify/ranges.json)？ | 第 1 条要求放行 `192.0.2.0/30` 的 SSH，实际 `VIOLATED`，另两条 `PROVEN` | 4 |

范围报告中，`cells[0]` 的 `.0–.9` 和 `cells[2]` 的 `.11–.255` 从旧版第 8 行放行变为新版第 3 行默认丢弃。10 + 245 = 255。`cells[1]` 的 `.10` 仍在第 8 行放行。这里包含查询的两个端点。M9 的第一条要求只检查其中四个地址，独立于两版是否存在差异。

## 同一个首差，两个变化方向

[旧版](../compare/eth-prefix.v4#L3)对 `eth1` 放行 TCP 22。[新版](../compare/exclusions.v4#L3)排除 `192.0.2.2/31` 和目的端口 21、23。在 8 个来源与 4 个端口组成的 32 个组合中，只改变两侧共享的步数上限。下列三条命令的退出码依次为 3、4、4。把 `local` 换成 `global` 可复测另一种分区。

```sh
moon run cmd/main -- compare-range examples/compare/eth-prefix.v4 examples/compare/exclusions.v4 examples/range-demo/ports-12.json --partition local
moon run cmd/main -- compare-range examples/compare/eth-prefix.v4 examples/compare/exclusions.v4 examples/range-demo/ports-13.json --partition local
moon run cmd/main -- compare-range examples/compare/eth-prefix.v4 examples/compare/exclusions.v4 examples/range-demo/ports-41.json --partition local
```

| 查询预算 | 原始报告 | 首差索引 | 新增放行 | 收回放行 | 动作未变 | 未知 |
|---|---|---:|---:|---:|---:|---:|
| [12 步](ports-12.json) | [UNKNOWN](reports/ports-12.json) | 无 | 0 | 0 | 6 | 26 |
| [13 步](ports-13.json) | [DIFFERENT](reports/ports-13.json) | 3 | 2 | 0 | 6 | 24 |
| [41 步](ports-41.json) | [DIFFERENT](reports/ports-41.json) | 3 | 6 | 2 | 24 | 0 |

12 步时，格 3 的左侧已用 2 步，右侧还没开始，`reason.kind` 为 `stepBudget`，`side` 为 `right`。多给 1 步就能确认 `.0–.1` 的 24 端口新增放行，但后面仍有 24 个未知组合。41 步时按来源逐行读完整份报告。

| 来源地址尾段 | TCP 21 | TCP 22 | TCP 23 | TCP 24 |
|---|---|---|---|---|
| .0–.1 | 仍丢弃 | 仍放行 | 仍丢弃 | **新增放行**（格 3） |
| .2–.3 | 仍丢弃 | **收回放行**（格 5） | 仍丢弃 | 仍丢弃 |
| .4–.7 | 仍丢弃 | 仍放行 | 仍丢弃 | **新增放行**（格 11） |

### 独立检查三档证据

只需 Python 3.10+。在仓库根目录运行第一条可核对 07–09，第二条只核对 09。

```sh
python -IB scripts/replay_m25.py
python -IB scripts/check_m25.py examples/compare/eth-prefix.v4 examples/compare/exclusions.v4 examples/range-demo/ports-41.json examples/range-demo/reports/ports-41.json
```

[检查器](../../scripts/check_m25.py)只读取四份文件，不依赖 MoonBit、预期清单或 CLI。它逐包核对有序分区和两侧证据。新增放行首次确认在格 3、累计第 13 步，收回放行在格 5、第 20 步。格 5 的 `.3:22` 也经过核对，报告代表仍是 `.2:22`。未知包次依次为 26、24、0。检查通过退出 0，报告本身仍可为 `UNKNOWN`。

在已导出的 `ports-41/` 目录，另带一份 `check_m25.py`，可执行 `python -IB check_m25.py before.v4 after.v4 query.json report.json`。默认检查全局网格，检查局部网格要加 `--partition local`。这里排除 .2–.3 后剩下两段来源，触发局部模式的全局回退，无法从报告判断生成时的选项。见 [M25.2 的分区对照、语法和标签](../../docs/m25.md)。其余 SSH 和 IPv6 演示不在该子集内。

### 回放两个方向

每组的两条命令使用同一个包，对照格子的 `left` 和 `right`。格 3 的代表包在旧版第 2 行默认丢弃，新版第 3 行放行。格 5 的代表包在旧版第 3 行放行，新版第 2 行默认丢弃。四次 `trace` 均应退出 0。

```sh
moon run cmd/main -- trace examples/compare/eth-prefix.v4 --family ipv4 --table filter --chain INPUT --proto tcp --in-iface eth1 --src 192.0.2.0 --dst 198.51.100.20 --sport 42000 --dport 24 --max-steps 10000 --format json
moon run cmd/main -- trace examples/compare/exclusions.v4 --family ipv4 --table filter --chain INPUT --proto tcp --in-iface eth1 --src 192.0.2.0 --dst 198.51.100.20 --sport 42000 --dport 24 --max-steps 10000 --format json
moon run cmd/main -- trace examples/compare/eth-prefix.v4 --family ipv4 --table filter --chain INPUT --proto tcp --in-iface eth1 --src 192.0.2.2 --dst 198.51.100.20 --sport 42000 --dport 22 --max-steps 10000 --format json
moon run cmd/main -- trace examples/compare/exclusions.v4 --family ipv4 --table filter --chain INPUT --proto tcp --in-iface eth1 --src 192.0.2.2 --dst 198.51.100.20 --sport 42000 --dport 22 --max-steps 10000 --format json
```

## 读取报告

1. 先区分输入错误、单包对照与范围报告。范围报告的 `firstDifference` 是从零开始的格索引，`null` 表示没有已证实的差异。抽样的 `packets[i].firstDifference` 指路径步骤。单侧要求的 `counterexample` 属于对应要求。
2. 按[覆盖与证据约定](../../docs/m16-evidence.md)检查所有格在查询内、互不重叠且完整覆盖。对每格分别计算四个闭区间的长度 `上界 − 下界 + 1`，四项相乘，再按类别求和。保留原格号以及来源和端口的对应关系。把上表的地址和端口分别合并再组合，会凭空多出 `.2:24` 等变化。
3. 未完成的格保留 `reason.kind/side/span`、`leftSteps`、`rightSteps` 和顶层 `diagnostics`。`stepBudget` 表示双侧共享预算耗尽，`stepLimit` 表示单侧单包上限，`regionLimit` 表示未分配格，`unsupported` 表示不支持。不把未判定计入两侧相同。
4. 已完成格按两侧 `outcome.verdict` 分类。本例只用 `ACCEPT` 与 `DROP`。回放取四轴下界，带上 `model` 的地址族、协议、表、入口、适用网卡和 `budget.maxSteps`。对照完整步骤、`stopChain` 和 `stopSpan.line`。报告中的 URI 只是标签，不能单凭它确认或打开本地规则文件。
5. 用任意精度整数统计，跨语言传递时用十进制字符串。[零格 IPv6 查询](ipv6-wide.json)的[原始报告](reports/ipv6-wide.json)只有一个未分配尾块，未知数为 2¹²⁸，即 `340282366920938463463374607431768211456`。[另一个 IPv6 例子](../../docs/m16-ipv6.md#回放-ipv6-ssh-变化)有 2⁶⁴ 个组合收回放行，两个例子均无需枚举地址。

## 复验与导出

在安装 Python 3.10+、MoonBit 和 Native 工具链的环境运行。只做检查可省略 `--export`。导出路径必须尚不存在。

```sh
python scripts/check_range_demo.py --export _build/range-demo
moon test internal/verify --filter 'Range demo #26*'
```

[进程检查](../../scripts/check_range_demo.py)将每组规则在临时目录中命名为 `before.v4`、`after.v4`（IPv6 用 `.v6`），查询命名为 `query.json`。用两种分区运行 Native 和 Wasm 发布版，对照原始 JSON、退出码和[预期](expected.json)，再回放各方向的首个代表包。[MoonBit 测试](../../internal/verify/range_demo_wbtest.mbt)按手写条件逐包核对。导出后可直接把各目录中的 `report.json` 交给 [Playgrounds P15](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/ec404a616b41fc8088d7f7bca958220bfe47c1c5/README.md#打开范围比较报告) 查看。`ssh/sampled.json` 是四包对照，单独保留。包内另附两份 M9 要求、[目录说明](portable.md)和 `SHA256SUMS.txt`。脚本将四项单包要求逐一与抽样中的新版轨迹对照，另核对三条范围要求的 16 个组合，并回放每条要求的代表包。

原始报告由 [M16.5 的 CLI](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/b52bb1b7144af975547a2060c005b03c9b79d917) 生成，与 [M18 归档 07–11](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/ec404a616b41fc8088d7f7bca958220bfe47c1c5/vscode-extension/test/fixtures/m18) 一致。这五例的两种分区恰好输出相同，每例只存一份。其他查询的格号、费用与结论都可能随分区变化。上面的根目录命令使用原路径，输出中的 URI 会不同。

`expected.json` 的输入路径相对本仓 `examples/`，SHA-256 将 CRLF 统一为 LF 后计算。报告摘要覆盖原始标准输出，含末尾 LF。`cliCommit`、`m18Commit` 和 `m18Fixture` 标识归档版本与样例，复测当前源码时沿用这些参照值。分区、预算、四类计数和摘要都在独立清单里，CLI 报告格式不变。导出使用已校验的清单与报告副本。说明和许可证按 LF 保存，文件摘要按相对路径排序。详见[验证记录](../../docs/VERIFICATION.md#范围变化演示复验)。
