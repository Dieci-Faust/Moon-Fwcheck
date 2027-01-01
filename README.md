# Moon-Fwcheck

[![三平台检查](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml/badge.svg?branch=main)](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml)
[![v0.3.0](https://img.shields.io/badge/release-v0.3.0-286bba)](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0)
[![Mooncakes 0.3.0](https://img.shields.io/badge/Mooncakes-0.3.0-147d70)](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck)

**语言：** 简体中文 · [English](README.en.md)

Moon-Fwcheck 用 **MoonBit** 离线检查 `iptables-save` 和 `ip6tables-save` 规则。它能找出遮蔽、冗余和冲突，追踪单包、对比两版路径，验证策略并回放反例。规则留在本地，不发包，不改防火墙。

> **评委请直接前往表格下方的 [3 分钟验收](#评委-3-分钟验收捷径)。** 只需浏览器，无需安装扩展。
>
> **Moon-Fwcheck 是唯一参赛仓库。** 下表仅作生态展示，三个下游项目均不参与评审。

## 最新进展

**[v0.4.0 预发布版](docs/pre040.md)** 提供[固定连接状态比较](docs/m19.md)和优化后的 Wasm CLI。同标签源码包含[单层用户链证据检查器](docs/m25.md)，可用 Python 离线复算。稳定版和 Mooncakes 包仍为 `0.3.0`。

[第九轮实测](docs/m216.md)覆盖六个较大输入和四个短例。与第八轮相比，完整命令在大负载下的耗时中位降幅为 Windows Native 13.99%、Wasm 7.51%，Ubuntu Native 8.37%、Wasm 9.63%。短例仍受启动顺序影响。

[第八轮生产扫描](docs/m215.md)让 `compare-range` 对通过预检的每侧只分词一次。解析器逐行处理规则，准入检查复用原文标记。与第七轮相比，大负载下完整命令的耗时中位降幅在 Windows 为 Native 28.98%、Wasm 19.27%，在 Ubuntu 为 37.34%、21.55%。短输入没有稳定提速。见[两批测量与限制](docs/m215.md#完整命令的性能)。

[第六轮检查点](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/checkpoint-2027-01-01-r6) 已通过三平台检查和 Pages 部署。[独立检查器](docs/m25.md) 可从两份原文、查询和报告复核全局或局部分区。在[八包样例](ROADMAP.md#两种分区的八包对照)中，同为 4 格、20 步，全局还有 4 包未知，局部已证实 4 包收回放行。

[第七轮进展](ROADMAP.md#第七轮交付记录)中，[单层用户链复核](docs/m25.md)能区分显式返回与走到链尾。试试[两端口样例](ROADMAP.md#m253-专项手算与反例)，第 7 步仍未知，第 8 步确认端口 81 新增放行。[第七轮回调实验](docs/m214.md)保留为独立对照。

第七轮的 [Ubuntu 专项复验](docs/r7-linux.md)在隔离回环中核对了主仓 M25.3 的 12 次内核裁决，另有配套项目 Nftcheck 的 176 次。第八、九轮只在专机运行离线用户态程序。

## 配套生态（四仓 · 6 个 Mooncakes 包）

首行提供**稳定版 `v0.3.0` 和预发布版 `v0.4.0`** 的下载入口。三个下游仓库发布的五个包都直接依赖 `Dieci-Faust/moon_fwcheck@0.3.0`。详见[生态边界](docs/ecosystem.md)。

| 角色 | 仓库 | Mooncakes 包 / 发行版 | 说明 |
|---|---|---|---|
| **核心主仓** | **Moon-Fwcheck**（本仓） | [`moon_fwcheck@0.3.0`](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck) · [`v0.3.0` 稳定版](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0) · [`v0.4.0` 预发布版](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.4.0) | 双栈分析内核无第三方运行时依赖。提供 Wasm CLI、离线网页工作台和外部基线对照。`v0.4.0` 的 CLI 支持范围等价验证 |
| **IDE 与社区包集成** | [Moon-Fwcheck-Playgrounds](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds) | [`fwcheck_policy`](https://mooncakes.io/docs/Dieci-Faust/fwcheck_policy) · [`fwcheck_vscode`](https://mooncakes.io/docs/Dieci-Faust/fwcheck_vscode) · [`fwcheck_consumer`](https://mooncakes.io/docs/Dieci-Faust/fwcheck_consumer) · [`v0.12.0`](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.12.0) | 离线 VS Code 扩展可查看范围反例、筛选 M19 固定连接状态报告。示例集成 `mooncap`、`ipset`、`jsonschema` 和 SARIF |
| **nftables 分析** | [Moon-Nftcheck](https://github.com/Dieci-Faust/Moon-Nftcheck) | [`moon_nftcheck@0.1.0`](https://mooncakes.io/docs/Dieci-Faust/moon_nftcheck) | 按优先级追踪 IPv4 TCP 包经过的多条 `input` 基础链，标出同优先级下的顺序不确定性，与 iptables `INPUT` 逐包对照 |
| **Kubernetes 策略分析** | [Moon-Netpol](https://github.com/Dieci-Faust/Moon-Netpol) | [`moon_netpol@0.2.0`](https://mooncakes.io/docs/Dieci-Faust/moon_netpol) | 按 `NetworkPolicy` 检查 TCP 连接的源 Pod 出站和目的 Pod 入站策略，支持跨命名空间。与主机 `INPUT` 对照的示例固定使用 `0.1.0` |

## 评委 3 分钟验收捷径

[打开双版对比第 4 包](https://dieci-faust.github.io/Moon-Fwcheck/#demo)，点右版「首次不同」→「最终裁决」。**同一个 SSH 包，两次 `ACCEPT`，命中行却从 6 变成了 8。**

再选第 3 包，外部 SSH 从 `ACCEPT` 变为 `DROP`。想独立核对另一组范围报告，可在源码根目录运行 `python -IB scripts/replay_m25.py`（Python 3.10+）。[三档预算](examples/range-demo/README.md#独立检查三档证据)共核对 96 包次，已判 46、未知 50。

[![网页工作台回放第 4 包，再用 Playgrounds v0.12.0 在 VS Code 中复核。两版在第 6 行分歧，旧版第 6 行放行，新版第 8 行按管理网段放行。](docs/images/ssh-replay.gif)](https://dieci-faust.github.io/Moon-Fwcheck/#demo)

**VS Code 复核（可选）**　扩展内置 `moon_fwcheck@0.3.0`，无需安装 MoonBit 或从 Mooncakes 下载依赖。解压 [Playgrounds v0.12.0 试用包](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/download/v0.12.0/Moon-Fwcheck-Playgrounds-0.12.0.zip)，[安装 VSIX](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/0d9341fd2029d4b822ca149dc87d8d41e8e94869/docs/replay.md#在-vs-code-中复核)。点盾牌 →「打开回放报告」→ `moon-fwcheck-replay/replay.json`，展开第 4 条，点「停止位置」对照两版源码。

**[打开在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/)** · [快速开始](#快速开始) · [双版对比](#批量比较两版-filter-规则) · [验证策略](#验证具体包和有限范围) · [多表追踪](#追踪入站首包的目的改写) · [退出码](#如何读追踪结果) · [CI 示例](#自动化与-ai-代理) · [库调用](#库调用示例) · [复现测试](#复现测试与交叉验证)

| 你想做什么 | 从哪里开始 |
|---|---|
| 在浏览器里检查规则 | [在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/)跟随通过检查的 `main` 更新。点「保存离线版」下载当前单文件 HTML |
| 在 VS Code 里检查规则 | [Moon-Fwcheck-Playgrounds](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds) 提供 [VSIX 安装指南和示例](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds#第一次用先装-vs-code-扩展)。可按 IP 和端口搜索规则、对照关联行、批量追踪 JSON 查询 |
| 运行当前命令行 | 从[源码](#用命令行分析规则)运行 `analyze`、`trace`、`compare`、[`compare-range`](#比较指定范围内的最终裁决)、`verify` 和 `trace-path`。自动化可参考[固定工具提交的工作流](examples/github-actions/firewall-check.yml) |
| 试用预发布版 `v0.4.0` | 从 [GitHub 预发布页](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.4.0)下载 `main.wasm` 和同标签源码，试用 [IPv6 SSH 对比](docs/m16-ipv6.md)、[三条内置链](docs/m18.md)和[紧凑报告](benchmarks/compact/README.md) |
| 复现正式版 `v0.3.0` | 下载 [index.html](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.3.0/index.html) 或 [main.wasm](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.3.0/main.wasm)，按[发布说明](docs/release.md)校验附件 |
| 在 MoonBit 中调用 | `moon add Dieci-Faust/moon_fwcheck@0.3.0` · [Mooncakes 文档](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck) · [库调用示例](#库调用示例) |

> **升级到 v0.3.0**　命令行新增 [`trace-path`](#追踪入站首包的目的改写)，工作台会分别显示两版规则的诊断。[分词修复](docs/m8c-review.md#分词对照)可能改变含特殊空白或引号内转义字符的规则裁决。升级时请按[发布说明](docs/release.md)对照发布提交校验附件，再回放自己的策略。

**[验证与审计总览](docs/VERIFICATION.md)** 列出[四后端测试数和 MoonBit 覆盖率](docs/VERIFICATION.md#总览表)。Linux CI 每次运行 [`scripts/check_coverage.py`](scripts/check_coverage.py)，要求覆盖率不低于 95.0%。总览还收录了变异测试、[真实内核示例基线](docs/baseline.md)，以及 Native 在 5,000 条 `sport-mix` 规则上约 40 倍提速的测量条件。另见[架构](docs/ARCHITECTURE.md)、[技术贡献](docs/CONTRIBUTIONS.md)与[路线图](ROADMAP.md#集成与独立验证)。

## 第 7 行明明写了 DROP，Redis 怎么还通？

打开工作台，选择「加载示例 → Redis 规则顺序错误」。[第 6 行](examples/ai-order.v4#L6-L8)把 6379 和 22、443 一起放行了，所以这个包到不了第 7 行。把第 6 行改成 `-A INPUT -p tcp --dport 443 -j ACCEPT`，再点「开始追踪」。

| 修改前 · 第 6 行放行 TCP 6379 | 修改后 · 第 7 行丢弃同一个包 |
|---|---|
| [![工作台标出遮蔽、冗余与敏感端口暴露](docs/images/workbench.png)](docs/images/workbench.png) | [![同一个包跳过第 6 行，在第 7 行被丢弃](docs/images/workbench-fixed.png)](docs/images/workbench-fixed.png) |

这次改动也影响了 SSH。保持目的地址 `198.51.100.20`、源端口 `42000` 和入口 `filter/INPUT` 不变，按下表切换源地址和 TCP 目的端口，就能复现这四组结果。

| 所测流量 | 修改前 | 修改后 |
|---|---|---|
| `203.0.113.9` → Redis 6379 | 第 6 行放行 | 第 7 行丢弃 |
| `203.0.113.9` → HTTPS 443 | 第 6 行放行 | 第 6 行放行 |
| `203.0.113.9` → SSH 22 | 第 6 行放行 | 第 3 行默认丢弃 |
| `192.0.2.10` → SSH 22 | 第 6 行放行 | 第 8 行放行 |

如果要求外部 Redis 和 SSH 必须丢弃，HTTPS 和管理网 SSH 必须放行，原规则有两项不符合，修改后四项都符合。用 [`compare`](#批量比较两版-filter-规则) 查看两版之间的变化，用 [`verify`](#验证具体包和有限范围) 核对每一版是否满足要求。

单包追踪只走选中的一张表，静态分析和解析诊断覆盖整份文件。遇到缺失的接口、连接状态或未建模的条件，页面可能显示「未裁决」。实际服务是否可达还取决于路由、地址改写和服务监听等因素。

## 快速开始

### 用浏览器看一条规则为什么没生效

[在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/)随通过检查的 `main` 更新。和同事复现同一次分析时，使用同一份 HTML、规则文件和追踪参数。「保存离线版」只包含程序和内置示例，编辑过的规则请用文件名旁的下载按钮另存。

想从源码构建，先安装 MoonBit 和 Python 3.10+，在仓库根目录运行下面的命令。Windows 可以把 `python3` 换成 `py -3`。

```sh
python3 scripts/build_web.py
```

打开 `_build/web/index.html`，点第一条 `FW001`，编辑器会定位到看起来应该拦住 SSH 的那一行。再点下方的播放按钮，看看包在哪一步已经被放行了。整个工作台只有这一个文件，可断网使用。同一输入重试失败时，页面和导出均保留上次完整结果，详见[失败恢复说明](web/README.md#分析或追踪失败时)。更多示例、静态部署和验证方法见[工作台说明](web/README.md)。

### 用命令行分析规则

安装 [MoonBit 工具链](https://www.moonbitlang.com/download/) 后，在当前源码根目录执行以下命令。默认使用 Wasm 和随工具链提供的 `moonrun`，无需 Python、C 编译器或管理员权限。已验证 `moon 0.1.20261218` 和 `moonc v1.0.0-rc3`，需要包含 `core/argparse` 和 `core/async/fs` 的版本。

```sh
moon version --all
moon test
moon run cmd/main -- --help
moon run cmd/main -- analyze examples/ai-order.v4
moon run cmd/main -- trace examples/ai-order.v4 --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 6379
```

预期第 6 行先放行 22 和 6379，触发 `FW007`。第 7 行的 `DROP` 被遮蔽（`FW001`），第 8 行的放行冗余（`FW002`）。追踪在第 6 行返回 `ACCEPT`。这是刻意写错顺序的教学案例。

复现 `v0.3.0` 时，将校验过的 `main.wasm` 放到[对应标签的源码](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.3.0)根目录，把上述示例中的 `moon run cmd/main --` 换成 `moonrun main.wasm --`。

### 批量比较两版 filter 规则

`v0.2.0` 新增 `compare`。三个文件依次是[原规则](examples/ai-order.v4)、[修改后规则](examples/compare/after.v4)和[有序测试包](examples/compare/packets.json)。

```sh
moon run cmd/main -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json
```

默认返回 JSON。先看 `summary`，应有 2 个裁决改变、1 个路径改变、1 个相同、0 个未裁决。再看 `packets[3].firstDifference` 和 `packets[3].right.stopSpan` 区分首次不同和最终裁决。加 `--format sarif` 时，两个 `run` 按左、右排列，用 `properties.packetIndex` 关联同一个包。

每项填写 `src`、`dst`、`proto`，TCP / UDP 还要填写 `sport` 和 `dport`。可选 `chain`、`inIface`、`outIface`、`maxSteps`。两侧共用 `--family`，默认各选首张 `filter` 表。使用 `--left-table-index` 和 `--right-table-index` 可分别指定原文件中从 0 开始的表序号。重复表仍未裁决。

**路径相同，文件仍可能有错。** 「相同」只说明这个包在两侧所选 `filter` 表中的执行路径和裁决相同。当前工作台会分别显示两份文件的解析错误和静态诊断，点击提示可以定位到该类首条诊断。其他表有解析错误时，CLI 仍会输出报告并退出 `2`。

<details>
<summary>查看示例 · 四个包路径相同，左版第 3 行仍有解析错误</summary>

[![双版回放显示相同 4，左版 raw 表的 PARSE006 定位到第 3 行](docs/images/compare-diagnostics.png)](docs/images/compare-diagnostics.png)

按[七行样例](web/README.md#验收双版诊断)复现。把左侧第 3 行的 `BAD` 改为 `443`，重新对比后解析错误提示消失。

</details>

| 双版对比上限 | 命令行 | 工作台 |
|---|---:|---:|
| 每侧规则文件 | 4 MiB、20,000 行 | 256 KiB、2,000 行 |
| 查询数组 | 1 MiB、1–256 个包 | 256 KiB、1–64 个包 |
| 两侧累计步数 | 50,000 | 30,000 |
| 输出 | 16 MiB，含末尾换行 | 12 MiB，含工作线程响应封装 |

查询数组开头可带一个 UTF-8 BOM。命令行三份输入至多一份从 `-` 读取。裁决变化本身不会触发非零退出码。详见[分类与报告](docs/m8a.md)和[工作台限制](web/README.md#数据范围和限制)。

### 比较指定范围内的最终裁决

用 `compare-range` 检查两版规则在[指定范围](examples/compare/range.json)内是否有任何包的最终动作不同。两版从单张 `filter` 表的同一条内置链进入，比较一个 TCP 或 UDP 范围，支持无环用户链。在查询 JSON 中用 [`chain`](docs/m18.md) 选择 `INPUT`（默认）、`OUTPUT` 或 `FORWARD`。默认 IPv4，加 [`--family ipv6`](docs/m16-ipv6.md) 可让查询与两份规则都使用 IPv6。回放差异包时给两次 `trace` 传入相同的 `--family`。

以下命令从源码运行。使用预发布版 `v0.4.0` 时，将校验过的 `main.wasm` 放在同标签源码根目录，把 `moon run cmd/main --` 换成 `moonrun main.wasm --`。正式版 `v0.3.0` 未包含此命令。

```sh
moon run cmd/main -- compare-range examples/ai-order.v4 examples/compare/after.v4 examples/compare/range.json
```

示例覆盖源网段 `203.0.113.0/24`、源端口 42000 到 `198.51.100.20` 的目的端口 22–443。预期退出 **4**。`firstDifference` 为 `0`，查看 `cells[0]` 可见 SSH 在左侧第 6 行放行，在右侧按第 3 行默认策略丢弃。将两侧都换成原规则，范围内等价，退出 **0**。

**四包都相同，为什么仍有 255 个来源失去放行？** [SSH 收窄示例](examples/range-demo/README.md)改查 `192.0.2.0/24`，其中唯一被抽到的地址 `.10` 恰好保留放行。对照[四包结果](examples/range-demo/reports/sampled.json)与[全段结果](examples/range-demo/reports/ssh.json)，再看[相同首差下的双向变化](examples/range-demo/README.md#同一个首差两个变化方向)，了解剩余未知区域如何影响统计。

**只拿到两份原文、查询和报告，能核对吗？** 在源码根目录运行 `python -IB scripts/replay_m25.py`，用 Python 3.10+ 独立核对上面双向变化的三档报告。32 个组合各检查三次，已判 46、未知 50。单份报告可以只带[检查脚本](scripts/check_m25.py)和四份文件离线复算。原四文件命令默认检查全局网格，局部网格请显式加 `--partition local`。报告不记录分区选项。见 [M25.3 单层用户链与受限语法](docs/m25.md)。

[IPv6 SSH 示例](docs/m16-ipv6.md#回放-ipv6-ssh-变化)将放行来源收窄到 `2001:db8::/64`。检查相邻两个 `/64`，预期退出 **4**。`cells[3]` 显示 `2001:db8:0:1::` 的 TCP 22 从旧版第 6 行放行改为新版第 3 行默认丢弃。两个网段的 HTTPS 均保持放行。

```sh
moon run cmd/main -- compare-range examples/dual-stack.v6 examples/compare/ssh-limited.v6 examples/compare/ssh-ipv6.json --family ipv6
```

**固定连接状态（`v0.4.0`）。** 在查询中用 `"ctstate": "RELATED"` 固定两版规则共用的状态。[UFW 样例](docs/m19.md)里，`NEW` 仍丢弃，`ESTABLISHED` 仍放行，只有 `RELATED` 从放行改为丢弃。省略所需状态时返回 `UNKNOWN`。回放时给两次 `trace` 都传 `--ctstate RELATED`。

```sh
moon run cmd/main -- compare-range examples/compare/ufw-before.v4 examples/compare/ufw-after.v4 examples/compare/ufw-related.json
```

**切分方式。** 默认 `--partition global`。当大量地址各自只匹配少数端口、全局切分用完 256 格仍有未知时，可在同一命令后加 `--partition local`。它只在相关地址段切分端口。[同机实测](benchmarks/m164/selection.md)中，两种方法在相同的 768 步内分别判定 1,024 和 13,824 个包。局部模式可能产生更大的报告，超过 16 MiB 时退出 2，可缩小范围或改用全局。两次报告的格号可能不同，回放时请用本次的 `cells[firstDifference]`。

**长路径报告。** 当许多格反复经过相同规则时，可加 [`--format compact-json`](benchmarks/compact/README.md)。它保留当前分区、全部步骤和未判定区域。四轴长路径例从 16 MiB 降到约 2.90 MiB，短路径也可能变大。两种格式各自按含末尾换行的 16 MiB 限制写出。只支持内联步骤的工具请用默认 JSON 或先展开。

**在 VS Code 中复核。** Playgrounds `v0.12.0` 可查看和筛选含 `ctstate` 的普通或紧凑报告。扩展无法复算带状态的代表包。请用生成报告的同版 CLI，将 `model.ctstate` 原值传给 `--ctstate`，[分别回放两侧路径](docs/m19.md#回放差异)。预发布版 `v0.3.7` 尚不支持这个参数。

[DNS 示例](docs/m16.md)用同一对规则分别检查 [UDP](examples/compare/dns-udp.json) 和 [TCP](examples/compare/dns-tcp.json)。查询中填 `"proto": "udp"` 时，`192.0.2.2` 和 `192.0.2.3` 的目的端口 53 新增放行。只把协议改为 `"tcp"`，两版在该范围内等价。回放时将 `model.proto` 传给两次 `trace` 的 `--proto`。

[多层规则示例](docs/m14.md)只改了 SSH 分组里第 5 行的源地址。报告显示 `192.0.2.1` 从放行变为丢弃，`192.0.2.2` 从丢弃变为放行。查看各格的 `steps`、`stopChain` 和 `stopSpan` 可以沿路径找到决定结果的规则。循环引用会留下诊断，整段范围标为未知。

在[转发示例](examples/compare/forward.json)中，`"chain": "FORWARD"`、`"inIface": "lan0"` 和 `"outIface": "wan0"` 固定两侧入口和网卡。新版把 UDP 53 的出接口条件改成 `wan1`。以下命令退出 **4**，`cells[1]` 显示旧版第 7 行放行，新版按第 4 行默认丢弃。用 `model.chain` 和两张网卡[回放首个差异](docs/m18.md#回放转发差异)。

```sh
moon run cmd/main -- compare-range examples/compare/forward-before.v6 examples/compare/forward-after.v6 examples/compare/forward.json --family ipv6
```

所选入口及其静态调用的链中有 `-i` 时，在查询中用 `"inIface": "eth1"` 为两版指定同一张入站网卡。省略时整域未知。[网卡示例](docs/m15.md)把 `-i eth0` 改成 `-i eth+`，从 `eth1` 进入的 TCP 22 新增放行，从 `eth0` 进入的裁决不变。回放时给两次 `trace` 都加上 `--in-iface=eth1`。

规则还可用 `!` 排除源或目的地址、单个端口、端口范围及离散端口。[排除示例](docs/m15.md#m152-地址与端口排除)显示，改用 `! -s 192.0.2.2/31` 和 `! --dports 21,23` 后，两个来源失去 TCP 22 的放行，另外六个来源新增 TCP 24 的放行。协议或网卡取反仍使整域未知。

只有完整覆盖且每个分区动作一致才判等价。若没有证实差异，仍有未支持条件或预算不足的区域，则退出 **3**。[回放差异包](docs/m12.md#回放报告中的差异包)时，按左右顺序保留原规则，给两次 `trace` 都传入报告中的 `budget.maxSteps`。如退出 **2**，按[错误报告说明](docs/m12.md#读取报告)区分策略诊断和文件或输出错误。见[范围输入](docs/m12.md#提交一个范围)和[语法边界](docs/m11.md#名称与分词)。

**保留差异包和原始预算。** 只提高 `maxSteps` 时，前面的分区可能用掉更多共享步数，后面的差异会变成 `UNKNOWN`。重跑时一并检查 `maxTotalSteps`。见[两端口示例与整格校验](docs/m16-evidence.md)。需要交给其他工具的规则请显式写出 `-m multiport --dports 22,443`，外部工具可能拒绝省略模块的写法。

### 验证具体包和有限范围

`v0.3.0` 的 `verify` 仅在命令行提供。下面先核对[四个具体包](examples/verify/requirements.json)，再验证[两个网段上的三条要求](examples/verify/ranges.json)。

```sh
moon run cmd/main -- verify examples/compare/after.v4 examples/verify/requirements.json
moon run cmd/main -- verify examples/compare/after.v4 examples/verify/ranges.json --mode ranges
```

第一条命令应得到 `summary.satisfied = 4`。将文件换为 `examples/ai-order.v4`，第 1、3 个包都在第 6 行意外放行，退出码为 `4`。在 `checks[0].trace` 查看第一个反例。每条查询用 `expect` 指定 `ACCEPT`、`DROP`、`REJECT` 或 `NO_ACCEPT`。最后一项允许丢弃或显式拒绝，未裁决仍需复核。

第二条命令应得到 `summary.proven = 3`。范围模式接受 CIDR 和端口闭区间，示例中三条要求覆盖 16 个组合。确定反例优先判为 `VIOLATED`，没有反例但仍有未知区域时为 `UNKNOWN`。只有整个声明范围都得到符合要求的确定裁决才返回 `PROVEN`。具体包通过只说明这些包符合要求。

两种模式都只检查指定的单张 `filter` 表。先核对报告中可选的 `checks[i].assumptions`，确认默认策略和接口前提符合实际。两种模式各有 50,000 步的整批预算。具体包模式超出预算时整批拒绝，退出 `2`。范围模式会记录未覆盖的区域。当前源码按[进入用户链的条件](docs/m8b.md#用户链切分的边界)减少无关分区。关键要求可单独验证。详见[输入限制、退出码、分区和反例回放](docs/m8b.md)。

### 追踪入站首包的目的改写

`v0.3.0` 命令行提供 `trace-path`。它追踪一个 IPv4 TCP 或 UDP 入站包。要追踪到过滤阶段，请将 `firstPacketOfNewConnection` 设为 `true`，并提供目的改写后的 `route`。省略首包声明会停在 `missingFirstPacket`，走到路由阶段时缺少 `route` 则停在 `missingRoute`。已发布的 `v0.2.0` 附件和工作台均不含此命令。

```sh
moon run cmd/main -- trace-path examples/path/ingress.v4 examples/path/local.json
moon run cmd/main -- trace-path examples/path/ingress.v4 examples/path/forward.json
```

[本机 SSH](examples/path/local.json) 跳过第 3 行，在 `nat/PREROUTING` 链尾按默认 ACCEPT 继续，第 8 行在 INPUT 放行，共 3 步。[转发查询](examples/path/forward.json)在第 3 行把 `198.51.100.9:443` 改为 `198.51.100.20:8080`，按给定路由经 `br-app` 转发，第 9 行在 FORWARD 放行，共 2 步。

先看顶层 `ignoredTables`。它列出文件中未参与推演的表和表序号。即使 `verdict` 为 `ACCEPT`，这些表也可能改变真实结果。再看 `verdict`、`stop`、`nat.rewrite` 和 `filter.packet`。把转发查询的 `route.dst` 换回原地址试试，报告会保留改写证据，停在 `routeDestinationMismatch`，退出 3。若走到 `"tcp"--dport` 或 `!-s` 这类缺少分隔的规则，路径追踪会在该行前停下，报告 `missingSeparator`，此前的步骤仍可查看。详见[输入、共享步数与回放](docs/m8c.md)。

### 报告、标准输入和构建产物

```sh
moon run cmd/main -- analyze examples/dual-stack.v6 --family ipv6 --format json
moon run cmd/main -- analyze examples/ai-order.v4 --format sarif > report.sarif
echo "-A INPUT -p tcp --dport 443 -j ACCEPT" | moon run cmd/main -- analyze -
moon build cmd/main --target wasm --release
moonrun _build/wasm/release/build/cmd/main/main.wasm -- analyze examples/ufw.v4
moon run cmd/main --target native -- analyze examples/dual-stack.v4
```

`moonrun` 后面第一个 `--` 把参数交给程序。Wasm 示例使用 MoonBit 的文件与标准流运行时。Native 需要本机 C 工具链，Windows 需要 MSVC 环境。重定向机器报告时使用能保留 UTF-8 的终端，例如 PowerShell 7.4+ 或 Bash。

| 参数 | 用法 |
|---|---|
| `analyze FILE` | 分析文件里的所有表。`-` 读取标准输入。接受 UTF-8 和可选 BOM。 |
| `trace FILE` | 同时输出静态诊断和一条追踪。必须提供 `--src IP --dst IP --proto PROTO`。 |
| `trace-path FILE QUERY` | 自 `v0.3.0` 提供。读取一个[路径查询](examples/path/forward.json)，仅输出 JSON。两份输入至多一个用 `-`。两张表共享查询里的 `maxSteps`，不接受 `--family`、`--fail-on` 等单表参数。 |
| `compare LEFT RIGHT PACKETS` | 对两份规则使用同一份[有序查询](examples/compare/packets.json)。输出两侧诊断、追踪、变化分类和首次不同位置。 |
| `compare-range LEFT RIGHT RANGE` | 源码及预发布版 `v0.4.0` 提供。读取[一个范围对象](examples/compare/range.json)，只输出 JSON。逐区列出双侧追踪或未判定原因。 |
| `verify FILE REQUIREMENTS` | 核对一份规则与一组[预期](examples/verify/requirements.json)，只输出 JSON。默认 `--mode packets`，可改为 `--mode ranges`。用 `--table-index` 指定原文件内从 0 开始的表序号。 |
| `--family` | 默认 `ipv4`。IPv6 规则需显式选择 `ipv6`，不会根据扩展名推断。 |
| `--format` | `analyze`、`trace` 默认 `text`，也可选 `json` 或 `sarif`。`compare` 默认 `json`，也可选 `sarif`。`compare-range` 默认 `json`，也可选 `compact-json`。报告写入 stdout，参数和读写错误写入 stderr。 |
| `--sport`、`--dport` | TCP 和 UDP 都必须提供两个十进制端口，范围 0–65535。其他协议省略端口。协议可用名称或数字，不能用通配符。 |
| `--table`、`--chain` | 追踪默认从 `filter` 表的 `INPUT` 链开始。 |
| `--in-iface`、`--out-iface` | 可选的实际接口名。命中依赖未知接口的规则时可能无法继续裁决。 |
| `--ctstate` | `v0.4.0` 的 `trace` 可指定 `NEW`、`ESTABLISHED` 或 `RELATED` 之一。`compare-range` 在[查询 JSON](docs/m19.md) 中用 `ctstate` 指定。 |
| `--max-steps` | 默认 10000，CLI 接受 1–100000。每次判断一条规则或到达链尾都算一步。 |
| `--fail-on` | 默认 `none`，可设 `error`、`warning` 或 `info`，达到该级别或更严重就返回 1。 |

### 如何读追踪结果

用 `--format json` 追踪时，先读 `traces[0].outcome`。其中 `kind` 区分规则裁决、默认策略和未裁决原因，`verdict` 给出确定裁决。要找出包停在哪里，查看 `traces[0]` 下的 `stopChain` 和 `stopSpan`，再沿 `steps` 回放经过的规则。

例如 [Docker 双网桥](examples/docker-bridges.v4#L12)的第 12 行需要连接状态。下面的查询只指定了两个接口，返回 `uncertainMatch`，没有 `verdict`。在 `v0.4.0` 中可追加 [`--ctstate ESTABLISHED`](docs/m19.md) 验证该状态下第 12 行的放行。

```sh
moon run cmd/main -- trace examples/docker-bridges.v4 --chain FORWARD --in-iface eth0 --out-iface br-app --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 8080 --format json
```

退出码按下表从上到下判定。用 `trace` 检查“必须放行”时，还要核对 `verdict` 是否为 `ACCEPT`。

| 退出码 | 触发条件 |
|---|---|
| `2` | 参数、读写、大小限制或解析错误。策略解析诊断可在报告中查看 |
| `4` | `verify` 确认违反预期，或 `compare-range` 确认至少一处动作不同 |
| `3` | 追踪未得出确定裁决、范围验证仍有未知区域，或 `compare-range` 得到 `UNKNOWN` |
| `1` | 静态发现达到 `--fail-on` 阈值 |
| `0` | 其余情况。`compare-range` 得到 `EQUIVALENT`。`verify` 的要求均符合。`trace` 和 `trace-path` 的确定裁决可以是 `ACCEPT`、`DROP` 或 `REJECT` |

### 自动化与 AI 代理

[GitHub Actions 示例](examples/github-actions/firewall-check.yml)用上面的四个包演示如何检查一次规则变更。将文件复制到 `.github/workflows/firewall-check.yml`，按原路径保留[安装脚本](examples/github-actions/setup-moonbit.sh)和示例输入。合入默认分支后，从可信版本手动运行。工作流固定 CLI 的[源码提交](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/9731a8636c3e66c76e550934977cbfff4c2704dd)，校验工具链、核心库及 Wasm 的 SHA-256。脚本和示例输入取自你选择的分支或标签。

| 检查 | 预期退出码 | 在 `firewall-reports` 中查看 |
|---|---:|---|
| `analyze` 原规则，阈值为 `warning` | `1` | `firewall.sarif` 中 `FW007` 指向第 6 行，`FW001` 指向第 7 行 |
| `compare` 两版规则 | `0` | `compare.json` 中 `summary.verdictChanged` 为 2 |
| `verify` 原规则 | `4` | `verify-before.json` 中第 1、3 项违反要求 |
| `verify` 修改后规则 | `0` | `verify.json` 中 `summary.satisfied` 为 4 |

`fwcheck-commit.txt` 记录 CLI 版本，`provenance.txt` 记录输入提交、编译环境与文件摘要，`exits.tsv` 记录各命令的实际退出码。原版故意触发 `1` 和 `4`，直接移除预期退出码处理会在检查修改版前停下。步骤失败时仍尝试上传已有报告。

**要检查候选提交，请使用[独立门禁](examples/github-actions/firewall-gate.yml)。** 按[接入说明](docs/m9.md#接入候选规则门禁)部署工作流、安装脚本、[运行脚本](examples/github-actions/run_gate.py)与两份要求，从默认分支手动输入候选提交的完整 SHA。门禁只读取候选规则，分别验证具体包和范围。即使四包对比全部相同，也能拦住[收窄 SSH 来源的变更](docs/m9.md#四个包都通过时还会漏掉什么)。默认 `FAIL_ON: error` 允许单独的 `FW007` 警告通过。要阻断警告，请在受审工作流中改用 `warning`。运行结果关联工作流提交，核对 `gate.json` 确认候选 SHA。此操作不会自动保护 PR。

脚本或代理应分别读取标准输出中的报告、标准错误和[退出码](#如何读追踪结果)。`compare` 返回 `0` 时仍可能有裁决变化。要让策略违反使检查失败，请使用 `verify`。每次调用至多一份输入可用 `-` 从标准输入读取。字段定义见[比较报告](docs/m8a.md)、[验证报告](docs/m8b.md)和[桥接协议](web/README.md#桥接协议)。

### 输入约定与限制

**协议名**　`v0.2.0` 新增 `igmp` (2)、`ipencap` (4)、`dccp` (33)、`gre` (47)、`esp` (50)、`ah` (51)、`ospf` (89)、`vrrp` (112)、`sctp` (132) 和 `udplite` (136)。这些名称忽略大小写，报告统一使用协议号。只有 TCP 和 UDP 支持端口匹配。比如 `-p sctp --dport 443` 仍报 `PARSE006`，`-p esp -m esp --espspi 250` 的扩展条件仍可能使追踪未裁决。

**IPv6 地址**　末 32 位可用点分十进制，`::ffff:192.0.2.1` 和 `::ffff:c000:201` 表示同一 IPv6 地址。

**表与默认策略**　正式表要有 `COMMIT`，被规则使用的内置链要声明默认策略。裸片段自动建立的内置链默认 `ACCEPT`，请勿将这一假设当成主机的实际策略。跳转参数使用空格分隔，如 `-j ACCEPT`。不完整表、同名表、缺省策略与未建模条件的处理见 [审计报告](docs/m5-audit.md)。

**v0.3.0 分词约定**　行内字段用空格或水平制表符分隔。垂直制表符和换页符保留在参数中。双引号内的反斜线转义紧随其后的一个非换行字符，例如 `"et\h0"` 表示 `eth0`，`"et\\h0"` 表示含一个反斜线的 `et\h0`。这项[分词修正](docs/m8c-review.md#外审复测)对库、命令行和工作台均生效。在[三组复现输入](docs/m8c-review.md#分词对照)上，`v0.2.0` 报告 ACCEPT，`v0.3.0` 报告 DROP。

CLI 每份规则最多 4 MiB、20,000 行，拒绝空输入。CLI 和工作台均按 UTF-8 字节计算物理行正文，单行最多 10,238 字节。首行计入可选 BOM，行尾 LF 或 CRLF 不计。拒绝孤立 CR、NUL 和无效 UTF-8。源位置的列号从 1 开始，列号与长度按 Unicode 码点计。MoonBit 中字段为 `SourceSpan.col` 和 `SourceSpan.len`，JSON 中为 `column` 和 `length`。表名、链名、跳转目标、接口名及未建模的模块和选项名最多 128 个码点，不接受控制字符和空白。追踪查询中的表、链和接口名也会校验。

这些检查用于防止同一文件被不同读取器拆成不同的规则。直接调用根包解析函数的应用需自行校验原始字节。外部工具对 BOM 和 CRLF 的支持可能不同，交换文件时建议使用无 BOM 的 UTF-8 和 LF。见[输入差异复测](docs/m8b-retest.md)。

命令行的 Text、JSON 和 SARIF 单份报告按 UTF-8 计算，最多 16 MiB。超限时请缩小输入或查询范围。SARIF 另有重复引用来源 URI 的 16 MiB 合计上限，触发该限制时可改用较短的相对路径或 JSON。

## 公开接口

| 任务 | 推荐入口 | 会得到什么 |
|---|---|---|
| 读取策略 | `parse_iptables_v4`、`parse_iptables_v6` | 规则表、链、执行顺序和解析诊断。需要稀疏标记时调用 [`parse_iptables_with_markers`](docs/m215.md#公开接口)，完整词元用 `lex_iptables` |
| 审查整份策略 | `analyze_policy` | 链内遮蔽、冗余和冲突（`FW001`–`FW003`），拓扑问题（`FW004`–`FW006`），敏感服务暴露和待复核项（`FW007`、`FW008`） |
| 分项分析 | `analyze_rules`、`analyze_topology` | 只分析规则或拓扑。单表可用 `analyze_table_rules`、`analyze_table_topology` |
| 追踪和导出 | `Packet::new`、`trace_packet`、`render_report` | 逐步路径、裁决或停止原因，以及 Text、JSON、SARIF 报告 |
| 浏览器集成 | [桥接包](cmd/web/bridge.mbt) 的 `run(String) -> String` | JSON 请求和响应，见[桥接协议](web/README.md#桥接协议) |

`v0.3.0` 保留 `v0.1.0` 的根包导入路径和公开接口。`compare`、`verify` 和 `trace-path` 由命令行提供，库调用方可继续使用 `trace_packet` 追踪单包。升级源码版时，完整解构 `Packet` 的调用方请参阅[兼容性说明](docs/m19.md#兼容性)。

[公开接口清单](pkg.generated.mbti)还列出了 IPv4 / IPv6 地址、CIDR、区间、端口集合、协议、匹配空间和前缀树类型。解析器接受完整的规则表、带行首计数器的导出和裸 `-A` / `-I` 片段，支持 `-g`、仅计数规则和 `multiport`。

<details>
<summary>早期库调用方迁移到 v0.1 时要检查的地方</summary>

- `MatchSpace.src_port` 和 `dst_port` 使用 `PortSet`。通过 `.ranges()` 读取区间副本，或用 `.contains_port(p)` 判断端口。单区间沿用 `MatchSpace::new`，多区间使用 `MatchSpace::from_port_sets`。
- 穷举 `PolicyAction` 时补齐 `Count` 和 `Goto(String)`，也可用 `target_chain()`、`terminates_current_chain()` 和 `is_terminal_verdict()`。
- `Table.has_parse_errors` 标记解析错误。`TraceOutcome` 需要处理 `IncompletePolicy(MissingCommit)` 和 `IncompletePolicy(ParseErrors)`。
- 用 `is_builtin_chain_in_table` 或 `Chain::is_builtin_entry` 判断入口。`Table` 与 `Chain` 的 `is_ipv6` 也适用于空链。`Rule.state_clauses` 保留状态匹配事实，分析器负责判断是否属于已建立连接的回包。

</details>

## 库调用示例

在调用方的 MoonBit 模块目录运行 `moon add Dieci-Faust/moon_fwcheck@0.3.0`，并在 `moon.pkg` 中导入 `Dieci-Faust/moon_fwcheck`。下面的例子用 RFC 5737 地址发起一次离线追踪，并将解析、分析和追踪结果写入同一份报告。

```moonbit
let parsed = @moon_fwcheck.parse_iptables_v4(
  "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j ACCEPT\nCOMMIT\n",
)
let packet = @moon_fwcheck.Packet::new(
  @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap(),
  @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap(),
  @moon_fwcheck.Protocol::Tcp,
  49152,
  443,
).unwrap()
let trace = @moon_fwcheck.trace_packet(parsed.policy, packet, "filter", "INPUT")
let report = @moon_fwcheck.render_report(
  @moon_fwcheck.ReportFormat::Sarif,
  source_uri="fixtures/rules.v4",
  parse_diagnostics=parsed.diagnostics,
  diagnostics=@moon_fwcheck.analyze_policy(parsed.policy),
  traces=[trace],
)
```

`trace_packet` 默认最多记录 10,000 步，可用 `max_steps` 调整。涉及缺失接口或未建模扩展时，追踪停在首条无法判定的规则并保留此前路径。`source_uri` 是报告里用于定位规则文件的 URI 引用。

建议把 `parsed.diagnostics` 传给 `render_report`。选中的表缺少 `COMMIT` 或存在解析错误时，追踪返回 `IncompletePolicy`。表级分析保留局部诊断，给出整表的 `FW008` 提示，并把该表的 `FW007` 降为 `FW008`。依赖缺失信息的 `FW005`、`FW006` 保留编号，级别降为 Info。明确跳转到内置链仍报 `FW005/Error`。单链入口 `analyze_chain_rules` 看不到整表的完整性标记。

## 实现流程

命令行和工作台共用 MoonBit 根包。两端先校验输入，再把解析结果交给静态分析和追踪；完整分层、模块职责和失败语义见[架构与关键不变式](docs/ARCHITECTURE.md)。[双版对比](internal/compare/compare.mbt)每侧只解析、分析一次，复用单包追踪和[报告代码](internal/compare/report.mbt)。库调用方自行控制输入和资源上限。

| 修改哪项行为 | 代码入口 | 需要保留的约定 |
|---|---|---|
| 输入与解析 | [共用校验](internal/terminal/input.mbt) · [词法](lexer.mbt) · [解析](parser.mbt) | 输入行宽上限按 UTF-8 字节计（单行正文至多 10,238 字节）；源位置 `column`/`length` 按 Unicode 码点计，CRLF 只换一次行。字节限额、行数限额和提示文案由各端决定。解析失败保留原始行列 |
| 链内冲突与拓扑 | [候选索引](candidate_index.mbt) · [冲突判断](rule_conflicts.mbt) · [拓扑](topology.mbt) | 地址和端口索引只筛选候选。最终判断仍按链内执行顺序比较完整条件。无效跳转不参与可达性和环路判断 |
| 跨链匹配 | [匹配与范围拆分](flow_match.mbt) · [逐条执行](flow_step.mbt) | 直接 `ACCEPT` 和进入子链的 `JUMP`、`GOTO` 共用接口、目的地址、协议和端口的求交逻辑。单独的 `+` 匹配空前缀 |
| 返回与放行 | [链状态](flow_state.mbt) · [调用与返回](flow_calls.mbt) · [放行证据](flow_accept.mbt) · [入口审计](entry_audit.mbt) | 先处理确定路径，再处理可能路径。保留来源行、条件和端口范围。达到[预算](flow_budget.mbt)上限时明确提示复核 |
| 追踪与报告 | [单包追踪](trace.mbt) · [报告](report.mbt) · [工作台](web/app.js) | 追踪按选中的表定位。工作台统一处理 Worker 完成、失败和取消，导出错误不会改写上一次分析结果 |
| 入站首包 | [目标识别](internal/path/evidence.mbt) · [跨表执行](internal/path/path.mbt) · [路径报告](internal/path/report.mbt) | 只在单目标 DNAT 有充分证据时改写。路由绑定当前目的，过滤表只用剩余步数 |
| 预期与范围 | [逐包判定](internal/verify/verify.mbt) · [分区](internal/verify/partition.mbt) · [范围判定](internal/verify/range.mbt) | 保留未裁决和未覆盖的区间。已知反例必须能重放，优先于未知结果 |

查遮蔽和冗余时，`FW001`、`FW002` 使用完整索引。查冲突时，`FW003` 只查相反裁决。长链可能根据地址和端口分布切换索引轴。[基准报告](benchmarks/m7/review.md)区分候选访问和完整比较次数。

单包追踪中，`-i +` 和 `-o +` 不限制接口。[范围比较](docs/m15.md#匹配与边界)对网卡条件有单独的预检要求。即使从 `INPUT` 跳到带 `-o +` 的子链，或直接从用户链开始且没填接口名，这个条件也成立。`! -i +`、`! -o +` 恒不成立。`eth+` 等非空前缀仍需实际接口名。相同输入可跨入口复用子链结果，输入中的具体接口约束仍参与[缓存匹配](flow_budget.mbt)。详见[回归用例](flow_entry_audit_wbtest.mbt)和[验证依据](benchmarks/m7/review.md#接口通配)。

`FW008` 表示需要复核。对同一入口和同一协议、端口，如果已知端口和未知端口的可能放行来源各自不足一半，合并去重后才覆盖至少一半源地址空间，程序会给出通用的端口范围未知提示，保留两侧来源行。它不会据此断言 SSH 等具体服务暴露。[示例和边界](entry_scope_wbtest.mbt)涵盖 IPv4、IPv6、跨链及默认策略。

## 项目边界

- **分析核心**使用纯 MoonBit 实现。浏览器工作台使用 MoonBit 的 JS 后端，界面用原生 HTML、CSS 和 JavaScript 编写，核心包不依赖浏览器。
- **分析范围**包括静态 L3/L4 规则、冲突检测和单表模拟。命令行另支持[入站首包路径](docs/m8c.md)，限于单目标 DNAT 和给定路由。程序不读取或修改主机防火墙，不推断真实路由、连接状态或服务可达性。

## 复现测试与交叉验证

在仓库根目录运行。历史对照需要本地已有基线提交，建议完整克隆。覆盖率用 [`python3 scripts/check_coverage.py`](scripts/check_coverage.py) 重测（Linux CI 每次执行；本地请在全新检出或仓库外的干净副本中运行）。[共享词法用例](examples/tokenization-cases.json)覆盖 CLI 和工作台桥的 LF、CRLF 输入。M18 阶段在 Native 和 Wasm 间核对 36 份双版回放报告、[102 份范围比较报告](docs/VERIFICATION.md#m18-入口选择复验)（IPv4 74 份、IPv6 28 份）及 92 份入站路径报告。

```sh
moon check --target all --deny-warn
moon test --target all --release
python3 scripts/check_coverage.py
python3 scripts/check_examples.py
python3 scripts/check_m8a.py --release
python3 scripts/check_m8a.py --target native --release
python3 scripts/check_m8b.py --release
python3 scripts/check_m8b.py --target native --release
python3 scripts/test_m8b_mutations.py
python3 scripts/check_m8b_mutations.py
python3 scripts/check_m8c.py --target native --release
python3 scripts/check_m8c_mutations.py
python3 scripts/check_m10.py
python3 scripts/test_m11_mutations.py
python3 scripts/check_m11_mutations.py
python3 scripts/check_m12.py --target native --release
python3 -IB scripts/replay_m25.py
python3 -IB scripts/test_m25.py
python3 -IB -m unittest discover -s benchmarks/m215
python3 -IB -m unittest discover -s benchmarks/m216
python3 scripts/check_m163.py --release
python3 scripts/check_m163_mutations.py
python3 benchmarks/m164/test_baseline.py
python3 benchmarks/m164/test_local.py
python3 benchmarks/baseline/check_baseline.py
python3 benchmarks/m7/check_boundaries.py
python3 benchmarks/m7/check_measurements.py
python3 scripts/check_source.py
python3 scripts/test_release_provenance.py
python3 scripts/crosscheck.py --seed 20261219 --cases 4 --packets 4
python3 scripts/crosscheck.py --target native --release
python3 scripts/build_web.py
python3 scripts/check_web.py
node --test web/graph.test.cjs
python3 benchmarks/m7/check_equivalence.py
python3 benchmarks/m7/check_equivalence.py --baseline v0.1.0
python3 benchmarks/m7/check_flow.py
python3 benchmarks/m7/check_dense.py
```

`--target all` 测试需要 Node.js 和本机 C 工具链。库覆盖 Wasm、Wasm GC、JS、Native，文件 CLI 支持 Wasm 和 Native。脚本使用 Python 3.10+ 标准库，Windows 可把 `python3` 替换为 `py -3`。脚本自动构建一次并直接调用产物。

[场景回放](scripts/check_examples.py) 检查五份文件、七条示例路径、12 次规则修改对照、三种报告和进程退出码。[交叉验证](scripts/crosscheck.py) 先生成规则模型，再分别交给 Python 参考实现与 MoonBit CLI。`--cases` 是每个地址族的策略数，`--packets` 是每套策略附加的随机查询数，另有定向查询。默认种子覆盖 8 套策略、52 条追踪和 `FW001`–`FW008`。失败时输出种子、地址族、序号、数据包和规则文本。参考模型只覆盖生成子集，详细边界见 [审计报告](docs/m5-audit.md)。

改动单表验证后，用[反向检验脚本](scripts/check_m8b_mutations.py)在临时副本中复测 14 项错误，检查选表、入口、追踪、范围覆盖和预算边界。详见[M8b 验收](docs/m8b.md#本地验收)。

改动跨链逻辑后，可用下面的命令跑两组定向变异和扩展报告对照。工作台变异需要先按[浏览器验证说明](web/README.md#验证)配置 Playwright 和 Chrome。

```sh
python3 benchmarks/m7/check_mutations.py
python3 benchmarks/m7/check_extra_mutations.py
python3 benchmarks/m7/check_equivalence.py --extended --baseline v0.1.0
node scripts/test_web.cjs
python3 benchmarks/m7/check_web_mutations.py
```

## 开发里程碑（Roadmap）

| 阶段 | 状态与复现入口 |
|---|---|
| M1–M6.1 · 已发布 | [v0.1.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0) 包括双栈规则解析、静态诊断、单表追踪、报告导出和离线工作台。可查看[场景集](examples/README.md)和[发布验收](docs/release.md) |
| M6.5 · 已验收 | [根包拆分](docs/adr-001-architecture-split.md)保留原导入路径和公开接口。[双网桥](examples/docker-bridges.v4#L14-L17)的两条同类 `FW008` 在页面合并显示，展开后可分别定位，导出保留原始证据 |
| [M7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7) · 已验收 | `38538ef` 通过[三平台检查和 Pages 部署](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51109650997)。已修正[接口通配与混合端口提示](benchmarks/m7/review.md#跨厂商复核与修复)，补齐协议名、IPv6 点分尾部和 [JS、Native 三版本复测](benchmarks/m7/review.md#三版本复测) |
| M8a、M8a.1 · v0.2.0 | [批量对比](docs/m8a.md)支持双侧回放、首次差异定位、JSON 和 SARIF 导出。M8a.1 修复了高亮错位，降低了大报告的内存占用。[验收脚本](scripts/check_m8a.py)覆盖 18 组双版输入（含 7 组词法对照） |
| [M8b · Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) · v0.2.0 | [单表策略验证](docs/m8b.md)支持具体包和有限范围。Windows 和 WSL 的 Native 与 Wasm 对照了 [28 份报告及退出码](docs/m8b-retest.md)。M8b 主线提交 `45f8284` 通过[三平台检查及 Pages 部署](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51297995833) |
| [M8c · Issue #16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) · v0.3.0，4/4 | [入站首包的多表追踪](docs/m8c.md)按给定路由离线模拟 DNAT 和过滤，不读取主机路由。[`518ee12` 三平台和 Pages 验收通过](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777) |
| [M9 · CI 主线已验收](docs/m9.md#托管验收记录) | 独立接入仓库已验证教学报告、候选规则阻断、失败反例回放和修复后通过。可运行 [`python3 scripts/check_m9.py`](scripts/check_m9.py) 复测。三例可选内核试验尚未执行 |
| [M10.2 · 双栈回环试评](docs/m10-pilot.md) | 在隔离的 WSL2 环境下，10 个合成家族的 120 个主样本查询和 120 个配对查询均与内核裁决一致。探针与两轮原始记录已入库（`benchmarks/m10/probe/`），[外部基线](docs/baseline.md)用真实内核核对 13 个示例查询（13/13 一致）和 7 份文件的接受性（7/7 一致）。完整克隆中运行 [`python3 scripts/check_m10.py`](scripts/check_m10.py) 与 [`python3 benchmarks/baseline/check_baseline.py`](benchmarks/baseline/check_baseline.py) 离线复跑。外部独立留出集由保管方在仓外管理，以上结果仅涉及已见样例 |
| [M11 · 双策略比较基础](docs/m11.md) · [#17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17) | 在限定的 IPv4 TCP `filter/INPUT` 子集内，内部模块检查两份规则的[名称与分词](docs/m11.md#名称与分词)，共同分区并逐格追踪。[验收](docs/VERIFICATION.md#m116-复验)包含独立逐包对照和 11 项变异回归 |
| [M12.1–4 · 范围判定与回放](docs/m12.md) | 源码中的 [`compare-range`](#比较指定范围内的最终裁决) 报告首个已证实的动作差异、范围内等价或未知。报告保留未判定区域的原因。[外审整改与复验](docs/VERIFICATION.md#m124-外审整改)覆盖子网内的差异、双侧预算和回放证据 |
| [M16.3 · 范围证据复核](docs/m16-evidence.md) | 源码对 IPv4、IPv6 上的 TCP 和 UDP 检查每个已判分区的完整路径。用[独立逐包对照和故障注入](docs/VERIFICATION.md#m163-范围证据复验)核对漏切、预算中断和报告写出 |
| [M16.4.1 · 分区基准](benchmarks/m164/README.md) | 24 组双栈样例分别记录已分配格、未知报文占比、耗时和峰值内存。两条规则的四轴样例中，4 个未分配矩形覆盖 4,096 个包中的 3,054 个 |
| [M16.4.2 · 局部切分原型](benchmarks/m164/local.md) | 同一四轴样例用 17 格判完 4,096 个包，能找到原来未分配的差异包 |
| [M16.4.3 · 独立逐包复验](benchmarks/m164/differential.md) | 外审的 172 组小域和仓内的 146 组对照中，两版已判路径与逐包预期一致，未见已判包退回未知。大部分新增覆盖来自同一四轴样例的变体 |
| [M16.4.4 · 切分选择](benchmarks/m164/selection.md) | 源码版 `compare-range --partition local` 按地址与端口顺序筛选规则。密集样例的已判覆盖从原型的 65,175 包增至 143,535 包，仍有 118,609 包未知。默认保留全局切分 |
| [M16.5 · 源地址取反](benchmarks/m165/README.md) | `--partition local` 可按 `! -s` 排除后剩下的连续地址段筛选切点。示例中，原先未知的 1,015 个包全部判定，找到唯一一处放行改为丢弃的变化 |
| [M18 · 内置链入口](docs/m18.md) | `compare-range` 在 `INPUT`、`OUTPUT`、`FORWARD` 中选一个入口，按给定的入接口和出接口复核最终动作。调用方提供到达 `filter` 时的包，工具不推导路由 |
| [M19 · 固定连接状态](docs/m19.md) | `compare-range` 和 `trace` 共用调用方显式提供的单个 `ctstate`。支持正向 `-m conntrack --ctstate` 列表匹配，保留缺失状态时的未知结果 |
| [原生 Linux 与 WSL2 离线对照](scripts/linux_lab/README.md#只复核本地归档) | 完整检出运行 `python -IB scripts/linux_lab/client.py review wsl`。另有两批本地原生包时用 `review m10` 对照六轮的同一组 240 个查询和 8 个校准。裁决、停止行和命中集合一致，旧 WSL2 读表状态未知 |
| [M22.3 · 共享后缀](benchmarks/m22/README.md#m223-共享后缀) | 三种无环用户链拓扑各自对照不可达变换。用 `moon test internal/verify --filter 'M22.3*'` 重放 4,608 次对照及两种费用相同的缩减反例 |

**继续阅读**　[学习笔记](docs/security-learning-notes.md)用一个 SSH 反例解释为什么四个包都通过，范围验证仍会失败。主仓进度与配套项目分工见[路线图](ROADMAP.md)和[生态边界](docs/ecosystem.md)。

<details>
<summary>历史任务与回归基线</summary>

- [M1 地址模型](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/1) · [M2 解析器](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/2) · [M3 静态分析](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/3) · [M4 追踪与导出](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/4)
- [M5 交叉验证](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/5) · [M5.1 场景集](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/8) · [M6 工作台](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/6) · [M6.5 核心重构](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/9)

M7 的两组历史对照分别与优化前 `d73a0ac`、`v0.1.0` 的 `a91052c` 比较，各有 1,528 份完整报告逐字节一致。新增输入的诊断与裁决变化[单独列出](benchmarks/m7/review.md#输入与证据)。[跨链对照](benchmarks/m7/check_flow.py)默认核对审计基线 `86319e1` 的报告和预算计数，并检查相对 `v0.1.0` 的已知差异。`--strict` 直接与 `v0.1.0` 逐字节比较，会因这些差异而失败。

</details>

## 架构、技术攻关与安全设计

- [架构与关键不变式](docs/ARCHITECTURE.md)：分层、数据流、模块职责和失败语义。
- [技术贡献与攻关](docs/CONTRIBUTIONS.md)：五个核心难点的问题、取舍与验证证据。
- [M5 审计记录、验证证据和剩余风险](docs/m5-audit.md)

## 开发与复核

[开发交接](agent.md)说明当前进度和下一步，[开发日志](docs/development-log.md)按时间记录每轮改动、取舍和验证结果。

项目使用 AI 辅助编写代码、构造测试和整理审查记录。提交前可复跑单测、独立 Python 对照、浏览器验收和历史版本报告比较。涉及真实网络的变更仍需由管理员结合环境人工复核。已验证的边界和未覆盖的情况见 [M5 审计记录](docs/m5-audit.md) 与 [M7 审查报告](benchmarks/m7/review.md)。

## License

Apache-2.0
