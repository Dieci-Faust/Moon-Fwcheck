# 验证与审计总览

> 一页速览。统计口径和适用边界见下表。当前正式版为 [`v0.3.0`](release.md)，最新 `main` 状态见 [Actions](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain)。自动测试和覆盖率对应 [M16.1 UDP 范围比较复验](#m161-udp-范围比较复验)，外部基线对应 2026-12-26 的 `c33e4ce`。其余行除特别注明外对应 `518ee12` 及其后的文档提交。再次修改代码后需重新测量。
>
> 相关材料：[架构与关键不变式](ARCHITECTURE.md) · [技术贡献与攻关](CONTRIBUTIONS.md) · [README](../README.md) · [English README](../README.en.md)

## 总览表

| 评审关注点 | 已记录结果 | 口径与边界 | 原始证据 |
|---|---|---|---|
| [M10.2 回环试评](m10-pilot.md) | 在 `21974c6` 上，120 个主样本和 120 个配对查询均与两轮内核裁决及终止行一致；仓库内重跑的两轮原始记录逐项复现 240 个终止行 | 合成双栈 INPUT，限本次 WSL2 环境。探针、两轮原始计数表与环境摘要已入库，可离线从计数表重算 | [配置与查询](../benchmarks/m10/pilot.json)、[观测摘要](../benchmarks/m10/observations.json)、[探针](../benchmarks/m10/probe/probe.py)、[复核](../benchmarks/m10/probe/verify_probe.py) |
| [外部基线](baseline.md) | 4 份示例、13 个查询的裁决、outcome kind 与终止行与真实内核 13/13 一致（10 ACCEPT / 3 DROP）；7/7 示例文件被 `iptables-restore --test`（v6 用 `ip6tables-restore --test`）与 `analyze` 同时接受；外部基线 §4 另记录 Batfish 0.36.0 抽测（11 个 IPv4 查询按动作 8 一致、按裁决+停止行 7/11；ai-order 第 6 行 multiport 未建模，dual-stack.v6 不可比）与 iptables-translate/nft 定位实测 | 无特权 WSL2 用户和网络命名空间；仅覆盖回环可达的 `filter/INPUT` 示例，`ufw.v4`、双网桥与入站路径只查接受性；§4 不是功能或性能基准 | [清单](../benchmarks/baseline/manifest.json)、[内核记录](../benchmarks/baseline/kernel.json)、[检查脚本](../benchmarks/baseline/check_baseline.py)、[工具对照](baseline.md) |
| [M10.1 离线演练](m10.md) | 首批排除 9 个已见家族的 12 份文件，加入 M15 和 M16.1 示例后共 10 个家族、17 份文件。三次 CLI 调用逐项核对 9 个结果，可比实测为 0，正确率未计算 | `v0.3.0` 有 9 项独立脚本测试，加入历史摘要及 M10.2 后共 15 项。另查结果错位与索引顺序。留出集的封存状态须由保管方确认 | [已见清单](../benchmarks/m10/seen.json)、[复现](../scripts/check_m10.py) |
| 自动测试 · M16.1 | Windows 调试与发布各通过 Wasm 541、Wasm GC 489、JS 500、Native 530 项 | 默认后端 `internal/verify` 通过 169 项，含 6 项 M16.1 测试 | [命令行复验](../scripts/check_m12.py)、[开发日志](development-log.md) |
| [M16.1 UDP](#m161-udp-范围比较复验) | 四轴小域每种协议 240 个包，两种方向共 1,920 次单侧核对 | 另以手写用户链路径复核 174 次比较。IPv6 双版比较尚未实现 | [DNS 回放](m16.md)、[IPv6 可行性评估](m16-ipv6.md) |
| [M15.2 排除条件](#m152-排除条件复验) | 1,152 个包逐一核对，双侧按 135 格比较，两种顺序均用 381 步 | 另以手写路径核对 56 次单侧求值和 200 次含不同预算的范围比较 | [四轴与端点](../internal/verify/m152_exclusions_wbtest.mbt)、[链间调用](../internal/verify/m152_chains_wbtest.mbt) |
| [M15.1 入站网卡](#m151-入站网卡复验) | 9 个名称、5 个端口，180 次单侧求值和 304 次双向范围比较 | 包括相同输入的左右交换和不同预算。每次只比较一个入站网卡 | [回放示例](m15.md)、[命令行复验](../scripts/check_m12.py) |
| [M14 双版用户链](#m14-双版用户链复验) | 16 个端口的双侧预期，320 次单包对照，358 份双向预算报告。另测四轴内部例外和同动作不同路径 | 单张 `filter` 的 IPv4 TCP INPUT。任意循环保守返回未知。未验证真实连通性 | [SSH 示例与适用范围](m14.md)、[命令行复验](../scripts/check_m12.py) |
| [用户链切分与选表](#用户链切分与选表复验) | 原 480 包样本只用两格六步即可证明全部丢弃。双栈 320 份合成策略的输出矩形由 69,208 减至 62,628 | 单表 `verify`。预算未增加，仍可能有额外切点。双版后续支持范围见 [M14](m14.md) | [复现输入](m13.md#用户链与切分成本)、[实现边界](m8b.md#用户链切分的边界) |
| [M13.3 结果复验](#m133-结果复验) | 637 次比较，已判 54,626 包次，未知 81,213 包次。已判部分符合独立预期 | 包含重复输入、交换和受限预算。用户链当时单独在 M8b 评估 | [重算方法](m13.md#如何重算)、[两包注入例](m13.md#两包最小反例)、[用户链评估](m13.md#用户链与切分成本) |
| [M13.2 分区与预算](#m132-覆盖与预算复验) | 40 组共 6,021 格，38 组有差异、2 组域内等价。另测预算中断、剩余点集和反例回放 | 有限合成样本。受限时交换左右可能改变结论 | [逐点覆盖](../internal/verify/m13_coverage_wbtest.mbt)、[预算测试](../internal/verify/m13_limits_wbtest.mbt) |
| [M13.1 独立小域](#m131-独立小域复验) | 40 组共 8,548 包次，4,552 包次两版动作不同。四后端调试与发布的导出一致 | 只建立输入域内逐包预期，生产分区和预算对照见 M13.2 | [复现与导出](m13.md#复现与导出)、[测试模型性能](m13.md#模型性能) |
| [转换一致性](m11.md#m115-转换一致性) | 每轮 134,695 + 2,574 = 137,269 次单侧对照，含同包不同上限及左右交换 | 规则前缀覆盖 /0 至 /32。全端口枚举只针对一条规则。逐条断言地址区间、端口集合、协议、动作和原文位置 | [参考模型](../internal/verify/m11_reference_wbtest.mbt)、[原有对照](../internal/verify/m11_consistency_wbtest.mbt)、[新增对照](../internal/verify/m11_ipv4_wbtest.mbt) |
| [共同分区](m11.md#双侧判定与预算) | 无关切点反例缩为两格。真实 257 格在限额 256 时保留最后一格未判定 | 区分原始双侧追踪、单包上限、共享预算和未分配区域 | [逐格追踪](../internal/verify/comparison_regions.mbt)、[分区及预算测试](../internal/verify/m11_regions_wbtest.mbt) |
| [M12.1–2 整域判定与回放](m12.md) | A/B 用 20 步为未知，21 步定位第六格差异。A/C 用 15 步完整覆盖四格，判为等价。测试从两份原文回放差异包 | 仅比较给定 IPv4 TCP 范围内两侧最终动作。差异与未知可共存 | [判定实现](../internal/verify/comparison.mbt)、[回放复验](#m122-本地复验) |
| [M12.3 双侧范围比较](m12.md#m123-命令行与-json) | `compare-range` 在 256 格恰好用完 50,000 步时判等价，少一步或一格均保留未知 | 源码命令。三态判定、错误退出与报告写出分别检查 | [进程对照](../scripts/check_m12.py)、[复验记录](#m123-本地复验) |
| [M12.4 交叉复审](m12.md#m124-交叉复审) | 25 包内及源、目的子网内部的差异可定位，双方未支持时整域未知，10,001 步反例按原上限回放成功 | 仅合成输入与仓内示例。独立逐包预期见 M13.1 | [九项回归](../internal/verify/m12_review_wbtest.mbt)、[整改与复验](#m124-外审整改) |
| M9 接入验收 | Windows 调试与发布各通过 Wasm 405、Wasm GC 357、JS 368、Native 394 项。私有接入仓库用固定 RC3 构建，手动阻断合成回归，重放反例并复验修复 | 2026-12-24 共新增 7 项命令行测试。Windows RC1 与 WSL RC2、RC3 通过 10 组接入回归、27 项报告及退出码负例、2 项构建负例 | [验收记录](m9.md#托管验收记录)、[外审处置](m9-review.md)、[回放](../cmd/main/m9_wbtest.mbt)、[边界](../cmd/main/m9_bounds_wbtest.mbt)、[进程对照](../scripts/check_m9.py) |
| 代码覆盖率 | **6,298 / 6,602 = 95.40%** | Wasm 默认测试，2026-12-28 在 M16.1 仓外副本复测。Linux CI 每次由 [`scripts/check_coverage.py`](../scripts/check_coverage.py) 重测并要求不低于 95.0%。只统计 MoonBit，外部 Python、Node 和浏览器检查不计入 | [覆盖率脚本](../scripts/check_coverage.py)、[开发日志](development-log.md) |
| 变异锁定 | M7 **136/136**（MoonBit 126 + Web 10）、M8b 14 项定向 + 44 项额外、M8c **18/18**、[M11 **11/11**](#m116-复验) | 每项只改一处，必须由指定断言检出。编译失败、超时或其他失败不算检出，变异前后各跑正常对照 | [ADR 001](adr-001-architecture-split.md#变异测试)、[M8b 复测](m8b-retest.md)、[M8c 验收](m8c.md#m8c4-独立验收) |
| 性能 | Native 库内 `sport-mix` 5,000 条：815.125 → 20.604 ms（**约 40×**）；`fixed-src` 约 19× | M6 → `399d389` 同机三版本；预热 3 轮、计时 9 轮，报告逐字节一致。**只代表该受测分布**，部分分布会退化 | [M7 审查](../benchmarks/m7/review.md#三版本复测)、[原始数据](../benchmarks/m7/measurements/review/native.json) |
| 内核源码核对 | 对照 **Linux 6.8** `ip_tables.c`/`x_tables.h`、iptables 1.8.7 源码与 1.8.10 离线翻译 | M7 校正 `-i +`/`-o +` 空前缀和取反语义，当时只核对源码与离线翻译。M10.2 回环试评未覆盖空前缀 | [M7 跨厂商复核](../benchmarks/m7/review.md#跨厂商复核与修复)、[M9 计划](m9.md) |
| 跨厂商/独立审计 | Claude Opus、Gemini Neon 评审，Codex 独立复测；M8b 候选审计后修复并复审 | 发现并修复接口通配、词法转义、孤立 CR/行长、范围分区、路径证据等问题；原报告和工具未入库，独立性有限，大样本数字未全部本地复跑 | [M8b 审计](m8b-cross-audit.md)、[M8c 复核](m8c-review.md)、[M7 跨厂商复核](../benchmarks/m7/review.md#跨厂商复核与修复)、[M5 审计](m5-audit.md) |

## 技术亮点摘要

- **未判定保留原因**　未建模条件、缺失接口或表、预算耗尽可产生 `UncertainMatch`、`StepLimit` 等结果。退出码优先报告错误，其次是已证实的策略违反或双侧范围差异，再检查未裁决和告警阈值。
- **跨后端与历史对照**　M16.1 在 Native 与 Wasm 间核对了范围比较的 71 份、M8c 的 92 份、M8b 的 28 份及 M8a 的 36 份报告，结果一致。早期 M7 验收另与 M6、v0.1.0 各逐字节比对了 1,528 份历史报告。独立参考和定向变异用于检验多后端共用的逻辑。
- **规则输入**　每份规则在 CLI 中限 4 MiB、20,000 行，在工作台中限 256 KiB、2,000 行。CLI 读取和工作台导入规则文件时均拒绝无效 UTF-8、NUL 和孤立 CR。[物理行正文](../internal/terminal/input.mbt#L13-L35)最多 10,238 个 UTF-8 字节，首行计入可选 BOM，行尾 LF 或 CRLF 不计。
- **名称检查**　表名、链名、跳转目标、接口名及未建模的模块和选项名最多 128 个 Unicode 码点，拒绝空白和[控制字符](../internal/terminal/control.mbt)，包括双向格式控制符。查询中的表名、链名和接口名也受检查。注释和普通参数按[分词约定](../README.md#输入约定与限制)处理。
- **CLI 报告与步数**　单份报告上限 16 MiB。`compare`、`compare-range`、`verify` 和 `trace-path` 在限额内预留末尾 LF，`analyze` 和 `trace` 按[补换行前的渲染结果](../cmd/main/main.mbt#L292-L304)计。`compare` 和 `verify` 各有 50,000 步的整批预算。`compare-range` 默认分配 256 格，双侧共享 50,000 步，每侧每包最多 10,000 步。单包 `trace` 的 `--max-steps` 上限为 100,000。
- **性能优化有证据也有边界**：双轴候选索引在源端口互斥等长链上把候选访问降为 0，带来约 40× Native 提速；同时如实记录双轴唯一目的地址在 1,000 条时的退化，以及混合预算回退的额外成本。
- **外部内核基线**：用无特权 WSL2 命名空间对 4 份示例、13 个查询做真实内核对照，裁决、outcome kind、终止行与 `trace` 输出 13/13 一致；7 份示例文件的 `iptables-restore --test`（v6 用 `ip6tables-restore --test`）接受性与 `analyze` 的解析诊断 7/7 一致。[外部基线](baseline.md) §4 另记录 Batfish 0.36.0 抽测（11 个 IPv4 查询按动作 8 一致、按裁决+停止行 7/11；ai-order 的 multiport 行未建模；dual-stack.v6 不可比）与 iptables-translate/nft 的定位实测，非功能/性能基准。
- **明确未验证范围**：三例真实内核试验（M9）尚未执行；真实路由、连接跟踪、服务监听和外部报告的大样本原始批次不在已复现结论内。见 [M9](m9.md) 与 [M10 评测](../ROADMAP.md#集成与独立验证)。

## M16.1 UDP 范围比较复验

2026-12-28，Windows RC3 全目标严格检查、调试与发布均通过，数量见[总览表](#总览表)。WSL2 RC2 独立副本通过 Wasm 严格检查、调试和发布各 541 项以及发布版进程对照。以下复验均使用离线输入。

```sh
moon test internal/verify --filter 'M16.1*'
python3 scripts/check_m12.py --target native --release
```

- [协议与证据三项](../internal/verify/m16_protocol_wbtest.mbt)检查协议别名、输入错误优先级、未知报告和两个方向都用错协议的证据。JSON 数字、通配协议及不受支持的查询均被拒绝。已建模的 TCP 和 UDP 规则可以同时出现，未建模条件仍会在两侧完整预检时被识别。
- [平面规则两项](../internal/verify/m16_grid_wbtest.mbt)覆盖两端口轴的 0 和 65535，以及 4 个源地址、2 个目的地址、5 个源端口、6 个目的端口的手写小域。按协议和左右顺序逐包核对 1,920 次单侧动作、步数、停止行与原始追踪。TCP 用 3 格、10 步判等价。UDP 用 120 格、1,035 步查完，6 个包的动作不同。333 步时未知，334 步时首个已证实差异为格号 33。
- [用户链一项](../internal/verify/m16_chains_wbtest.mbt)以[独立的递归路径](../internal/verify/chain_oracle_wbtest.mbt)核对 160 次单侧求值、174 次范围比较，含左右交换和三种预算。UDP 主例 7 格 70 步。共享 40 步仍未知，第 41 步确认端口 53 的差异。单包上限降为 5 步时，端口 53 无完整证据，首个已证实差异变为端口 55。TCP 在两侧均命中第 4 行，只需 1 格 2 步。
- [进程检查](../scripts/check_m12.py)新增 12 份报告。Native 和 Wasm 合计对照 71 对 JSON 和退出码，包括 32 份差异、19 份未知、12 份等价和 8 份策略错误，每端回放 64 条首差单侧证据。单独用 [M14 的 `dab07f1`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/dab07f122c6300f21980fc70dc8b86546da772f5) 和当前 Wasm 发布版逐字节核对 41 对旧报告。旧版只因 UDP 规则而未知的输入现在可判定，未计入这 41 对。
- 在仓外分别注入协议解析、预检、单包约束、平面求值、两种分区路径、代表包、链内复核、证据归纳、报告协议和写出检查共 11 种错误。Wasm 调试与发布各检出 11/11，前后对照各通过 6 项。另复跑 M8b 和 M11 共 25 项变异。

[IPv6 评估](m16-ipv6.md)使用单表 `verify` 和 `trace` 实测进位、最大地址和子链。该评估未验证 IPv6 的双版比较，当前 `compare-range` 仍拒绝 IPv6 查询。

## M15.2 排除条件复验

2026-12-28，基于本地 M15.1 继续。Windows RC3 的全目标严格检查、调试和发布测试均通过，数量见[总览表](#总览表)。WSL2 RC2 在独立副本通过 Wasm 严格检查、调试与发布各 535 项和发布版进程检查。以下为离线合成回归，未运行内核试验。

```sh
moon test internal/verify --filter 'M15.2*'
python3 scripts/check_m12.py --target native --release
```

**四个方向的排除。** [六项测试](../internal/verify/m152_exclusions_wbtest.mbt)用两个 /29、三个源端口和六个目的端口构造 1,152 个包。在手写的 135 格中逐包对照 `Rule::matches_v4` 和原始单包追踪，216 个包放行。单表 `verify` 在 246 步内查完。与默认放行的空链比较，两个方向各用 381 步，首个差异均为格号 1。另查全域排除、域外排除、IPv4 和端口两端、重叠与乱序列表、正向补集等价及合并前的 15 个位置限制。原有[预检测试](../internal/verify/m11_adapter_wbtest.mbt)仍区分缺分隔、输入错误与未支持条件。

**网卡与用户链。** [三项测试](../internal/verify/m152_chains_wbtest.mbt)覆盖 `Jump`、`Goto`、`RETURN` 和三次端口取反。用手写端口表和[递归参考](../internal/verify/m15_oracle_wbtest.mbt)对照 `eth1`、`lo` 两个名称下的 56 次单侧求值和 200 次双版比较，含左右交换及三类预算变化。`eth1` 的唯一差异在端口 103，21 步仍未知，22 步证实，31 步查完。`lo` 两格共 8 步等价。另查三层排除产生 34 段时，传入子链的范围不能截断。给 67 格时未知，第 68 格发现端口 81 的唯一差异，第 69 格完成。

**进程与回放。** [进程脚本](../scripts/check_m12.py)新增 11 份报告，含 6 份差异、4 份等价、1 份未知。对两个地址方向和两个端口方向分别核对边界和正向等价写法。离散目的端口样例在 4 步时等待右侧默认动作，5 步证实端口 1 的差异，后四格仍未知。[文档示例](m15.md#m152-地址与端口排除)的 12 格共 41 步，另外直接回放格号 3 和 5 的两侧追踪。Native 与 Wasm 发布版共对照 59 份 JSON 及退出码，26 份差异、16 份未知、9 份等价、8 份策略错误，每端回放 52 条首差单侧证据。

**反向检查。** 在仓外逐项注入 8 种错误，涉及拒绝有效排除条件、丢失取反标记、按正向匹配复核、覆盖关系错误、把排除子网传入子链、遗漏端口补集、缩短补集和截断碎片。初版 `Goto` 样例只在子链检查目的地址，未检出源地址范围传错。给子链补上源地址条件后，Wasm 调试与发布各检出 8/8，前后各通过 9 项正常对照。M8b、M11 的判定器单测与 14、11 项变异也通过。

## M15.1 入站网卡复验

2026-12-28，从 [M14 的 `dab07f1`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52316049975) 继续。下列结果为本地复验。Windows RC3 通过全目标严格检查、调试和发布测试，WSL2 RC2 通过 Wasm 严格检查、调试和发布各 526 项及 Wasm 发布版进程检查。

```sh
moon test internal/verify --filter 'M15.1*'
python3 scripts/check_m12.py --target native --release
python3 scripts/check_m10.py
```

- [准入与证据](../internal/verify/m15_interface_wbtest.mbt)检查名称的 128/129 码点边界、缺失和无效字段、不可达规则、取反与出站条件、`Goto` 返回、双侧同时用了错误网卡以及报告写出前的校验。含 `-i` 但缺少 `inIface` 时，原有整域未知仍保留。
- [手写路径](../internal/verify/m15_oracle_wbtest.mbt)在 100–104 端口内独立列出精确名称、前缀是否命中及切点。用域外端口表示网卡未命中的规则，保留跳过步骤。9 个名称分别交换左右，逐包核对 180 次单侧求值。每个方向 152 次比较，涵盖完整预算与 `eth0`、`eth1`、`lo` 的分区、单包和总步数限制。检查每格内全部端口、代表包、步骤、停止位置、未判定区域和首个差异回放。`eth1` 只在端口 102 有差异，若忽略首条规则的网卡条件就可能漏切。
- [进程检查](../scripts/check_m12.py)增加 7 份网卡报告，Native 与 Wasm 发布版逐字节一致。改写 `model.inIface` 或任一侧 `packet.inIface` 均被拒绝。另查 4 个无效名称，并从[文档](m15.md)直接执行比较和两次单包追踪。`eth1` 的 TCP 22 从默认丢弃变为第 3 行放行，6 步未知，7 步证实差异。
- 在仓外分别注入 8 种单点错误，涉及空名称、单包域、取反准入、网卡规则扁平化、右侧切点、路径匹配、双侧错误网卡和报告名称。Wasm 调试和发布各 8 项均触发对应测试，前后对照各通过 6 项。另复跑 M8b 和 M11 共 25 项既有变异。结果只覆盖这些合成样例。
- [已见清单](../benchmarks/m10/seen.json)把两份新规则归到 `admin-ssh`，14 份文件共 9 个家族。临时 Git 仓库复核基线内容和后续新路径的首次登记，另按历史记录离线回放 240 个裁决与终止行。未使用外部留出集或执行内核试验。

## M14 双版用户链复验

2026-12-28，基线为 [`fe615c4`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52310504377)。三位子智能体在开发前分别检查准入、执行证据和分区预算，提交前交叉复审。当前 [SSH 示例](m14.md)在 Windows Native 和 Wasm 发布版都得到四格、22 步、两个方向相反的变化。10 步仍未知，11 步找到第一个差异，另两格未知。

```sh
moon test internal/verify --filter 'M14*'
python3 scripts/check_m12.py --target native --release
```

- [预检六项](../internal/verify/m14_admission_wbtest.mbt)覆盖已声明和缺失目标、保留名、循环、不可达规则、两侧错误优先级与诊断上限。对 300 个独立自环另跑双后端，均为整域未知、零步，列出 256 个回边和一条截断提示。
- [独立参考三项](../internal/verify/m14_oracle_wbtest.mbt)用两份手写控制流预测 16 个端口的每步事件，单包上限 1–10 共核对 320 次。手工固定 12 个区间，179 种预算各交换一次，共 358 份报告。完整比较 154 步。分区名额充分、单包上限 10 时，57 步未知，58 步找到索引 4 的差异。另四份四轴样例每份覆盖 256 包、81 格、646 步，唯一例外在索引 40。将放行改为丢弃后，两版走不同路径但最终动作相同。
- [证据四项](../internal/verify/m14_evidence_wbtest.mbt)复用 M13.3 两包例，核对插入顺序、停止链与待执行位置，拒绝错配默认策略、路径替换和截断的完整证据。反复调用的无环样例在单包上限和共享预算处停止。
- [进程检查](../scripts/check_m12.py)保留原平面断言，增加 8 份用户链报告和每后端 6 次单侧差异包回放。另核对 M13.1 的 40 行与 M13.2 的 10 行 JSON，Wasm 调试与发布摘要和原记录一致。WSL2 RC2 通过严格检查、调试和发布各 520 项及 Wasm 发布版进程检查。

**仓外补测。** 下列临时检查使用离线合成数据，未纳入 CI。样本互有重复，不能用于估算生产正确率。预检与执行的 6 项、8 项单点变异在 Wasm 调试、发布中均触发指定测试，前后正常对照通过。

- 种子 140513，90 对无环配置分别给充足和受限预算。180 份报告的 9,950 个矩形共覆盖 46,080 包次，符合独立递归预期。74 份有差异、70 份未知、36 份范围内等价。
- 种子 14061407，72 份五链策略分别与仓内修改版作双向比较。144 份报告、9,318 格的 34,176 个边界采样符合预期。此项只查采样点。
- 种子 `0x1410`，256 份合成调用图分别用入度消减法判环，128 有环、128 无环，准入一致。另测 9,900 层跳转后逐层返回，共 19,802 步。补一条回边后整域未知，零步。

## 用户链切分与选表复验

2026-12-28，Windows RC3。基线为 [M13.3 的 `e2b318a`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52305723340)。用 [480 包和 432 包输入](m13.md#用户链与切分成本)在仓外逐版复现。初版 M8b `97853e7`、`v0.3.0` 和基线的 Wasm 发布版结论相同，[旧分区器](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/e2b318af90f311a326e2c1cac3bd63425f360d3d/internal/verify/partition.mbt)自 M8b 起就以整条查询检查子链。

**并发假设。** 初版和基线的 Native、Wasm 各测两条单请求和两种交替顺序，每种构建另跑 8 次串行和 32 次并行进程调用，并行度 8。176 次调用的同一输入输出和退出码一致。两条要求在这批共享步数足够的交替请求中也与分别运行吻合。分区和追踪在请求内按顺序执行，步数由整批按输入顺序扣除。单进程足以复现多切，进程间复验不能证明任意共享内存访问都安全。

**选表。** 旧 [`Selection::trace`](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/e2b318af90f311a326e2c1cac3bd63425f360d3d/internal/compare/compare.mbt) 在非首表时临时换位，完成后复原。480 包例只有第 0 张表，不走这条路径。现在选中非首表时，用相同地址族的空解析结果创建独立的表列表，复用原表对象和位置，保留来源序号。仅替换选表实现做前后对照，在 Native 和 Wasm 上各跑 64 种调用，共 256 次。覆盖双栈、同名或缺失表、显式序号、`verify` 两种模式与 `compare` 的 JSON 和 SARIF。各组退出码与两个输出通道均相同。

| 单表范围样本 | 修正前 | 修正后 |
|---|---|---|
| 仅目的端口 0 进入 X，X 的例外只匹配 1，480 包 | 270 格，实查 256 格、684 步，余 56 包未知 | 两格、6 步，`PROVEN` |
| 同一规则，源端口缩为 0–8，432 包 | 243 格、648 步，`PROVEN` | 两格、6 步，`PROVEN` |
| 同链先丢弃目的端口 1，随后放行其中一部分，480 包 | 实查 256 格、598 步，余 56 包未知 | 三格、7 步，`PROVEN` |
| 0–1 进入 X，子链含离散端口 0、2、…、14，1,536 包 | 不可达端口仍占用切点，超出 256 格 | 正向和取反各 162 格、534 步。丢弃版均通过，放行版均能发现 3 个例外包 |

**仓内回归。** [独立参考](../internal/verify/chain_oracle_wbtest.mbt)先用手写条件递归求出完整路径，再核对实际报告与独立预算。两组共 12 个端口样本、133 次调用，涵盖多入口经同一后继链、显式与隐式返回、`Goto`、重入、循环、首反例和两种步数耗尽。[切分专项](../internal/verify/chain_cuts_wbtest.mbt)另查第三入口回退、三次取反产生 34 段时保留端口 81、恒真地址条件、歧义字段和部分命中。实际分区预算仍为 256，整批仍为 50,000 步。

```sh
moon test internal/verify/chain_oracle_wbtest.mbt
moon test internal/verify/chain_cuts_wbtest.mbt
moon test internal/compare
python3 scripts/check_m8b.py --target native --release
```

**仓外复核。** 下列临时脚本未纳入 CI。样本均为离线合成输入，未使用留出集或真实内核。分区数、代表包步数和输出体积分别记录，均不能直接换算成耗时或生产正确率。

- 在仓外逐项注入 7 个错误，分别涉及父域传递、同链遮蔽、第二与第三个入口、地址裁剪、离散端口裁剪和端口取反。Wasm 调试与发布各 7/7 命中指定断言，前后各 9 项对照通过。WSL2 RC2 的正常副本通过 Wasm 严格检查、调试和发布各 507 项测试，以及 28 份 M8b 进程报告检查。
- 种子 133，IPv4 和 IPv6 TCP 各 160 份四链策略，单包上限 1、4、12、50。按手写递归参考核对每包路径、动作、停止位置、反例及覆盖。原表与前置 `nat` 后显式选择第二表各运行 1,280 项，每轮 102,400 包次。每轮 654 项未知、600 项违反、26 项符合，均与独立预期一致。原表输出矩形总数下降约 9.51%。另测 4 批 16 条、8,192 包次的分区与步数上限。
- 种子 `0x1408b`，256 份双栈策略，含 TCP、UDP、ICMP、接口、取反、循环和限额。9,894 个矩形的 28,328 个包逐点与具体包追踪比对，均吻合。此项共用生产追踪引擎。
- 相同 Windows RC3 发布构建，基线与修正后独立 IP 区间调用方的 Wasm、JS 分别保持 17,623、48,267 字节。Wasm 命令行 701,741 → 703,359，JS 桥 1,328,640 → 1,327,732，单文件 HTML 1,480,550 → 1,479,624 字节。两版均通过本地 README 独立调用检查。

## M13.3 结果复验

2026-12-28，Windows RC3。开工前在 [M13.2 的 `f95602e`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52300944277) 仓外副本复跑原 494 项、M12 的 37 项和 M13 的 10 项。三位子智能体分查覆盖与预算、统计、输入优先级。另从原文解读插入顺序、地址和端口，重算 8,548 包次与 637 次报告的结论、首个已证实差异和步数，均一致。追加 5,696 次双向混合预算核对通过。临时扩展批次不计入仓内统计。

**可复算结果。** [10 组统计](m13.md#如何重算)已纳入原有 6 项 M13.2 测试，另有 3 项 [M13.3 预检和用户链测试](../internal/verify/m13_extension_wbtest.mbt)。按 JSON 行的 UTF-8 字节排序，以 LF 连接且末尾无 LF，分组结果 SHA-256 为 `76ea15d8c276c705137d9222157a8bd10ec476127682b725450646986994f8de`。四后端调试和发布的 8 份结果相同，原始 40 组另按 [M13.1 摘要](#m131-独立小域复验)复核不变。审查者在仓外去掉统计函数的生产报告输入，仅由手写条件、预算和剩余区域重算，10 组字段一致。

**故障注入。** 仓外 Wasm 调试和发布分别检出 [M13.2 的 14 项](#m132-覆盖与预算复验)与下列新增 9 项。每项均核对单项失败、测试名与指定断言位置，统计类另核对组名。两套注入各自前后分别通过正常 6 项和 13 项。临时变异未加入 CI。另用 CLI 在原版、注入后和恢复后实测[两包端点漏切](m13.md#两包最小反例)，仅注入后误判等价。

| 新增变异 | 触发的检查 |
|---|---|
| [计数](../internal/verify/m13_results_wbtest.mbt) 4 项 | 只要有完整格就视为全域已判，只计代表包，用输出矩形数代替完整格数，反向用完整格数代替矩形数 |
| [输入](../internal/verify/m13_extension_wbtest.mbt) 2 项 | 调换诊断侧别、错误接受单包 0 步 |
| [链切分](../internal/verify/partition.mbt) 3 项 | 整域 Jump 后漏掉调用方切点，整域 Goto 后保留多余切点，未进入子链收集切点 |

**进程复核。** Native 与 Wasm 发布版通过 M8a、M8b、M8c 与 M12 对照。按 [M13.2 五种预算](#m132-覆盖与预算复验)复验 Native 的 200 份报告，42,740 包次完整覆盖，8,784 个已判包次动作均吻合。另在基线副本比较用户链的 72 次 Native 与 Wasm 调用，含 34 次 `verify`、25 次 `trace` 和 13 次 `compare-range`，两端退出码、stdout、stderr 一致。对[保守切分样本](m13.md#用户链与切分成本)另做两批各 240 个具体包的离线核对。WSL2 RC2 仓外通过 Wasm 严格检查、调试与发布各 497 项和 M12 发布版进程检查。

未修改生产代码或接口。上述控制流样本只评估已有路径和范围验证，不证明任意用户链的语义正确性。未运行真实内核试验，未接触 M10 留出集。

## M13.2 覆盖与预算复验

2026-12-28，Windows RC3。运行 [6 项 M13.2 测试](m13.md#如何复验)，覆盖生产报告的范围、逐点归属、预算、双侧证据与首个已证实反例。M13.1 四后端调试和发布的 40 组导出与 M13.1 提交的基线一致，摘要见下方 [M13.1 复验](#m131-独立小域复验)。WSL2 RC2 仓外 Wasm 严格检查通过，调试和发布各 494 项及 M12 发布版进程对照通过。

**区分统计范围。** [40 组原顺序](m13.md#m132-覆盖与预算)的 8,548 包次、6,021 格和 43,227 步经仓外 Python 直接从导出原文和范围另行复算。下列统计包含同一输入的重复调用，各自单独计数，不作为独立样本量或正确率。

| 检查范围 | 实测结果 |
|---|---|
| 仓内 MoonBit 测试，仓外临时计数 | 含左右交换、预算变化和三个额外样本，共 637 次比较。按名称与三项预算去重为 634 组。356 次 `Different`，其中 238 次仍有未知区域，275 次 `Unknown`，6 次 `Equivalent`。共 135,839 包次、75,211 个报告矩形、316,860 步 |
| 审查者仓外补测 | 双向改变三项预算，另做 16,432 次调用，含重复参数。预期计步、未知原因、剩余点集和首个差异证据均吻合 |
| 仓外 Native 发布版进程对照 | 40 组各跑默认、单包 1 步、1 格、共享 4 步以及 3 格和单包 2 步共用 5 步。用 [M12 检查](../scripts/check_m12.py)核对 JSON、退出码、预算和反例索引，再展开报告区域与 `actions` 对照。200 份中 73 份不同、125 份未知、2 份等价。42,740 包次均恰属一个区域，8,784 个已判定包次的双侧动作吻合，未知点不计入动作对照 |

**两轮审查。** 开工前区分包号与格号、显式与默认动作、受限预算交换。提交前发现遗漏触端切点的两种变异均能通过当时默认 493 项。增加源、目的端口各一个三包样本后，按轴单独注入上端或下端漏切均触发对应格数断言。补测两侧预算平局、逐级降低单包上限、混合限额，并让额外样本复用原文检查。复审者已重新核对修正。

**最终故障注入。** 仓外 Wasm 调试与发布各 14/14 项命中指定用例、断言位置和样本，每轮前后正常 6/6。检查切点、代表包和反例的变异直接改动临时生产副本。报告改写在生产归纳之后注入，避免由生产预检先拒绝。临时计数、扩展运行与注入脚本没有加入 CI，6 项 MoonBit 测试随默认套件执行。

| 故障 | 命中依据 |
|---|---|
| 切分 5 项 | 下端、上端触界漏切，漏掉右侧切点，域外规则和全域终结后的规则额外切分。分别核对 `touch-sport`、`interior`、`early-stop` 的独立格数 |
| 预算与证据 5 项 | 相同限额归错原因、代表包改取目的端口上界、误报总步数、单包中断位置错误、共享步数中断侧别错误。核对双侧坐标、计步及待执行位置 |
| 结论与几何 3 项 | 末差异覆盖首差异、重复首格、首格越界。分别触发差异索引、重复占用或范围断言 |
| 原文 1 项 | 删除 `early-stop` 中不可达的第三条规则，动作不变，原文与整数条件的规则数对照仍可检出 |

未发现本批正常输入的生产误判。只覆盖当前支持的 IPv4 TCP 单表 INPUT 子集。非法和未支持输入继续由 M11、M12 检查。

## M13.1 独立小域复验

2026-12-28，Windows RC3。四后端严格检查、调试及发布测试和仓外 Wasm 覆盖率见[总览表](#总览表)。[4 项测试](m13.md#复现与导出)覆盖枚举上限、手算、固定种子和原文一致性。四后端的调试、发布分别导出 40 条 JSON。按每行 UTF-8 字节排序，以 LF 连接且不加末尾换行，八份输出逐字节一致，SHA-256 均为 `c37b3f17e028c557b9568372ac1757caff680366e1fb47778320efba6557a604`。WSL2 RC2 另跑 Wasm 严格检查、调试与发布各 488 项及 M12 发布版进程对照。

**独立复核。** 在仓外用 Python 仅从导出的原文和范围重新解释插入顺序、子网和端口集合，8,548 包次的两侧动作与 MoonBit 逐点吻合。按 TCP 四元组去重为 8,395 个，手算组间有意复用范围。32 组生成样本共 64 侧的 256 条规则和 64 个默认动作均有命中。相同动作可能掩盖路径变化，另用原文对照检查实际条件与顺序。仓外脚本未入库。仓内复现入口见[样本检查](../internal/verify/m13_samples_wbtest.mbt)与[双路径计时](m13.md#模型性能)。

**复审与故障注入。** 复审发现删除 `path-only` 的显式丢弃仍可得到相同动作，先乘后检查也可能令大域体积回绕。已固定手算组原文与答案的校验值，增加溢出和 4,096／4,097 包实际枚举边界。仓外逐项注入以下 12 个错误。Wasm 调试及发布各命中 12 项指定断言，每轮变异前后各跑 4 项正常对照。按目标测试、失败位置、失败值或包坐标与单项失败汇总核对，编译错误和无关失败不计。注入过程未加入 CI。

| 类别 | 注入与命中位置 |
|---|---|
| 数量 2 项 | 先乘导致上限检查回绕、放宽到 4,097。分别触发超大乘积和枚举拒绝断言 |
| 枚举与动作 7 项 | 源下界、目的上界、端口上界改为开区间，反向遍历规则，右侧误用左侧，源坐标误用目的偏移，默认改成固定丢弃。分别由手算组的坐标或单侧动作断言检出 |
| 样本 3 项 | 同时抹去显式丢弃的原文与条件、改变种子、仅将原文端口改成 102。前两项触发校验值，最后一项由原文和有序条件对照检出 |

M13.1 仅建立独立预期，生产报告的逐点对照见 [M13.2](#m132-覆盖与预算复验)。

## M12.4 外审整改

2026-12-28，基于 `d1ece15` 和下方[外审复核](#m124-外审复核)。两份评审意见按复现结果合并处理。已测正常输入未发现误判等价。遗漏子网切点导致错误等价的现象只在注入故障时出现。

| 检查对象 | 现在覆盖的行为 |
|---|---|
| [子网切分](../internal/verify/m12_review_wbtest.mbt) | 逐轴复用下方两份手写输入。分别验证三段闭区间、8 步、首差异索引 1、左右裁决及交换后的结果。CLI 再核对每格和首差异双侧回放 |
| [诊断显示](../internal/verify/m12_report_wbtest.mbt) | 复用[终端转义](../internal/terminal/control.mbt)。PARSE002、005、006 的控制字符在输出字节与 JSON 解码后都以可见文本呈现。保留原解析消息、侧别、表索引与原文位置。另查 `!-s` 的分隔符错误 |
| [判定与渲染](../internal/verify/comparison.mbt) | 内部查询先查预算与地址族。归纳校验各格的计步、共享上限、INPUT 跳过事件和末步动作。[渲染](../internal/verify/comparison_report.mbt)检查格数、步骤副本长度与内容，拒绝等长改写。包内手造的错误证据单独测试 |
| [报告检查](../scripts/check_m12.py) | 核对域内有序无重叠覆盖、完整格每一步的结构、诊断和未知原因。固定示例还查端口 21 的两侧跳过动作与位置、仅分一格后剩余的 23–443 整段、单步限制下中间格停在左侧第 7 行、49,999 步末格各用 99 步且停在右侧第 102 行 |

```sh
moon test internal/verify --filter 'M12.4*'
moon test internal/verify --filter 'M12*'
python3 scripts/check_m12.py --target native --release
```

**回归。** Windows RC3 调试与发布四后端及仓外 Wasm 覆盖率见[总览表](#总览表)。Wasm 有 14 项 M12.4 专项、共 37 项 M12 测试。Native 与 Wasm 发布版逐字节对照 33 份 JSON 和退出码，含 15 份差异、8 份未知、2 份等价、8 份策略错误。每端回放 30 条单侧证据。策略错误计入输出校准和恰好 16 MiB 两份，末尾 LF 计入上限。再多 1 字节时要求退出 2、stdout 为空且 stderr 说明超限。另查带连字符的文件名、BOM、CRLF、计数器和插入规则。

**变异。** [进程脚本](../scripts/check_m12.py)在正常报告上逐项替换 33 处字段或子树，要求每次均被拒绝。另在仓外分别做两轮一次性 Wasm 故障注入，调试和发布各检出 8/8。每轮前后专项均为 14/14。分别遗漏源和目的子网切点、去掉消息转义、放宽中间链名、允许等长步骤改写、接受空数字、改错预算相等时的归因、跳过预检前的预算检查。每次只改一处并核对指定测试和断言，编译失败、超时或其他错误不计。

**复审边界。** 三位同模型智能体在提交前分查裁决、报告、兼容性。用手写整数条件抽查 39 份合成报告，逐点核对 9,984 次。对 `d1ece15` 的 Windows Native 和 Wasm 发布版每端各比对 66 组常规输入，退出码和两个输出通道均一致。另在左右非法端口分别放入 113 种控制字符，核对预期的消息变化。WSL2 RC2 仓外复测 Wasm，未配置 C 编译器。未复跑缺少生成器的外审随机批次，未使用仓外留出集。[M13](../ROADMAP.md#m12-与-m13) 的独立逐包验证仍待开展。

## M12.4 外审复核

2026-12-28，基于 `d1ece15` 加本地 M12.4 改动。复核维护者提供的 Gemini、DeepSeek 两份意见。以下为整改前的复现记录与建议，处理结果见[外审整改](#m124-外审整改)。

### 提交前优先项

| 优先级 | 复核结果 | 建议验收 |
|---|---|---|
| P1 测试覆盖 | Gemini 提到的子网切点遗漏能逃过现有测试。已有 [M11 IPv4 逐包测试](../internal/verify/m11_ipv4_wbtest.mbt)，仍需单独检验子网在较大域内产生的切点 | 在 MoonBit 和 CLI 分别固定下方两例，逐轴注入遗漏时须由对应断言检出 |
| P2 诊断显示 | 两后端均确认 [解析诊断](../internal/verify/iptables_adapter.mbt)透传到 [JSON 消息](../internal/verify/comparison_report.mbt)。未知表名内的 U+202E、非法源地址内的 U+2028 和非法端口内的 U+009B 分别触发 PARSE002、PARSE005、PARSE006。退出 2，原始 UTF-8 字节仍在 stdout，可能改变日志显示 | 为比较报告的消息定义可见转义规则，保留原代码、侧别及位置。分别检查输出字节与 JSON 解码后的文本。仅使用 JSON 的 Unicode 转义时，解码会恢复控制字符 |
| P2 进程检查 | 两份意见重合。在 Native 正常输出上逐项改写，16 类中有 11 类通过 [check_reports 和 check_errors](../scripts/check_m12.py) 对应检查。包括未分配尾部拆为五格、非见证格中间步骤被改为命中、左右步数重分配、停止侧或位置改变及诊断结构缺失 | 核对所有完整格的中间步骤和链、非完整格的计步与停止原因、诊断互斥和剩余区域数。零名额只保留整域。保留现有首差异双侧回放 |
| 交付核对 | [六项新增测试](../internal/verify/m12_review_wbtest.mbt)在工作区内，复核时尚未跟踪。仅取已提交文件也会漏掉其余本地修改 | 提交时一起纳入并核对提交树，随后在干净副本验证。现有 Actions 仅覆盖基线 |

**子网最小复现。** 左右均为显式 `*filter`、`:INPUT DROP` 和 `COMMIT`，左侧空链。右侧只加表中一条规则。两例都查 TCP，源端口 42000、目的端口 22，使用默认预算。

| 右侧规则 | 查询源 | 查询目的 |
|---|---|---|
| `-A INPUT -s 192.0.2.64/26 -j ACCEPT` | `192.0.2.0/24` | `198.51.100.20` |
| `-A INPUT -d 198.51.100.64/26 -j ACCEPT` | `192.0.2.10` | `198.51.100.0/24` |

原版均切为末段 0–63、64–127、128–255 三格，8 步，`DIFFERENT`，索引 1。在仓外副本的 [comparison_cuts](../internal/verify/comparison_regions.mbt) 中，仅对参与切分的规则把某一轴的 /1–/31 子网替换为全轴，保持原始追踪不变。源、目的分别单独注入时，对应样例变为 1 格 3 步的错误 `EQUIVALENT`，另一例仍正确。还原后两例恢复。正常、两次变异和还原四轮都通过 Wasm 发布测试 476 项和 `python scripts/check_m12.py --release`。

### 其余发现与证据边界

- **内部防御 P3。** 同包白盒构造非法预算时，错误或未支持的策略可能先返回。人为令格数超过步骤副本长度能触发渲染下标错误。其他包构造或更新查询与报告均被 RC3 编译器拒绝。可补入口校验和长度检查。调用方仍可改动嵌套步骤，渲染时会拒绝该改写。
- **命令行约定。** 复核两后端的退出码 2。策略错误的 JSON 含 LF 恰好 16,777,216 字节时可完整输出，多 1 字节时 stdout 为空且 stderr 说明超限。请求错误也看 stderr。写出中断可能只有前缀，不能只靠 stdout 非空判断有效。回放以连字符开头的文件用 `./-left.v4`，或把选项放在 `--` 之前。相同 URI 的处理见[回放说明](m12.md#回放报告中的差异包)。
- **语法范围。** 一次 multiport 同时指定源与目的端口、缺少 multiport 模块的 `--dports`、`-m TCP`、`--dport 80-443`、缺少 comment 模块的 `--comment` 均可在本模型下得到确定结论。WSL 的 `iptables-restore-translate` 1.8.10 离线翻译均退出 2。未做内核加载试验。
- **回放开销。** 另造 19,997 条规则、19,998 步的合成例。两后端回放与原追踪一致，Native 比较与单侧回放单次耗时约 0.34 / 0.94 秒，Wasm 约 0.38 / 0.99 秒。告警分布与外审不同，不能据此确认固定的 13 倍耗时。峰值内存未测。
- **样本来源。** 从仓外副本重建 Windows Native 和 Wasm 发布版，复跑 M12 进程检查与 DeepSeek R1–R7 的 13 组配置，退出码和 stdout 一致。外审所述 3,170 组差分缺少完整生成器与种子，本轮未复跑。上述试验未用独立留出集，M13 仍需独立逐包模型。

## M12.4 本地复验

2026-12-28，基线为 `d1ece15`。三位同模型智能体分头检查分区、预算与输入优先级、证据回放。已测的正常 CLI 输入未复现误判等价。以下为内部交叉复审结果。后续见[外审复核](#m124-外审复核)，[M13 独立逐包验证](../ROADMAP.md#m12-与-m13)仍待进行。

```sh
moon test internal/verify/m12_review_wbtest.mbt
moon test internal/verify --filter 'M12*'
python3 scripts/check_m12.py --target native --release
```

**回归与复现**　[六项新测试](../internal/verify/m12_review_wbtest.mbt)包含[预算与输入负例](m12.md#m124-交叉复审)。下列故障注入仅在临时副本执行，常规测试使用未注入故障的实现。

- **漏掉源端口切点。** 在基线的 [`comparison_cuts`](../internal/verify/comparison_regions.mbt) 中，临时给 `cuts.push(rule.space)` 加上 `rule.space.src_port.ranges().length() == 1` 条件。原有 Wasm 发布测试 `internal/verify` 99 项及 `cmd/main` 41 项仍通过。25 包用例从 9 格 22 步的 `Different(4)` 变成 3 格 6 步的错误等价。新增测试在只分配 4 格时就检出 `Equivalent != Unknown`，正常、变异、还原三次单测退出码依次为 0、2、0。
- **追踪步骤可变。** 在内部构造与结论矛盾的末步，或在归纳后等长替换某一步，旧校验会放过。新增六项测试放入基线通过 4 项，加入[归纳校验](../internal/verify/comparison.mbt)通过 5 项，再加入[渲染校验](../internal/verify/comparison_report.mbt)通过 6 项。仅已完成格保留额外的只读步骤副本，至多 50,000 个步骤引用。CLI 直接渲染新报告，未观察到用户输入触发上述改写。
- **回放检查漏项。** 原先对 6378–6380 的样例直接指定 6379 回放，未绑定格子、预算及两侧计步。现在[进程对照](../scripts/check_m12.py)按左右两种顺序分别改坏格子边界、单包上限、左步数、右步数或差异索引，五种改动均须被拒绝。另以同名来源验证 [10,001 步的回放](m12.md#回放报告中的差异包)及漏传上限的失败情形。

**进程结果**　Windows RC3 的 Native 与 Wasm 发布版逐字节核对 23 份 JSON 和退出码，含 12 份差异、7 份未知、2 份等价与 2 份策略输入错误。每端对所有差异报告各回放首个差异包的两侧，共 24 次。另查无效请求、输出上限和断管。脚本用整数检查分区是否在域内、两两不交且体积之和等于请求域。全 IPv4 与全端口用例包含 2⁹⁶ 个组合，只有 `128.0.0.0:1 → 127.255.255.255:65534` 的动作不同。81 格中前 40 格花费 120 步，总量 121 步得未知，122 步为 `Different(40)`，242 步可走完全部格子。该检查未逐包枚举。

**补充对照与限制**　临时 Wasm 发布构建对 194 组输入的修补前后退出码及 stdout 完全一致，包含 134 组预算、54 组预检优先级与 6 组协议、插入及长链边界。Windows 四后端调试与发布通过，当时的 Wasm 覆盖率为 6,091/6,392（95.29%）。M11 变异判定器 7 项通过，11 项指定变异均命中。WSL2 RC2 仓外副本通过 Wasm 严格检查、发布 476 项与 M12 进程检查。该环境缺少系统 C 编译器，未复验 WSL Native。根包接口与 `a91052c` 一致，`internal/verify` 的 `ComparisonReport` 仅多一行私有字段标记。

## M12.3 本地复验

M12.3 源码提交 [`7fc10a4`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/7fc10a4334634e5f6fb8cab54ad94a5b79274c2e) 的 [Actions #85](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52279216753) 已通过 Windows、macOS、Linux 和 Pages。三平台均通过 Native 与 Wasm 的范围比较进程检查。

2026-12-28 在 Windows RC3 上复验[命令行与 JSON](m12.md#m123-命令行与-json)。全目标严格检查、调试及发布测试通过。下列三个专项文件分别检查 3 项请求、5 项报告和 4 项 CLI 行为。`cmd/main` 原有的 1 MiB 边界测试也覆盖了范围请求。

```sh
moon check --target all --deny-warn
moon test internal/verify/m12_query_wbtest.mbt
moon test internal/verify/m12_report_wbtest.mbt
moon test cmd/main/compare_range_wbtest.mbt
moon test --target all
moon test --target all --release
python3 scripts/check_m12.py --target native --release
```

**进程和报告**　[复验脚本](../scripts/check_m12.py)在 Native 与 Wasm 发布版间逐字节核对 19 份 JSON 及退出码，每端用 `trace` 回放 6 条单侧证据。覆盖三种裁决、左右交换、差异前后均未知、标准输入、预算边界、未支持条件和双侧输入错误。另查 9 项无报告的错误，其中无效请求先于打不开的规则文件报错。实测超过 16 MiB 时 stdout 为空，断管时 Windows 两端均退出 2。POSIX 也可能由 `SIGPIPE` 终止。写出中断前已经送出的字节无法撤回。

**默认预算**　脚本的 `check_default_budget` 在临时目录生成 `left.v4` 和 `right.v4`，查询 TCP `192.0.2.10:42000 → 198.51.100.20` 的目的端口 0–255。两侧 `INPUT` 默认 DROP，先放 90 条仅接受 443 的规则，再将 1–255 中的奇数按每组最多 15 个分成 9 条 `multiport` 放行规则。右侧在最后一组前多放一条接受 443 的规则。左侧共耗 24,932 步，右侧有 128 个偶数和最后 8 个奇数各多跳过一条规则，正好达到双侧 50,000 步。脚本逐格核对动作或中断原因。

| 设置 | 双侧实耗 | 最后一格与整体结果 | 含 LF 的字节数 | Native / Wasm 中位耗时（ms） |
|---|---:|---|---:|---:|
| 默认 256 格、50,000 步 | 50,000 | 两侧 ACCEPT，`EQUIVALENT`，退出 0 | 5,867,060 | 192.12 / 221.15 |
| `maxTotalSteps = 49999` | 49,999 | 右侧第 102 行前 `stepBudget`，`UNKNOWN`，退出 3 | 5,843,976 | 190.82 / 221.54 |
| `maxRegions = 255` | 49,801 | `regionLimit`，`UNKNOWN`，退出 3 | 5,843,942 | 191.64 / 224.54 |

计时为本机单独复跑的样本。每组各后端预热 1 次，随后交替先后顺序各测 5 次，含进程启动和 stdout 捕获，不含构建和 JSON 校验。耗时不作 CI 门槛。另把查询缩到目的端口 0，双方仅放 9,999 条匹配 443 的规则时各用 10,000 步完成默认丢弃。改为各 10,000 条时左侧在默认动作前达到 `stepLimit`，右侧未启动，判为未知。

**兼容性与限制**　Windows 的 M8a、M8b、M8c 跨后端报告均一致，M8b、M8c、M11 分别检出 14、18、11 项指定变异。独立源码调用方复现 README 中 TCP 443 的第 3 行放行。根包公开接口未变。WSL2 Ubuntu 24.04 RC2 在独立副本通过 Wasm 严格检查、发布版 470 项及 `python3 scripts/check_m12.py --release`。该环境缺少系统 C 编译器，未复验 WSL Native。三平台 CI 均运行进程检查，托管结果按提交 SHA 在 [Actions](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml) 核对。后续交叉复审见 [M12.4](#m124-本地复验)。

## M12.2 本地复验

2026-12-28 在 Windows RC3 上复验。按下节运行原有 8 项判定和 2 项覆盖测试，另运行 `moon test internal/verify/m12_replay_wbtest.mbt` 的 5 项回放测试。全目标严格检查、调试与发布版通过。M12.2 仅改测试及文档，七份接口正文与 M12.1 一致。

三位智能体分别复核回放路径、边界预期与变异。D1、D2 的首个差异恰好两侧步数和位置相同。为检出左右混用，[D3 追加用例](m12.md#m122-首个差异包回放)将一步命中规则与两步到达默认策略配对，交换两侧再核对。还验证了带计数的插入指令在第 7 行第 7 列，长度为 8。

仓外临时注入 12 项错误，Wasm 调试与发布各检出 12/12，均触发预期断言。每轮前后两份受测文件的正常对照各 13/13 通过。修改同长度步骤内容、平移一侧停止行等均触发完整追踪断言，双向串用步数触发实耗断言。这批变异未纳入 CI。回放与比较共享根包解析器及追踪引擎，M13 仍需独立模型验证。

## M12.1 本地复验

2026-12-28 在 Windows RC3 上复验[三态判定](m12.md)。从仓库根目录执行以下命令。两份专项测试分别有 8 项和 2 项，全量测试已包含它们。

```sh
moon check --target all --deny-warn
moon test internal/verify/m12_comparison_wbtest.mbt
moon test internal/verify/m12_coverage_wbtest.mbt
moon test --target all
moon test --target all --release
```

三位智能体在仓外副本分头复审，均未发现阻断问题。以下附加试验未纳入常规回归，M13 的可复现独立穷举仍待完成。

| 复审范围 | 实测结果 |
|---|---|
| 判定与覆盖 | 四轴各取 8 个点，按宽度 2、2、1、3 切为 256 格。比较左右两种顺序和两侧均丢弃三种情形，逐一测试 0–256 个名额。共 771 份报告，每份核对 4,096 个包的覆盖、动作及报告中的首个差异、预算和未知区域，均通过 |
| 接口与回放 | 同模块独立调用方能读取三态和输入诊断，并用重新解析的策略核对差异证据。报告的 `cells` 外层只读，追踪内的 `steps` 数组仍可修改。[M12.2](#m122-本地复验) 已将从原始字节回放的检查固定为测试 |
| 变异 | Wasm 调试模式下，9 项临时变异全部命中预期断言，变异前后各通过 10 项。覆盖部分执行误判等价、差异优先级、首个差异、动作、双侧诊断、覆盖和步数等。另复跑 [M11 的固定检查](#m116-复验)，判定器 7/7，实际变异检出 11/11 |

## M11.6 复验

M11.6 的 [`6be47c2`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52265728643) 已通过三平台和 Pages。当时 Windows 调试和发布各通过 Wasm 443、Wasm GC 395、JS 406、Native 432 项，仓外 Wasm 覆盖率为 5,831/6,116（95.34%）。

在仓库根目录运行。Windows 可用 `python` 代替 `python3`。最后一条需要访问 Mooncakes。

```sh
moon test internal/verify
python3 scripts/test_m11_mutations.py
python3 scripts/check_m11_mutations.py
python3 scripts/check_source.py
python3 scripts/check_package.py --version 0.3.0
```

- **输入与证据**　Windows RC3 通过 `internal/verify` 76 项。M11 的 38 项覆盖 [S1–S5](m11.md#后续验收表) 和逐格预算。新增[名称与分词](m11.md#名称与分词)回归核对交换后的侧别、来源、表序号、行列及错误优先级。
- **旧命令**　使用本次构建和下载的 v0.3.0 Wasm 分别回放 `!-s`、`"tcp"--dport`、`-m comment --comment "ok"-j` 及三种加空格对照。`trace` 对六例均退出 0，`trace-path` 在实际访问相邻写法时退出 3，加空格后退出 0。另用 `trace` 检查 128、129 字符和带双向控制符的用户链。共 15 对调用的退出码、标准输出与错误输出逐项一致。
- **定向变异**　[判定器单测](../scripts/test_m11_mutations.py)在三平台 CI 运行。[注入脚本](../scripts/check_m11_mutations.py)在仓外副本逐项修改唯一位置，使用 Wasm 发布模式。Windows 本轮检出 11/11，Linux CI 运行同一脚本。前后两次正常对照各通过[逐格 9 项](../internal/verify/m11_regions_wbtest.mbt)和 [IPv4 2 项](../internal/verify/m11_ipv4_wbtest.mbt)。前七项分别改错域外交集、全域截断、右侧切点、预算相等归因、右侧剩余步数、零步数名额和追踪上限。另四项改错参考源下界、目的上界、停止条件及适配器动作。
- **判据**　只有指定测试、断言文件与位置、失败值、上下文和单项失败汇总全部符合且退出码为 2、标准错误为空时，才算检出。脚本从 MoonBit 测试源码定位断言。编译错误、超时、错选、多选、其他断言失败或变异后仍通过都会使检查失败。
- **两种独立调用**　[源码检查](../scripts/check_source.py)用 `moon tree --json` 确认依赖直接指向当前检出。[安装检查](../scripts/check_package.py)在独立项目用 `moon add` 安装 `.mooncakes/Dieci-Faust/moon_fwcheck` 的 0.3.0。两个 README 示例均得到 SARIF 2.1.0 的 `TRACE001`，TCP 443 在 INPUT 第 3 行放行。版本号相同，只有前者使用本次源码。
- **历史附件**　另从 [v0.3.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0) 下载四个附件及标签源码。核对摘要、构建记录和标签提交 `00229a37fce219b64696ff517eae9aab92919b41`，按[一分钟验收](release.md#一分钟验收)通过 HTML、Wasm 命令和反例回放。历史安装和附件只证明正式版可复现。

## 一键复现

在仓库根目录复制运行（Linux/macOS/WSL；Windows 将 `python3` 换成 `py -3`）。需要 MoonBit、Python 3.10+、Git；`--target all` 和 Native 另需 Node.js 18+ 与 C 工具链。`check_coverage.py` 需要全新检出（CI）或仓库外干净副本；其余步骤可在已有构建目录运行。

```sh
moon check --target all --deny-warn
moon test --target all && moon test --target all --release
python3 scripts/check_coverage.py
python3 scripts/check_examples.py
python3 scripts/check_m8a.py --target native --release
python3 scripts/check_m8b.py --target native --release
python3 scripts/check_m8c.py --target native --release
python3 scripts/check_m8c_mutations.py
python3 scripts/check_m9.py
python3 scripts/check_m10.py
python3 scripts/test_m11_mutations.py
python3 scripts/check_m11_mutations.py
python3 benchmarks/baseline/check_baseline.py
python3 benchmarks/m7/check_mutations.py
python3 benchmarks/m7/check_extra_mutations.py
python3 benchmarks/m7/check_measurements.py
python3 scripts/test_m8b_mutations.py
python3 scripts/check_m8b_mutations.py
python3 scripts/test_release_provenance.py
```

[check_m8a.py](../scripts/check_m8a.py)（compare）、[check_m8b.py](../scripts/check_m8b.py)（verify）、[check_m8c.py](../scripts/check_m8c.py)（trace-path）和 [check_web.py](../scripts/check_web.py)（JS 桥）共同读取[词法回归表](../examples/tokenization-cases.json)，用两种换行分别核对裁决、停止原因和行列。当前脚本在原 11 组双版请求上增加 7 组 LF 与 CRLF 对照，共 36 份 JSON 和 SARIF 报告。入站路径增加 7 份 CRLF 报告，共 92 份。

- [覆盖率检查](../scripts/check_coverage.py)先清理数据，再用 `moon test --enable-coverage` 核对测试汇总和通过数。最后运行 `moon coverage report -- -f full_summary` 读取本轮数据，要求覆盖率至少 95.0%。
- 完整清单（浏览器 Playwright、历史基线、Python 交叉验证与可选内核试验）：[README · 复现测试与交叉验证](../README.md#复现测试与交叉验证) 与 [M9 规划](m9.md)。
