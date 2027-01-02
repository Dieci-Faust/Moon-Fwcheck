# 验证与审计总览

> 当前正式版为 [`v0.3.0`](release.md)，最新 `main` 状态见 [Actions](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain)。联合发行候选和此前的开发结果见表首。生产性能数据沿用[第九轮双平台复验](m216.md)、[第八轮生产扫描](m215.md)和[第七轮汇总](#第七轮本地整合)。外部基线对应 2026-12-26 的 `c33e4ce`。其余行除特别注明外对应 `518ee12` 及其后的文档提交。再次修改代码后需重新测量。
>
> [按任务选择复现命令](README.md#复现脚本) · [预发布版验收](pre040.md) · [架构与关键不变式](ARCHITECTURE.md) · [技术贡献与攻关](CONTRIBUTIONS.md) · [README](../README.md) · [English README](../README.en.md)

## 总览表

| 评审关注点 | 已记录结果 | 口径与边界 | 原始证据 |
|---|---|---|---|
| [0.5.0 本地候选](../ROADMAP.md#第十五轮补充--r155-联合发行准备) | Windows、Ubuntu 四目标调试和发布通过，Wasm 行覆盖 7,175/7,483（95.88%）。Ubuntu 24.04 隔离回环重新采集两轮。Wasm CLI 与每轮相同的 240 个查询逐项对照，98 个放行、142 个丢弃，裁决、停止行及命中行集合一致 | 公开合成输入，120 主样本加 120 双栈配对。每轮另有 8 个校准。无法据此推断完整执行顺序、实际可达性或独立留出表现 | [实测边界](m10-pilot.md#发行候选复验) · [校验器](../scripts/linux_lab/m10.py) |
| [第十五轮变更审核](../ROADMAP.md#第十五轮计划) | TCP 8443 全放行要求，1、3、5 步确认收回 0、4、4 个来源，未知 8、4、0 个。恢复原允许范围后 8 个来源都符合。Wasm 行覆盖 7,175/7,483，95.88% | Windows 本机。一次维护者引导试用推动改动。12 组小域比较报告独立复算，三种审核要求另做逐点对照。工具联调属团队复用 | [MoonBit 判定](../cmd/web/review.mbt) · [复算与核对](m25.md#复算工作台的连续端口) · [工作台试用](../web/README.md#比较自己的规则) |
| [第十四轮本地演练](../ROADMAP.md#第十四轮计划) | 三次独立智能体首用，覆盖桌面、窄屏和 MoonBit。抽样后可直接检查范围，修复了切换编辑器时的焦点错误。7 组自定义报告由独立检查器复算 | Windows。Wasm 与 JS 消费本地包，SSH 结果 255、128、0。未做真人试用、第三方采用或新版本注册表安装 | [本地包](../scripts/check_candidate.py) · [范围用例](m25.md#复算工作台的连续端口) · [下游失败与边界](ecosystem.md#依赖与职责) |
| [第十三轮开发源码](../ROADMAP.md#第十三轮计划) | Windows 调试与发布各通过 Wasm 692、Wasm GC 629、JS 646、Native 675 项。Wasm 行覆盖 **7,132/7,441 = 95.85%**。SSH 三次抽样均 4/4 相同，收回放行 255、128、0 | 本机断网 Chromium，另有 5 个内置和 8 个自定义工作台用例对照 Wasm CLI。P23 用开发源码，未发布 | [查询对照](../range/query_test.mbt) · [浏览器](../scripts/test_web.cjs) · [逐格检查](../scripts/check_web.py) |
| [M26.4 自适应分区](../benchmarks/m264/README.md) | Windows Native、Wasm 各核对 200 份报告。两个候选在 63 组中逐字节一致。每端轮换三版、8 组负载 | 仅隔离构建。共享切点与重复条件可省资源，33 组分散条件仍回退 | [边界与计费](../benchmarks/m264/adaptive_wbtest.mbt) · [逐次数据](../benchmarks/m264/windows.json) |
| [M26.3 隔离试验](../benchmarks/m263/README.md) | Windows Native、Wasm 复算四轴 11 档预算、双栈 32 组对照和 4 组自比。主例在第 136 步确认收回，192 步判完 | 单机合成输入。长链耗时与峰值回退，未接入生产 | [逐点复算](../benchmarks/m263/oracle.py) · [逐对数据](../benchmarks/m263/windows.json) |
| [第十轮开发源码](../ROADMAP.md#第十轮计划) | Windows 调试与发布各通过 Wasm 680、Wasm GC 620、JS 634、Native 666 项。Wasm 行覆盖 7,096/7,404。独立调用方 13 例在两种分区、两种 CLI 后端均通过 | 本地源码绑定。工作台的 5 份报告与 Wasm CLI 对照，断网 Chromium 通过。[该轮 CI](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53227028906) 已通过，缺少真人首用数据 | [审核程序](../scripts/check_range_api.py) · [工作台](../scripts/test_web.cjs) · [算法边界与退化](CONTRIBUTIONS.md) |
| [M25.4 固定状态](m25.md#复算-ufw-固定状态) | Native 与 Wasm 各 233 组有效证据、16 组拒绝用例。RELATED 在 5 步未知，6 步确认两个组合收回放行 | IPv4 TCP INPUT 小域。调用方给定状态，不推演状态转换 | [六份报告](../examples/range-demo/state/) · [双端复建](../scripts/replay_m25.py) |
| [M10.3 公开窗口](m10.md) | 14 个计划包，12 个可比，9 个已判且与两轮历史计数一致。3 个未知，2 个无观测 | 5 个已见家族，仅回放。计数不能证明完整路径顺序 | [登记项](../benchmarks/m10/external/public.json) · [对照与反例](../benchmarks/m10/external/test_run.py) |
| [M21.6 共享链和长轨迹](m216.md) | Windows 与 Ubuntu 调试及发布各通过 Wasm 672、Wasm GC 615、JS 626、Native 661 项。Wasm 行覆盖率 **7,005/7,307 = 95.87%** | 两平台各 720 次完整命令，48 组大负载耗时中位比均下降。普通解析另取第七轮基线。短命令没有稳定提速 | [计量与覆盖范围](m216.md#完整命令对照) · [复跑](../benchmarks/m216/focus.md) · [边界测试](../internal/verify/m216_wbtest.mbt) |
| [M21.5 逐行解析和准入](m215.md) | 双侧均通过字节预检时词法入口 4→2，拒绝侧 0 次。固定根接口仅在 M19 之外多一条声明 | 新旧 CLI 按分区和输入比对原始字节，计量与插桩分开。历史 M21.2–3 另取固定双扫描源码 | [逐侧验证](../benchmarks/m215/verification.md) · [性能复验](../benchmarks/m215/performance.md) · [接口回归](../parser_markers_test.mbt) |
| [M25.3 单层用户链](#m253-单层用户链复验) | 7 步未知，8 步确认 81 新增。双端 201 对正例四文件一致，8 对范围外输入均拒绝 | 23 组黑盒，43 次通过、170 次按预期拒绝。仅 INPUT 普通跳入一层，含显式与链尾返回 | [手算](history/roadmap.md#m253-专项手算与反例)、[用法](m25.md)、[MoonBit 回归](../internal/verify/m25_chains_wbtest.mbt) |
| [M25.2 双分区](#m252-双分区复验) | 4 格 20 步时全局耗 14 步，4 包未知。局部耗 13 步，4 包收回。双端 75 对报告逐字节一致 | 原四文件命令默认全局，显式局部，单链小域。19 组黑盒，21 次通过、113 次按预期拒绝 | [手算](history/roadmap.md#主仓第六轮验收细则)、[范围与用法](m25.md)、[MoonBit 回归](../internal/verify/m25_partition_wbtest.mbt) |
| [M25.1 小域证据](#m251-小域证据复验) | 07–09 逐点核对 96 次，已判 46、未知 50。12 个正例和 79 个拒绝例通过 | 独立 Python 进程，单链 IPv4 TCP INPUT，全局网格。相同 32 个包，三种预算 | [用法与预期](m25.md)、[单文件检查器](../scripts/check_m25.py)、[三份原件](../examples/range-demo/README.md#独立检查三档证据) |
| [第四轮离线复验](#第四轮离线复验) | 两批八份原生包通过，六轮 M10 逐 ID 相符。M22.3 三种可达图各 1,536 次对照 | 同组 240 个查询与 8 个校准，历史 WSL2 读表状态未知。图与缩减只覆盖列出的变换 | [固定来源](../scripts/linux_lab/pinned.py)、[逐项口径](m10-pilot.md#六轮离线对照)、[手算与缩减](../benchmarks/m22/README.md#m223-共享后缀) |
| [M21.3 词法复用与 M22.2 用户链](#m213-词法复用与-m222-用户链) | 两侧共四次词法扫描减至两次，1,820 次逐包归属一致。1,728 次无环图隔离对照通过 | 临时跨包函数仅在候选副本，保留短输入退化及工作集上升。固定可达图和种子 | [配对实测](../benchmarks/m213/medians.csv)、[归档](../benchmarks/m213/archive.json)、[图性质](../internal/verify/m222_graph_wbtest.mbt) |
| [M21.2 阶段成本与 M22 链隔离](#m212-阶段成本与-m22-链隔离) | 万条取反同给 8,020 步，两种分区判完 36/64、64/64。三链 2,688 次隔离对照通过 | 本机串行，时间不作门槛。固定种子与合法平面三链，同因缩减使用合成故障 | [阶段数据](../benchmarks/m212/medians.csv)、[计量和核对](../benchmarks/m212/README.md)、[重放](../benchmarks/m22/README.md) |
| [M21.1 完整进程与 M23 首批样本](#m211-完整进程与-m23-首批样本) | 每侧万条稀疏规则、共享 10,014 步，全局判定 6/16，局部判定 16/16。三个独立小域共 4,384 个点 | Windows 上 Native、Wasm 各跑两种分区。含预算中断、全失配、回退及报告超限。时间与工作集限于本机 | [复跑与分组](../benchmarks/m21/README.md)、[实测摘要](../benchmarks/m21/reference.json)、[独立真值](../benchmarks/m21/oracle/main.mbt) |
| [M10.2 回环试评](m10-pilot.md) | 在 `21974c6` 上，120 个主样本和 120 个配对查询均与两轮内核裁决及终止行一致；仓库内重跑的两轮原始记录逐项复现 240 个终止行 | 合成双栈 INPUT，限本次 WSL2 环境。探针、两轮原始计数表与环境摘要已入库，可离线从计数表重算 | [配置与查询](../benchmarks/m10/pilot.json)、[观测摘要](../benchmarks/m10/observations.json)、[探针](../benchmarks/m10/probe/probe.py)、[复核](../benchmarks/m10/probe/verify_probe.py) |
| [外部基线](baseline.md) | 4 份示例、13 个查询的裁决、outcome kind 与终止行与真实内核 13/13 一致（10 ACCEPT / 3 DROP）；7/7 示例文件被 `iptables-restore --test`（v6 用 `ip6tables-restore --test`）与 `analyze` 同时接受；外部基线 §4 另记录 Batfish 0.36.0 抽测（11 个 IPv4 查询按动作 8 一致、按裁决+停止行 7/11；ai-order 第 6 行 multiport 未建模，dual-stack.v6 不可比）与 iptables-translate/nft 定位实测 | 无特权 WSL2 用户和网络命名空间；仅覆盖回环可达的 `filter/INPUT` 示例，`ufw.v4`、双网桥与入站路径只查接受性；§4 不是功能或性能基准 | [清单](../benchmarks/baseline/manifest.json)、[内核记录](../benchmarks/baseline/kernel.json)、[检查脚本](../benchmarks/baseline/check_baseline.py)、[工具对照](baseline.md) |
| [M10.1 离线演练](m10.md) | 首批排除 9 个已见家族的 12 份文件，加入 M15、M16、M18、[SSH 收窄样例](../examples/range-demo/candidate.v4)和 [M19 UFW 样例](m19.md)后共 10 个家族、23 份文件。三次 CLI 调用逐项核对 9 个结果，可比实测为 0，正确率未计算 | `v0.3.0` 有 9 项独立脚本测试，加入历史摘要及 M10.2 后共 15 项。另查结果错位与索引顺序。留出集的封存状态须由保管方确认 | [已见清单](../benchmarks/m10/seen.json)、[复现](../scripts/check_m10.py) |
| [固定连接状态 #19](#m19-固定连接状态复验) | Windows 调试与发布各通过 Wasm 634、Wasm GC 578、JS 589、Native 623 项 | 手算 36 次完整比较、120 条单侧轨迹回放，另查选择器副本、跨链分区、网卡失配与预算边界 | [UFW 示例](m19.md)、[逐包测试](../internal/verify/m19_oracle_wbtest.mbt) |
| [可选步骤去重 #25](#可选步骤去重复验) | Windows 调试与发布各通过 Wasm 624、Wasm GC 569、JS 580、Native 613 项 | 默认输出与基线逐字节对照。两种编码分别测试 16 MiB 及多一字节，另测受损证据、峰值工作集和还原成本 | [用法和原始测量](../benchmarks/compact/README.md)、[独立展开](../benchmarks/compact/expand.py) |
| [范围变化演示 #26](#范围变化演示复验) | Windows 调试与发布各通过 Wasm 620、Wasm GC 566、JS 577、Native 609 项 | 每后端按两种分区核对 704 包次，含重复。Native 与 Wasm 验证四包抽样、独立要求、双向变化与 IPv6 大数计数 | [演示](../examples/range-demo/README.md)、[预期与摘要](../examples/range-demo/expected.json)、[进程复验](../scripts/check_range_demo.py) |
| [自动测试 · M16.5](#m165-取反来源复验) | Windows 调试与发布各通过 Wasm 618、Wasm GC 564、JS 575、Native 607 项 | 两种来源写法共核对 65,536 包次，另查 3,888 对区间、共享链、预算回退及损坏证据 | [复现与计时](../benchmarks/m165/README.md)、[逐包核对](../internal/verify/m165_oracle_wbtest.mbt) |
| [自动测试 · M18](#m18-入口选择复验) | Windows 调试与发布各通过 Wasm 611、Wasm GC 557、JS 568、Native 600 项 | 1,544 次手算小域比较，双端对照 102 份范围报告 | [入口与回放](m18.md)、[逐包核对](../internal/verify/m18_oracle_wbtest.mbt) |
| 自动测试 · M16.4.4 | Windows 调试与发布各通过 Wasm 599、Wasm GC 545、JS 556、Native 588 项 | [分区选择复验](#m1644-分区选择复验)，另见[独立差分](#m1643-独立差分复验)、[原型回归](#m1642-局部切分复验)、[旧网格基准](#m1641-分区基准复验)与[范围证据专项](#m163-范围证据复验) | [同机测量](../benchmarks/m164/selection.md)、[开发日志](development-log.md) |
| [M16.1 UDP](#m161-udp-范围比较复验) | 四轴小域每种协议 240 个包，两种方向共 1,920 次单侧核对 | 另以手写用户链路径复核 174 次比较。该批结果只涉及 IPv4 | [DNS 回放](m16.md)、[IPv6 可行性评估](m16-ipv6.md) |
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
| 历史覆盖率 · M23 副本 | 6,923 / 7,236 = 95.67% | Wasm 默认测试，2027-01-01 在含 M23 真值程序的隔离副本复测。Linux CI 每次由 [`scripts/check_coverage.py`](../scripts/check_coverage.py) 重测并要求不低于 95.0%。不含 Python、Node 或浏览器检查 | [覆盖率脚本](../scripts/check_coverage.py)、[开发日志](development-log.md) |
| 变异锁定 | M7 **136/136**（MoonBit 126 + Web 10）、M8b 14 项定向 + 44 项额外、M8c **18/18**、[M11 **11/11**](#m116-复验)、[M16.3 **11/11**](#m163-范围证据复验) | 每项只改一处，必须由指定断言检出。编译失败、超时或其他失败不算检出，变异前后各跑正常对照 | [ADR 001](adr-001-architecture-split.md#变异测试)、[M8b 复测](m8b-retest.md)、[M8c 验收](m8c.md#m8c4-独立验收) |
| 性能 | Native 库内 `sport-mix` 5,000 条：815.125 → 20.604 ms（**约 40×**）；`fixed-src` 约 19× | M6 → `399d389` 同机三版本；预热 3 轮、计时 9 轮，报告逐字节一致。**只代表该受测分布**，部分分布会退化 | [M7 审查](../benchmarks/m7/review.md#三版本复测)、[原始数据](../benchmarks/m7/measurements/review/native.json) |
| 内核源码核对 | 对照 **Linux 6.8** `ip_tables.c`/`x_tables.h`、iptables 1.8.7 源码与 1.8.10 离线翻译 | M7 校正 `-i +`/`-o +` 空前缀和取反语义，当时只核对源码与离线翻译。M10.2 回环试评未覆盖空前缀 | [M7 跨厂商复核](../benchmarks/m7/review.md#跨厂商复核与修复)、[M9 计划](m9.md) |
| 跨厂商/独立审计 | Claude Opus、Gemini Neon 评审，Codex 独立复测；M8b 候选审计后修复并复审 | 发现并修复接口通配、词法转义、孤立 CR/行长、范围分区、路径证据等问题；原报告和工具未入库，独立性有限，大样本数字未全部本地复跑 | [M8b 审计](m8b-cross-audit.md)、[M8c 复核](m8c-review.md)、[M7 跨厂商复核](../benchmarks/m7/review.md#跨厂商复核与修复)、[M5 审计](m5-audit.md) |

## 技术亮点摘要

- **未判定保留原因**　未建模条件、缺失接口或表、预算耗尽可产生 `UncertainMatch`、`StepLimit` 等结果。退出码优先报告错误，其次是已证实的策略违反或双侧范围差异，再检查未裁决和告警阈值。
- **跨后端与历史对照**　M18 在 Native 与 Wasm 间核对了 102 份范围比较报告。此前另检查 M8c 的 92 份、M8b 的 28 份及 M8a 的 36 份报告，结果一致。早期 M7 验收另与 M6、v0.1.0 各逐字节比对了 1,528 份历史报告。独立参考和定向变异用于检验多后端共用的逻辑。
- **规则输入**　每份规则在 CLI 中限 4 MiB、20,000 行，在工作台中限 256 KiB、2,000 行。CLI 读取和工作台导入规则文件时均拒绝无效 UTF-8、NUL 和孤立 CR。[物理行正文](../internal/terminal/input.mbt#L13-L35)最多 10,238 个 UTF-8 字节，首行计入可选 BOM，行尾 LF 或 CRLF 不计。
- **名称检查**　表名、链名、跳转目标、接口名及未建模的模块和选项名最多 128 个 Unicode 码点，拒绝空白和[控制字符](../internal/terminal/control.mbt)，包括双向格式控制符。查询中的表名、链名和接口名也受检查。注释和普通参数按[分词约定](usage.md#输入约定与限制)处理。
- **CLI 报告与步数**　单份报告上限 16 MiB。`compare`、`compare-range`、`verify` 和 `trace-path` 在限额内预留末尾 LF，`analyze` 和 `trace` 按[补换行前的渲染结果](../cmd/main/main.mbt#L292-L304)计。`compare` 和 `verify` 各有 50,000 步的整批预算。`compare-range` 默认分配 256 格，双侧共享 50,000 步，每侧每包最多 10,000 步。单包 `trace` 的 `--max-steps` 上限为 100,000。
- **性能优化有证据也有边界**：双轴候选索引在源端口互斥等长链上把候选访问降为 0，带来约 40× Native 提速；同时如实记录双轴唯一目的地址在 1,000 条时的退化，以及混合预算回退的额外成本。
- **外部内核基线**：用无特权 WSL2 命名空间对 4 份示例、13 个查询做真实内核对照，裁决、outcome kind、终止行与 `trace` 输出 13/13 一致；7 份示例文件的 `iptables-restore --test`（v6 用 `ip6tables-restore --test`）接受性与 `analyze` 的解析诊断 7/7 一致。[外部基线](baseline.md) §4 另记录 Batfish 0.36.0 抽测（11 个 IPv4 查询按动作 8 一致、按裁决+停止行 7/11；ai-order 的 multiport 行未建模；dual-stack.v6 不可比）与 iptables-translate/nft 的定位实测，非功能/性能基准。
- **明确未验证范围**：三例真实内核试验（M9）尚未执行；真实路由、连接跟踪、服务监听和外部报告的大样本原始批次不在已复现结论内。见 [M9](m9.md) 与 [M10 评测](history/roadmap.md#集成与独立验证)。

## 第七轮本地整合

**后续 [Ubuntu 24.04 专项](r7-linux.md)已完成。** 1,872 次 CLI 计量与 Windows 第三批逐次核对，另有 936 次独立 Native 峰值复测。两轮隔离内核对照中，M25.3 三份策略共 12 次，Nftcheck 四份规则原件 88 次、计数副本 88 次。M26.1 仍为离线研究。以下保留 Windows 初验口径。

2027-01-01 UTC，Windows，基线 `506d983`。以下各项均在独立副本验证。本轮未推送，托管三平台和 Pages 的已知结果仍对应[第六轮](../ROADMAP.md#最新进展)。

| 对象 | 本地复验 | 限制 |
|---|---|---|
| 主树 | 严格检查、调试及发布分别通过 Wasm 657、Wasm GC 601、JS 612、Native 646。M12 双端、M18 样例、源码消费者、格式和 8 份接口正文通过 | 保留 M19 既有增量，生产 CLI 沿用第六轮 |
| [M21.4](m214.md) 与 M25.3 联合副本 | 两种模式各通过 659、603、614、648。双端重建的 201 份四文件证据与原生产版相同，另拒绝 8 对域外输入 | 新增根声明与旧插桩问题仅出现在候选。接口检查和旧实验均保留 |
| [性能](../benchmarks/m214/README.md#第七轮正式测量) | 496 次功能调用和三批 4,784 次进程计量分开验证。大负载各组中位数均下降，第三批短例 18/48 变慢、长例峰值 12/56 升高 | 单机 Windows，含进程及运行时开销。新增离线测试 9 项，不在 CI 计时 |
| [M26.1](../benchmarks/m26/README.md) | 24 组构图、33,280 次逐点归属、1,536 档共享预算与 22 项改写。复审另测 53 组构图，35 次弃图 | 纯离线合成对照，不修改默认分区。两个读取入口均拒绝用换页符、垂直制表符或 Unicode 行分隔符替换首个换行 |

## M25.3 单层用户链复验

2027-01-01（UTC），Windows 独立工作树，基线 `506d98343c54f8d5d1aa404cac4bbb635700e73e`。MSVC x64、MoonBit 0.1.20261218、Python 3.12.6、Node 26.13.0。本节仅记录本地复验。先按[两端口例](history/roadmap.md#m253-专项手算与反例)写出预期，再用未改的检查器复现 16 份启动报告在第 3 行被拒绝。更新后原件全部通过，新生成的 16 份报告也与启动原件逐字节相同。

在新副本的仓库根目录运行。第三条的输出目录须尚不存在，省略 `--output` 即为三平台 CI 使用的临时目录模式。

```sh
python -IB scripts/test_m25.py -v
python -IB scripts/replay_m25.py
python -IB scripts/replay_m25.py --rebuild --output _build/m25-evidence
moon test internal/verify --filter 'M25*' --target all --deny-warn
```

| 对照 | 验收结果 |
|---|---|
| 07–09 与单链 | 三档共 96 次归属，已判 46、未知 50。两种分区各 3 对原件、21 对旧全局边界、24 组双分区共 75 对。八包例 4 格 20 步仍为全局 14 步、4 包未知，局部 13 步、4 包收回 |
| 63 组用户链 × 两分区 | 增加 126 对。两端共 201 对正例的四份文件逐字节一致。两种返回均在 7 步时未知，第 8 步首次确认 81 新增。左右互换、两侧同名链、共享目标、空链、按原行号恢复、端口集合、取反和回退均有手算预期 |
| 拒绝 | 18 组旧网格和 9 组新网格确有区别，54 次错选均拒绝。另有双端 8 对范围外输入，分别核对完整差异、整域未知或解析错误，再由检查器拒绝。手写黑盒另验同费改路径、篡改跳转、借用完整格和未执行非法尾句 |
| MoonBit | 严格检查通过。调试、发布各通过 Wasm 655、Wasm GC 599、JS 610、Native 644 项。M25 专项每端 2 项，新增回归每端核对 32 种组合。副本运行 `moon info` 和 `moon fmt` 后，8 份接口正文一致 |

[使用说明](m25.md)列出语法、固定标签、逐格执行与验证范围。[复跑脚本](../scripts/replay_m25.py)负责构建和留存双端输出。[检查器](../scripts/check_m25.py)只读四文件，只执行各格预算允许的前缀。未知格的双侧轨迹必须为空，原文身份仍由交接者另行核实。其他语法和更大域不在本轮结论内。

## M25.2 双分区复验

2027-01-01（UTC），主仓第六轮本地候选。起始 `main`、HEAD 和 `checkpoint-2027-01-01-r5^{}` 均为 `55510efafe9d42432522c46db1a07a188a99b106`。[第五轮主线记录](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53112551313)仅对应基线。保留总负责人的三处启动记录。新目录按 `git ls-files -co --exclude-standard` 从实际工作树逐文件复制，包含新增测试，不带旧构建。Windows、MoonBit 0.1.20261218、MSVC x64、Node 26.13.0、Python 3.12.6。

**总验收补测。** [重建脚本](../scripts/replay_m25.py)对 21 个旧全局边界逐例核对两端报告原始字节，并保留独立的手算检查。加上三档原件的两种分区、24 个双分区场景，合计 75 对。整改前后各重建一次，每次两端各 300 个文件逐一相同。八包样例的 24 份原始输出与启动对照相同。主仓另从 P21 验收包直接读取三份报告、对应查询和两侧规则，全局及局部均通过。效果相同的格子不能用来反推分区。见[四仓验收记录](development-log.md#2027-01-01utc--codex-总负责人--第六轮四仓验收)。

### 复跑与材料

从源码根目录执行。独立的前两项只需 Python 3.10+。两个输出目录均用新路径。若在无 Git 元数据的副本核对接口，按下节说明只读引用原仓历史。

```sh
python -IB scripts/test_m25.py -v
python -IB scripts/replay_m25.py
python -IB scripts/replay_m25.py --rebuild --output _build/m25-evidence
python -B scripts/check_range_demo.py --export _build/portable
python -B scripts/check_m12.py --target native --release
moon check --target all --deny-warn
moon test --deny-warn
moon test --target all --deny-warn
moon test --target all --release --deny-warn
moon info
moon fmt
python -IB scripts/check_interfaces.py
python -IB scripts/check_interfaces.py --root-baseline a91052c93dd3eb0881a28e608c5b683d1f0d1899
```

本机验收目录 `_build/r6-m25-20270101/` 保留 `src/`、检查日志、`interfaces.diff`、`reports/build/` 中的发布构建、`reports/{native,wasm}/{global,local}/` 中各个用例的四文件和 `results.json` 中的 75 组摘要与报告 SHA-256。八包用例名为 `eight-格数-步数`，详见[取出一份报告检查](m25.md#八包例中分区如何改变结果)。重建不依赖此目录。三平台 [CI](../.github/workflows/stable_check.yml) 继续分步执行黑盒与 `python -IB scripts/replay_m25.py --rebuild`。本机另跑过这条临时目录命令。

### 八包实测

从[两条规则](history/roadmap.md#两种分区的八包对照)先算格，再核对费用和停止行。下表的格数只计已分配格，三个包数依次为同判、收回、未知。没有新增放行。双端每份原始流分别核对，表内不把相同包重复相加。

| 格上限 / 总步数 | global 格 / 步 | global 三类包数 | local 格 / 步 | local 三类包数 |
|---|---|---|---|---|
| 6 / 20 | 6 / 20 | 4、4、0 | 4 / 13 | 4、4、0 |
| 4 / 20 | 4 / 14 | 4、0、4 | 4 / 13 | 4、4、0 |
| 6 / 12 | 6 / 12 | 3、0、5 | 4 / 12 | 4、0、4 |
| 6 / 13 | 6 / 13 | 3、0、5 | 4 / 13 | 4、4、0 |
| 6 / 17 | 6 / 17 | 4、2、2 | 4 / 13 | 4、4、0 |
| 0 / 0 | 0 / 0 | 0、0、8 | 0 / 0 | 0、0、8 |

全局在格 4 第 17 步、局部在格 3 第 13 步首次确认 .2:80 收回，均为旧版第 4 行、新版第 2 行。6 / 12 时全局格 3 左侧待第 2 行，局部格 3 右侧未启动。6 / 17 时全局格 5 左侧未启动，仍为 `DIFFERENT`。给 2 个格名额时余 .1 和 .2–.3 两个全端口尾块，相邻也必须分列。给单侧 2 步、总 20 步时局部左侧中断仍能继续，9 步判 1 包同判、4 包收回、3 包未知，左右互换后 11 步。

### 回归与独立复审

- [MoonBit 手写路径](../internal/verify/m25_partition_wbtest.mbt)每后端检查 9 档 × 2 分区。严格检查和默认 654 项通过。调试、发布各 Wasm 654、Wasm GC 598、JS 609、Native 643 项通过。格式化后源码一致，8 份接口正文一致，4 个首行生成注释差异仅在副本。根包仍符合 v0.1.0 加 M19 的接口约定。
- [黑盒](../scripts/test_m25.py) 19 组共 134 次进程调用，21 次通过，113 次以 2 拒绝、标准输出为空。含未传和显式参数、重复冲突、两种自洽报告交叉错用、空余额、错拆合、整格内非代表包变化、漏格、重格、移界、首差、单侧费用及未知尾块。仍包含第五轮全部用例。
- [双端重建](../scripts/replay_m25.py)每端 75 份。07–09 三档各两种分区与原件逐字节相同，退出码 3、4、4，三档合计已判 46、未知 50。每端另验 21 份全局旧边界报告及 24 个新场景 × 两种分区的 48 份报告。新场景包括六档手算、行内截断、先收回后新增、局部遮蔽、网卡失配、域外和内部取反、相邻及离散多端口。留存流再按相同参数逐对比对，75 对完全相同。27 组双模式输入中 18 组报告有别，交叉错选均拒绝。其余 9 组相同，无法识别生成模式。M12 进程回归及范围示例导出通过，27 项摘要一致。
- 未参与实现的复审者在 `_build/r6-m25-review/` 以种子 252 核对 120 组 × 64 包，240 份 Native 报告通过，82 次错模式和 120 次改界、改费用或改首差均拒绝。另验 6 组 × 两模式 × 双端共 24 份流。双方各 32 条、4,096 包时，全局 256 格、16,876 步，1,840 包未知。局部 249 格、15,378 步，无未知。复审者实跑当时的 17 组黑盒及 19 个新场景，另手算复核后增的 2 组黑盒及 5 个场景。交付副本实跑全部用例。

**边界。** 单链 IPv4 TCP INPUT，固定目的地址、源端口和入口网卡。检查器依据受信原文、查询与外部分区参数，不能证明原件身份。无用户链或更大域的中途扫描回退结论。生产接口、格式、默认网格、上限和版本保持原样。本次未验证远端 CI 或 Pages，未连接测试机、操作防火墙、集群或独立留出集。

## M25.1 小域证据复验

**提交前复验。** [三平台工作流](../.github/workflows/stable_check.yml)在范围示例导出后分两步执行下方黑盒测试和 `--rebuild`，任一步非零即失败。Windows 新克隆复验了两步及下列四端测试、导出、接口和格式检查，结果与本节记录一致。黑盒、归档和重建使用同一批已见输入，分别记录检查次数。

2027-01-01（UTC），Windows 本地，MoonBit 0.1.20261218、MSVC x64、Python 3.12.6。基线 `bedaaf376e31b25938e2f1f6be2b49e9dc437f0a` 与注释标签 `checkpoint-2027-01-01-r4` 解引用一致。[主线 Actions](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53106575454) 是交接提供的第四轮通过记录。本轮从基线 Git 归档新建目录，叠加本轮脚本，未带入旧构建。

```sh
python -IB scripts/replay_m25.py
python -IB scripts/test_m25.py -v
python -IB scripts/replay_m25.py --rebuild
python -B scripts/check_range_demo.py --export _build/portable
moon check --target all --deny-warn
moon test --deny-warn
moon test --target all --deny-warn
moon test --target all --release --deny-warn
moon info
moon fmt
python -IB scripts/check_interfaces.py
python -IB scripts/check_interfaces.py --root-baseline a91052c93dd3eb0881a28e608c5b683d1f0d1899
```

前两条只需 Python。导出须用新路径。接口脚本需要本地 Git 历史，归档副本运行时指定原仓的 `GIT_DIR` 和副本的 `GIT_WORK_TREE`，只读参照提交和路径清单。

**外部复算。** [三档手算](m25.md#三档结果怎么读)和[复跑脚本](../scripts/replay_m25.py)给出独立预期。检查进程只能从命令行取得四个输入路径，不导入生产包、基准、期望清单或 CLI。按来源优先的全局网格，三档各 12 格、32 个点，逐包复核步骤前缀和费用。

| Playgrounds | 已判 | 未知 | 新增 / 收回 / 未变 | 首差 | 首次确认新增 / 收回 |
|---|---:|---:|---|---|---|
| 07 | 6 | 26 | 0 / 0 / 6 | 无 | 无 / 无 |
| 08 | 8 | 24 | 2 / 0 / 6 | 3 | 格 3 第 13 步 / 无 |
| 09 | 32 | 0 | 6 / 2 / 24 | 3 | 格 3 第 13 步 / 格 5 第 20 步 |

Native 和 Wasm 发布版各以 `global`、`local` 重建三份原始报告，退出码 3、4、4，stderr 为空。12 份原始流分别先经独立进程核验，再与归档逐字节对照。各端另跑 21 组手算边界，含 0、3、4、5 个格名额，0–6 步共享预算，单侧上限、平手、网卡失配、首条遮蔽、默认放行、端口 0 和 65535、首差索引 0 与[两端口反例](history/roadmap.md#贯穿测试与证据复核的两端口反例)。复测既有导出，27 项文件摘要一致。再从每档目录仅复制两份规则、查询、报告，加入单文件脚本，[仓外命令](m25.md#从一份报告开始)三次通过。以上重放均不增加独立包数。

**拒绝与复审。** [12 组黑盒测试](../scripts/test_m25.py)共 91 份不同输入，12 个正例通过，79 个负例均退出 2，stdout 为空，stderr 有原因。覆盖等体积的重叠和漏格、未启动尾部移界、整格假等价、方向与费用一起交换、同格换代表、来源标签、停止行与下一步位置、预算透支、零格收费、重复键、负零、截断、深嵌套、规则和文件上限。独立复审另用种子 25 的 128 组小域和三档单侧上限 × 九档共享预算，真实 Native CLI 生成的 155 份报告均通过（117 UNKNOWN、35 DIFFERENT、3 EQUIVALENT），11 次篡改均被拒绝。这批为临时抽查，常驻回归纳入平手、待执行行和转义重复键等反例。

| Windows 本地 | Wasm | Wasm GC | JS | Native |
|---|---:|---:|---:|---:|
| 全量调试 | 653 | 597 | 608 | 642 |
| 全量发布 | 653 | 597 | 608 | 642 |

全端检查、默认测试 653 项和格式通过。8 份 `.mbti` 正文与基线一致，RC3 只在副本更新 `cmd/main`、`cmd/web`、`internal/compare`、`internal/path` 的生成横幅。根接口仍为 `a91052c` 加 M19。CLI 仅支持 Native 与 Wasm，四后端计数指 MoonBit 测试。

**限制。** 仅验[受限子集](m25.md#可接受的输入)的内部一致性。固定 URI 不证明文件身份，通用局部分区、链返回与外部网络均未验。下一步应选择同一输入下两种分区给出不同格号和费用的例子，分别独立核对。未重跑其他平台或远端 CI。

## 第四轮离线复验

2027-01-01（UTC），Windows 本地，基线 `a58669292459fe0774f3916fcc6ab2c805fa4b87`，与注释标签 `checkpoint-2027-01-01-r3` 解引用一致。MoonBit 0.1.20261218、MSVC x64、Python 3.12.6。基线用 Git 归档到新目录，仅覆盖本轮源码与文档，未带入原构建或工作区缓存。运行命令如下。无原生包时可把 `review all` 换为 `review wsl`，仅核验已入库证据。独立副本可用 [--root 与 --projects](../scripts/linux_lab/README.md#只复核本地归档) 指明原件副本与本机提交所在位置。

```sh
python -B -m unittest discover -s scripts/linux_lab
python -IB scripts/linux_lab/client.py review all
moon check --target all --deny-warn
moon test --deny-warn
moon test --target all --deny-warn
moon test --target all --release --deny-warn
moon test internal/verify --filter 'M22*' --target all --deny-warn
moon test internal/verify --filter 'M22*' --target all --release --deny-warn
moon info
moon fmt
```

### 本机原始归档

归档均在 `_build/linux-lab/<ID>/`，没有随仓分发。原目录的 8 份压缩包、同目录校验文件与所有展开件相符。另在仅复制压缩包和校验文件的目录复验。表中为 SHA-256 前 12 位，完整值和两份清单摘要固定在 [HISTORY](../scripts/linux_lab/pinned.py)。两批清单的 39 项中只有运行器 `lab.py` 不同，旧运行器未随包交付。通过本机三个固定提交和当前运行器重新生成第二版清单，摘要相同。

| 任务 | 06:25:10 UTC 的 ID 和摘要 | 06:27:28 UTC 的 ID 和摘要 | 每批复核结果 |
|---|---|---|---|
| 主仓 | `20270101T062510Z-fwcheck-5a2ea816` · `c69602c8bd6b` | `20270101T062728Z-fwcheck-b3908d28` · `ffdeb3f3ce9b` | 每批两轮 240+8 项和 12 项拒绝自检通过 |
| Playgrounds | `20270101T062510Z-playgrounds-7e6c6d97` · `3ac84391a723` | `20270101T062728Z-playgrounds-f287b57a` · `f7fa4c120d8b` | 0.3.0 Wasm 与 JS 均核对 28/36 个公开查询和 5 个对照，其余 8 个排除 |
| Nftcheck | `20270101T062510Z-nftcheck-f1cdebdf` · `54417600a631` | `20270101T062728Z-nftcheck-6762b0cd` · `501690c9d663` | 恢复 28 份输入和诊断分类，工具接受 20、拒绝 8。无发包证据 |
| Docker | `20270101T062510Z-docker-e275c379` · `decd6cbae414` | `20270101T062728Z-docker-d5ebc0a5` · `9f9e25dcf4c4` | 日志记录只有回环接口，容器及镜像已清理。未重新运行 Docker |

[六轮 M10](m10-pilot.md#六轮离线对照) 所有校准与查询的有序结论 SHA-256 为 `bc64c8f8a11e2ebf09fd11bab13f34038380f58bce558acca739a679087ce849`。四轮原生的 2,976 次读表退出码为 0，两轮 WSL2 缺少 1,488 次读表状态，按固定旧摘要接受。未新增样本，不能由命中集合断言跳转次序。

**复审与负例。** 31 项离线单测包含模拟取回、失败包和部分记录保留、重复下载、两种清单、错 ID、重打包、越界、脚本与库摘要错误，以及更新轮摘要后的混批、重排、读表缺失、计数与逐 ID 差异。另建三个隔离工作树放入运行即报错的脚本，逐任务只提供对应 Git 来源，均报告差异并用固定源码通过。独立复审重算全部八份摘要及六轮结果，发现跨秒入队与不可能包长的边界，修复后重验。校验文件没有签名，未来新 ID 仍需在可信来源保存摘要。

### 后端与范围

| Windows 本地 | Wasm | Wasm GC | JS | Native |
|---|---:|---:|---:|---:|
| 全量调试 | 653 | 597 | 608 | 642 |
| 全量发布 | 653 | 597 | 608 | 642 |
| M22 调试、发布各自 | 15 | 15 | 15 | 15 |

每端每模式 [M22.3](../benchmarks/m22/README.md#m223-共享后缀) 新增 5 项，288 个手算基线与 4,608 次变体对照。种子 22 的两例同费故障都由四条缩到两条，单条删除下局部最小。52 步截在格 2 右侧第 23 或 11 行，60 步时该格右侧第 7 步分别为显式与隐式返回。独立 Wasm 变异副本检出只看首差和错误的 goto 替换。生产逻辑、默认分区、预算、报告和公开接口未变。没有部署、重新采集、访问留出集、运行 M9 三例或核验远端 CI。后续优先增加带完整读表状态的 WSL2 对照与更多无环图。

## M21.3 词法复用与 M22.2 用户链

**第三轮检查点复审。** 复核下述初验后，M21.3 已补汇总中断的恢复与归档完整性回归，离线测试增至 15 项。M22 新增两个首差相同而中断坐标或轨迹不同的反例，缩减固定全部可见报告字段。两批 M22 共 10 项在四端调试和发布模式通过。[原生 Linux 独立证据与取回](../scripts/linux_lab/README.md)另有 8 项不连接远端的客户端测试。

2027-01-01（UTC），Windows 11、MoonBit RC3，`edc4929` 加本地改动。[隔离试验](../benchmarks/m213/README.md)对照两版 Native、Wasm 发布构建，两个分区各预热一次、正式四轮，先后次序各占两轮。未插桩版与单独计时版合计 2,080 次调用。独立复核 416 份报告、1,040 份阶段记录、208 行计量、1,820 次逐包归属（132 次未知）和 26 条非法策略诊断。原版与候选每次退出及报告字节一致。

- 万条取反 global 的普通进程中位数从 258.64 到 197.60 ms（Native），从 293.38 到 257.85 ms（Wasm）。计时副本读到原版两侧共四次扫描，候选两次。原版内部第二次扫描本轮为 58.30 / 49.76 ms，候选没有该调用。不能把进程时差直接归给扫描。
- 短输入 48 组有 25 组配对时间比未降。万条共享子链 local 的 Wasm 峰值工作集中位数由 66.68 升到 73.34 MiB。首次汇总误以为已给状态的 UFW 存在局部切点，实际四个状态或预算组均无部分切点。更正空切点分支判据并补负例，缺状态仍在准入时返回。数据限本机，未把临时桥接写入生产接口。
- [用户链](../benchmarks/m22/README.md#m222-用户链)固定可达图和声明，种子 22，三入口、两分区、两基线、九档预算及 16 组编辑。1,728 次对照均与相应基线一致。共享 S 的可达变化在格 1、6 均可确认。切换入口可使 U 的编辑生效。真实格 0 右侧共享预算停在第 19 行前，合成改为右侧第 18 行单包超限。只剩第 3 条编辑时复现同因，变换类型、侧别和位置均拒绝。

[重建命令](../benchmarks/m213/README.md#复跑)。本机执行 `python -B benchmarks/m213/experiment.py --review _build/m213-zsz7lb6_/results --history` 与 `moon test internal/verify --filter 'M22.2*' --deny-warn`。M21.1、M21.2、M21.3 离线回归各通过 20、11、12 项。四后端调试与发布各通过 Wasm 646、Wasm GC 590、JS 601、Native 635 项。Wasm 行覆盖率 95.67%。四个普通版 CLI 串行通过现有范围报告回归，另验 M18 样例。未验证任意用户链拓扑、其他平台性能、远端工作流和发布。

## M21.2 阶段成本与 M22 链隔离

2027-01-01（UTC），Windows 11、MoonBit RC3，本地工作区 `edc4929` 加未提交改动。[M21.2](../benchmarks/m212/README.md) 保留上轮原始记录，使用新目录构建 Native、Wasm 两种发布版及其隔离插桩副本。14 组 × 两种分区，普通版与插桩版共 672 次独立进程。逐次核对退出与报告字节，再按[独立路径](../benchmarks/m212/cases.py)检查预算、未知、两个变化方向、调用、返回、默认动作和中断。另一次独立复核直接读规则模拟 1,792 次归属，重算 56 行中位数及峰值。

- 万条取反共享 8,020 步时，全局有 28 包未知，只确认新增。局部全部判完，在格 3 第 8,020 步确认收回。足额时全局在格 5 第 12,032 步确认收回。局部报告减少 458,677 字节，两端整进程中位数仍略升。密集与通配均无步数收益。
- 万条共享子链局部触发内轴回退，两者均为 8 格、40,064 步。全局报告 4,430,084 字节，Native / Wasm 的生成中位数为 163.45 / 142.63 ms，已包含快照复核和 Recorded 遍历。限 20,026 步时两者仅判 16 包，格 3 右侧停在 X 第 3 行隐式返回前。原始记录和[列定义](../benchmarks/m212/README.md#阶段如何计量)区分进程时间、阶段区间与嵌套计时。
- [M22 白盒测试](../internal/verify/m22_isolation_wbtest.mbt) 以种子 22 生成 16 组编辑，覆盖三入口、两个端口域、两种分区、两种可达基线和七档预算。2,688 次均与各自基线一致。可达规则变化会暴露首差及跳过动作的变化。合成的总步数 5→6 错误由四条缩至一条，拒绝另一种裁决错误。详见[原例及同因重放](../benchmarks/m22/README.md#同因缩减和阳性对照)。

10 项本轮 Python 离线回归和 20 项首轮回归通过。首次导出时修复了分区名与计时列重名的问题。保留原始测量，另在全新目录重建两端两版，零预热单轮的 112 次功能调用和离线检查通过。四后端调试与发布各通过 Wasm 641、Wasm GC 585、JS 596、Native 630 项，Wasm 行覆盖率 95.67%。接口正文和格式无变化。

**第三轮前复审。** 历史中位数表已按 LF 与归档对照，新增摘要测试，M21.2 共 11 项通过。修改首行耗时到 1 ns 会被拒绝，新采样仍不设耗时阈值。M22 新增[同格中断负例](../benchmarks/m22/README.md#同因缩减和阳性对照)，按预期与实际中断信息缩减。隔离副本重跑调试版 Wasm 642、Wasm GC 586、JS 597、Native 631 项通过。M22 定向调试与发布各端 4/4，八个接口正文不变。复审后未重测全量发布版或覆盖率。

复跑 `python -B -m unittest discover -s benchmarks/m212`、`python -B benchmarks/m212/profile_cli.py --output _build/m212-full --check`，再运行 `python -B benchmarks/m212/profile_cli.py --review _build/m212-full --check`。另跑 `moon test internal/verify --filter 'M22*' --deny-warn`。不要并行跑构建和性能测量。未验证其他操作系统的性能，也未推广到任意用户链图。

## M21.1 完整进程与 M23 首批样本

2027-01-01（UTC），Windows x64、MoonBit RC3。本地基线 `edc4929` 加[新基准](../benchmarks/m21/README.md)。15 组固定输入 × 2 个发布后端 × 2 种分区。每组串行预热 1 次、测 5 次，计入 CLI 启动与输出。独立复核原始流、进程次序、中位数、峰值和输入与二进制摘要。短命令的计时会波动，回归只核对确定性结果。

- 每侧 10,000 条规则都只允许 TCP 81，默认 DROP，查 TCP 80。共享 50,000 步时，每侧 10,000 步在左侧第 2 行默认策略前触发 `stepLimit`，退出 3。每侧增加一步后共花 20,002 步判等价，退出 0。另有源端口取反回退和两种分区均超出 16 MiB、退出 2、标准输出为空的反例。
- [独立程序](../benchmarks/m21/oracle/main.mbt)按两版规则的完整真假向量把 32、256、4,096 个包分为 4、2、3 个非空组。按预算和分区核对 8,896 次逐包归属。[12、13、41 步](../benchmarks/m21/README.md#m23-逐包归属)分别保留 26、24、0 个未知。首次新增在格 3 第 13 步，首次收回在格 5 第 20 步。取反样例的唯一变化落入全局未知尾块，局部在格 11 第 66 步确认。

四后端调试和发布各通过 Wasm 638、Wasm GC 582、JS 593、Native 627 项。首批 17 项 Python 回归通过。在临时副本分别替换 `stepLimit`、用整数冒充布尔值、抹去逐点未知原因和重复轮内次序，离线复核均拒绝。

**交叉复审后共 20 项 Python 回归通过。** 原 360 次记录的摘要与固定参考一致。用副本交换同轮两项次序，或分别删除两端构建摘要、源码摘要、时间、工具链、系统描述、超时，即使同步重写汇总和原始记录摘要仍全部拒绝。样本内和跨样本换行也均拒绝。新目录重建两端发布版，零预热、单轮的 60 次功能回放和同目录离线检查通过。该轮不用于更新耗时和内存数据。

复跑 `python -B -m unittest discover -s benchmarks/m21` 和 `python -B benchmarks/m21/run.py --check --warmups 0 --rounds 1 --output _build/m21-check`，再执行 `python -B benchmarks/m21/run.py --review _build/m21-check --check`。完整计量、原始文件与复核方法见[验收文档](../benchmarks/m21/README.md#复跑)。此轮不涉及生产算法或默认行为的变更。

## M19 固定连接状态复验

2026-12-30（UTC），Windows x64、MoonBit RC3，在 `9a8fff8` 基础上的本地工作区复验 [#19](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/19)。以下结果仅覆盖离线模型。

| 验收项 | 检查与结果 |
|---|---|
| 一个显式状态 | [准入测试](../internal/verify/m19_admission_wbtest.mbt)核对 JSON、直接构造、`Packet::new` 和 [`trace` 参数](../cmd/main/main_wbtest.mbt)。查询仅允许 `NEW`、`ESTABLISHED`、`RELATED` 三个大写值之一。规则可用正向列表 |
| UFW 变更 | [两份规则与复现命令](m19.md)。两种分区各用一格。三种状态分别耗 8、4、6 步，仅 `RELATED` 从第 5 行放行改为第 2 行默认丢弃。两端各做 12 次单侧进程回放，核对完整轨迹 |
| 未知与错误 | 缺少所需状态、模块错配、取反、重复模块或条件、混合未支持状态及额外扩展均保留未知。非法查询在打开策略前被拒绝。用相同步骤替换状态，准入复核和两种报告写出均拒绝 |
| 执行与回放 | [手算路径](../internal/verify/m19_oracle_wbtest.mbt)覆盖 IPv4 TCP、IPv6 UDP，三入口、三状态及两种分区。36 次完整比较核对 288 个逐端口单侧预期，另从原文回放 120 条代表包轨迹。10 次附加比较覆盖网卡失配和三种预算。`FORWARD` 共享 23 步时未知，第 24 步证实端口 81 改变，82 仍未知 |

严格检查、调试和发布测试通过。默认 Wasm 在仓外副本测得 6,893 / 7,198 行。Native 与 Wasm 的 [`compare-range` 进程对照](../scripts/check_m12.py)逐字节一致，新增 7 份紧凑报告均还原为默认原文。旧 `compare` 36 份、`verify` 28 份、M18 的 5 份归档在两种分区下均通过对应检查。另通过 13 项展开测试、[7 组大小对照](../benchmarks/compact/README.md)、两种格式的 16 MiB 边界、[M16.3 的 192 份差分报告](../scripts/check_m163.py)及 16 项追踪、11 项 M11、11 项 M16.3 定向变异。

**2026-12-31（UTC）外审修正后复验。** [包外回归](../report_test.mbt#L98-L125)向选择器返回的状态列表追加 `RELATED`，原策略仍按默认动作丢弃，完整追踪不变。另测[状态控制的跳转及共享子链](../internal/verify/m19_oracle_wbtest.mbt#L263-L341)。在四格预算下，全局分区保留未知，局部分区可证实第二个 `/31` 的 TCP 81 存在差异。四后端调试和发布结果见[总览表](#总览表)。Wasm 行覆盖率为 95.77%。

[UFW 进程对照](../scripts/check_m12.py#L703-L781)增加两种分区各三组边界。共享 5 步时右侧停在入口第 2 行，共享 6 步时首差为格 0，零格时两侧均不计步。合计核对 13 份紧凑报告，每端回放 16 条单侧轨迹。[紧凑展开](../benchmarks/compact/README.md#生成与展开)的 15 项单测通过。用真实报告同时替换模型和两侧包的状态，单独展开仍自洽，提供可信原文的 `--expect` 退出 2 且未创建输出文件。

根包 [`Packet`](../trace.mbt) 增加可空字段 `ctstate : String?`，`Packet::new` 增加可选参数 `ctstate`。另新增 `is_ctstate`、`Rule::ctstate_selector`，并为 `StateMatchClause` 增加记录模块绑定的私有字段。[独立调用方检查](../scripts/check_source.py)验证了 README 中省略状态的构造调用，未覆盖[旧代码完整解构 `Packet` 的警告](m19.md#兼容性)。

下方 `--root-baseline` 命令核对相对 `a91052c` 的完整根接口，仅允许上述五处变化和 [M21.5 的一条解析入口](m215.md#公开接口)。[CI](../.github/workflows/stable_check.yml#L44-L54) 还会在 `moon info` 和 `moon fmt` 后单独运行 `python scripts/check_interfaces.py`，核对所有包的接口正文与 `HEAD` 一致。

```sh
moon test --target all --filter 'M19*'
python scripts/check_m12.py --target native --release
python -m unittest discover -s benchmarks/compact
python scripts/check_interfaces.py --root-baseline a91052c93dd3eb0881a28e608c5b683d1f0d1899
```

## 可选步骤去重复验

2026-12-29，Windows x64、MoonBit RC3。本地对照 [#26 的 `28f81c4`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/28f81c4b883130370c299ee9fdaa522ceb105361)。[Actions #98](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52556945695) 只覆盖该基线。四后端严格检查、调试及发布测试通过，仓外 Wasm 覆盖率 95.69%。根包接口保持不变，`internal/verify.render_comparison` 新增可选参数。

- **旧输出。** 两版都从源码构建 Native 与 Wasm 发布版。每端重放 [M12 进程检查](../scripts/check_m12.py)，102 份有输出的范围结果、189 次追踪及 28 次无输出错误的标准输出和退出码均相同。其中两条错误的标准错误增加了格式说明，分别为误传 `--chain` 时的用法提示和非法 `--format text`。另通过断管、M16.3、M16.4、M16.5、M10 和 #26 复验。仓外副本的 [M16.3 变异检查](../scripts/check_m163_mutations.py)检出 11/11 个指定错误，注入前后各 9 项 CLI 对照通过。
- **无损还原。** 在两端另跑 M12 的 90 份带裁决报告和 [M16.4 的 15 组双分区](../benchmarks/m164/selection.md)，每端 120 份展开后与原文逐字节相同。M12 中有 43 份变大。另核对每端 12 份策略输入诊断和 27 次空输出错误，跳过本身传入错误格式的请求。以上全量对照为本机临时复查。
- **重复执行。** [MoonBit 测试](../internal/verify/comparison_compact_wbtest.mbt)覆盖同一行命中与跳过、未知尾块、两侧步数中断、快照篡改和还原。[Python 测试](../benchmarks/compact/test_expand.py)包含错误版本、越界、错侧、非法费用、过量展开、篡改轨迹与文件覆盖保护。外审后扩至 12 项。Linux 工作流增加这些测试、[七组进程对照](../benchmarks/compact/run.py)和[紧凑格式边界](../benchmarks/compact/boundary.py)，本地已执行同一组命令。
- **独立复审。** 子智能体用种子 25113 手写编码对照，20 组输入 × 两种分区 × 两个后端，共 80 份与 CLI 一致。另测跨格重复引用、Unicode、UDP 和编号 66,003。复审指出隔离副本默认分区可能改为 `local`，已将解析测试改为显式传参并复测。离线工具已补查单侧步数与已分配格数。合法编号仍可能指向错误轨迹，核对可信原文需传 `--expect`。
- **是否启用。** [七组双端测量与两个边界反例](../benchmarks/compact/README.md)支持保留显式选项。报告大小与输出格式有关，查询范围、分区、裁决及回放内容不因格式变化。

### 步骤去重外审复核

2026-12-30，Windows x64，MoonBit RC3。DeepSeek 报告建议修正后提交。复现了两项相关问题。旧版工具单独展开时可以接受无效裁决、布尔首差、错误字段类型、错序尾块和多余尾块。带 `--expect` 可检出这些差异，原测试没有区分两种模式的保证。

- **内部一致性。** [展开器](../benchmarks/compact/expand.py)复用 [M12 的覆盖、费用与裁决检查](../scripts/check_m12.py)，按报告声明的范围核对格序、覆盖、代表包、停止动作、未知原因与首差。单独展开和可信比对都应拒绝矛盾报告。未用完的预算、来源文件名和合法同侧错引仍可能自洽，[对照测试](../benchmarks/compact/test_expand.py)要求 `--expect` 检出这些改动。核对真实规则还需原始输入和独立回放。
- **跨端复验。** 外审环境未能构建 Native。本机用 MSVC 和 Wasm 分别从 `28f81c4` 重建，七组默认输出摘要、退出码及回放通过。修正后每端另查 90 份 M12 报告与 34 组 M16.4 输入的两种分区，共 158 份，展开均与默认输出逐字节一致。两端紧凑输出对应摘要一致。M16.4 中 12 份变大、56 份变小。另核对每端 12 份错误诊断及 27 次空输出错误。
- **写出与计量。** 步骤表用首项标志分隔，MoonBit 在还原前额外核对紧凑文本的序列化结果。两端复测各自 16 MiB 和超出一字节的行为。四后端严格检查、调试和发布测试数量与上轮相同，仓外覆盖率仍为 6,840 / 7,148（95.69%）。[复现说明](../benchmarks/compact/README.md)区分进程内展开和带原文核对的独立进程测量。原工具用输出上限作为每次文件读取的申请大小。改为按打开文件的长度读取并核对长度变化后，单格样例用 Native 输出独立核对的峰值工作集中位数由 78.92 MiB 降至 14.84 MiB。升版至 `0.3.7` 后[重新测量](../benchmarks/compact/README.md#离线展开成本)，单格样例为 14.95 MiB，四轴长路径为 80.68 MiB。64 MiB 限制只适用于展开字节数。

## 范围变化演示复验

2026-12-29，Windows x64、MoonBit RC3，基于 [`b52bb1b`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/b52bb1b7144af975547a2060c005b03c9b79d917) 的工作区。只增加样例和复验，不改 CLI、报告格式或公开接口。`moon check --target all --deny-warn` 通过。四后端调试和发布测试各通过 Wasm 620、Wasm GC 566、JS 577、Native 609 项。仓外副本重测 Wasm 覆盖率 6,755 / 7,057（95.72%）。

- **逐包预期。** [MoonBit 两项测试](../internal/verify/range_demo_wbtest.mbt)分别枚举 SSH 的 256 个地址和三档预算下的 8 × 4 个组合。两种分区合计每后端 704 包次。每个包只归属一个格，核对两侧动作、停止行、未知位置与总费用。仓外另将保留来源从 `.10` 错移至 `.11`，再将排除段从 `.2/31` 错移至 `.4/31`。两个变体都触发逐包断言。只看四类总数会漏掉第一种错误。
- **进程与回放。** [脚本](../scripts/check_range_demo.py)按[预期清单](../examples/range-demo/expected.json)核对输入摘要、5 组原始范围报告 × 2 种分区 × 2 个后端及两端的四包输出。按原格四轴闭区间的体积求和，分别选取每个已知变化方向的首格，独立执行 32 次单侧 `trace`。41 步样例同时复核格 3 和格 5。原 M9 候选规则 4 项单包要求均满足，3 项范围要求仅第 1 项违反。另将[示例说明](../examples/range-demo/README.md)中的 10 条 CLI 命令逐条运行，核对退出码及回放。
- **大整数。** [IPv6 全域](../examples/range-demo/reports/ipv6-wide.json)用零分区名额，2¹²⁸ 个组合全部保留为 `regionLimit`。另外两端两种分区各运行[两个相邻 /64](m16-ipv6.md#回放-ipv6-ssh-变化)，收回 2⁶⁴ 个组合，动作未变 422 × 2⁶⁵ − 2⁶⁴ 个。用任意精度整数计算，无需展开 IPv6 地址。
- **兼容范围。** 独立复审从 M18 `386e411` 和 M16.5 `b52bb1b` 的源码归档重建 Native、Wasm 发布版。对照 [Playgrounds `ec404a6` 的 M18 样例](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/ec404a616b41fc8088d7f7bca958220bfe47c1c5/vscode-extension/test/fixtures/m18)，11 组 × 2 版 × 2 后端 × 2 分区的 88 份范围报告和 4 份 SSH 抽样报告均与原件逐字节一致。仓内仅固定 07–11 和 SSH 抽样，CI 不拉取配套仓。此次未操作 VS Code 界面。
- **导出。** 用 [`--export`](../examples/range-demo/README.md#复验与导出)生成含原规则、查询、M9 要求、报告及清单的目录。复核 27 项文件摘要，按[随包说明](../examples/range-demo/portable.md)在 Native、Wasm 共执行 24 次命令。重复导出到同一路径会拒绝写入，原文件保持不变。

### 演示对既有功能的影响

2026-12-29，本机 Windows 分别构建 `b52bb1b` 归档和叠加工作区改动的副本。下列跨版本对照、故障注入与下游读取是本次本地审查，CI 仅新增[示例复验与导出](../scripts/check_range_demo.py)。

- **旧命令。** 在 Native、Wasm 各自对照[原有进程测试](../scripts/check_m12.py)中的 102 份范围报告、189 次 `trace` 调用及 28 次无标准输出的错误路径。两版退出码、标准输出和标准错误分别一致。另复测旧 README、M9、M15 的 9 条命令，两端共 18 次通过。
- **预算与大小。** 两端均复测 [M16.5 取反](../benchmarks/m165/README.md)、[15 组双分区和 8 次大小边界](../benchmarks/m164/selection.md#报告兼容与上限)。四轴长路径的局部报告含末尾 LF 恰好 16,777,216 字节时退出 4。文件名增加一字节后退出 2，标准输出为空，同一输入的全局报告仍为 507,996 字节，退出 4。
- **下游与打包。** 隔离构建 Playgrounds P15 `ec404a6`，用原版 `worker.mjs` 读取并渲染仓内、离线包和两端根目录命令生成的报告，共 20 份。核对状态、计数、首差与 2¹²⁸，未操作 VS Code 窗口。两版发布包的 `main.wasm` 和 `index.html` 逐字节一致。源码包由 393 项增至 410 项，未丢失原文件或包含 `_build` 导出物。
- **故障注入。** 修正后分别拒绝清空单包结果、互换同动作轨迹、改写范围汇总、翻转裁决、改写步骤行号，以及改错两个版本标识或 SSH 样例编号。另在校验后替换清单、SSH 范围和抽样原件，导出内容仍与已验副本一致。将规则、查询、说明和许可证分别用 LF 与 CRLF 重建，两个导出目录的 28 份文件逐字节相同。

## M16.5 取反来源复验

2026-12-29，Windows x64、MoonBit RC3，基于 `386e411` 的工作区。`moon check --target all --deny-warn` 通过。`moon test --target all --deny-warn` 及加 `--release` 的测试分别通过 Wasm 618、Wasm GC 564、JS 575、Native 607 项。仓外副本运行 `python scripts/check_coverage.py`，Wasm 覆盖 6,755 / 7,057 行（95.72%）。`moon info`、`moon fmt` 和接口检查后，7 份接口正文不变。

- **先复现再修改。** [独立 MoonBit 预期](../internal/verify/m165_oracle_wbtest.mbt)按四个整数偏移量计算所属格、停止行和两侧路径。旧版取反例在局部步数断言处失败，实际 1,532 步，预期 90 步。[基线复测](../benchmarks/m165/README.md#同机结果)确认唯一差异在 1,015 个未知包内。修改后，正向和取反各测 1 份全局、7 份局部报告，每份逐包检查 4,096 个组合的归属、重叠、遗漏和已判动作。合计 65,536 包次，包含相同包在不同预算下的重复。
- **预算与回放。** 只改变一项预算，分别验证格数 11/12、共享步数 65/66、每侧单包步数 1/2。每组前者为 `UNKNOWN`，后者为 `DIFFERENT`，局部首差索引 11。共享步数为 65 时右侧停在待执行的第 4 行。默认局部 16 格、90 步判完。Native 和 Wasm 发布版的[进程对照](../benchmarks/m165/run.py)核对报告摘要、退出码、默认分区和原规则单包回放。
- **边界与损坏证据。** [6 项测试](../internal/verify/m165_edges_wbtest.mbt)在 IPv4 两端和 IPv6 跨 `/64` 的 3 个小域逐对枚举 36 × 36 个区间。另查整域排除、域外排除、分裂、共享链异域调用和第三次调用放宽范围、平面与链输入换边、目的地址和源端口取反、IPv6 最高地址及 UDP 双网卡转发。扫描额度 0 至 4 检查回退前缀。伪造合并格即使覆盖完整，也应在完整和中断路径上均报 `nonuniform comparison cell`。
- **历史回归。** [M16.4](../benchmarks/m164/README.md) 的 17 项 Python 单测通过。Native 和 Wasm 各复测 24 组全局与局部归档、[15 组双模式及 8 次输出边界](../benchmarks/m164/selection.md)。`scripts/check_m12.py --target native --release` 对照 102 份报告，`scripts/check_m163.py --release` 每端复测 192 份报告及 6,000 条规则的零预算。M11 和 M16.3 的变异脚本各检出 11/11 项指定错误。

### M16.5 独立复审

三名子智能体分别复审算法、随机逐包结果和 [#24 验收项](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/24)，均未发现阻断问题。以下随机实验在仓外进行，种子和计数按复审记录列出。临时生成器未随仓库发布，结果仅适用于抽查样本。仓内可重复的检查见[复现步骤](../benchmarks/m165/README.md#复现)。

| 复审方向 | 独立核对 | 观察结果 |
|---|---|---|
| 调用范围与回退 | Native 发布版，种子 `29165031`，240 对策略共 23,040 包次。Wasm 另查 46 档筛选额度 × 6 组预算 | 5,230 已判、17,810 未知，动作、路径、费用、首差与覆盖吻合。#24 的 276 次扫描检查中未丢失全局已判的包 |
| 逐包差分 | Wasm 发布版，种子 `20261229165 + i`，`i = 0…239`，两种分区和两档预算共 960 份报告 | 46,792 已判、45,368 未知。动作、路径、覆盖、中断位置和退出码均吻合 |
| 议题与预算 | 重算完整全局网格、局部网格及七组局部预算 | 唯一差异在全局索引 343、局部索引 11。按建议补充 `! -s 0.0.0.0/0` 端到端用例，确认不引入端口切点，跳过仍计步 |

## M18 入口选择复验

2026-12-29，Windows x64、MoonBit RC3，基于 `126fcbd` 的工作区。范围与回放见 [M18](m18.md)。`moon check --target all --deny-warn` 通过。`moon test --target all` 及其 `--release` 构建分别通过 Wasm 611、Wasm GC 557、JS 568、Native 600 项。仓外副本运行 `python scripts/check_coverage.py`，Wasm 覆盖 6,717 / 7,020 行（95.68%）。

- **入口与准入。** `moon test internal/verify --filter 'M18*'` 共 12 项。[三链隔离](../internal/verify/m18_isolation_wbtest.mbt)在 `global` 和 `local` 下分别轮换 3 种改动、3 个入口，每份报告 3 格 10 步。省略和显式 `INPUT` 逐字节一致。[准入与快照](../internal/verify/m18_admission_wbtest.mbt)覆盖声明缺失、非法网卡方向、接口通配、同默认动作的入口替换、零预算、未知结果和证据互换。
- **独立逐包核对。** [手算小域](../internal/verify/m18_oracle_wbtest.mbt)覆盖 IPv4/IPv6、TCP/UDP 和 6 种入口与网卡组合。每组 2 个来源、4 个目的端口，核对左右合计 384 次单包求值。两种分区下调整三项预算，共 1,544 次范围比较、12,352 包次，含重复和未判。共享链显式返回、自然返回和 `Goto` 均核对动作、步骤、停止位置与分区归属。
- **进程回放。** `python scripts/check_m12.py --target native --release` 在 Native 和 Wasm 间逐字节对照 102 份报告（IPv4 74、IPv6 28）与退出码，每端 188 次单侧追踪。新增 13 份报告、20 次追踪及 4 项损坏报告检查。原有 89 份又与[归档 Native](../benchmarks/m164/selection-native.json) 对照，输出与退出码相同。实际运行[转发示例](m18.md#回放转发差异)，首差两侧与各自 `trace` 的完整结果相同。该示例的两份规则已纳入[已见清单](../benchmarks/m10/seen.json)，仓外 Git 副本通过 `scripts/check_m10.py`。
- **回归。** `scripts/check_m163.py --release` 在 Wasm 与 Native 各复测 192 份报告及 6,000 条规则的两档零预算。`scripts/check_m11_mutations.py` 和 `scripts/check_m163_mutations.py` 各检出 11/11 项指定错误。平面路径增加遮蔽检查后，M11 的 `terminal` 故障从删除终止判断改为跳过该终止规则并继续收集，防止剩余的遮蔽判断抵消故障。保留原失败断言和正反对照。Wasm 全局、局部各通过 [24 份归档](../benchmarks/m164/README.md)对照。两端各重放 [15 组双模式报告与 8 次输出边界](../benchmarks/m164/selection.md)。

### 自审中的两个反例

**未使用的用户链改变预算。** 左侧默认丢弃，依次丢弃 TCP 8030–8040、放行 8035、放行 8090–8100。右侧只有默认丢弃。查询 8000–8100，限制 4 格。8035 被第一条完全覆盖。旧版平面输入用 11 步后仍为 `UNKNOWN`，加一个无人调用的 `:X -` 反而能在 16 步内定位差异。现在两种输入及仅供 `OUTPUT` 调用的 `X` 都在第 4 格、第 16 步证实 8090 的差异。压到 3 格则均为 `UNKNOWN`。双模式都保留完整执行费用，另查多端口空隙和来源不全含的反例。

**删除最后一个调用者。** 若原来只有 `OUTPUT` 调用包含 `-o wan0` 的用户链，删除这条调用不应改变 `INPUT`。回归固定两种情况下均为 `DIFFERENT`、2 步。完全断开的链仍检查不支持的动作、网卡取反和循环。静态存在但在 `ACCEPT` 后的调用仍要求提供网卡名。详见[兼容性说明](m18.md#与旧输入的兼容性)。

## M16.4.4 分区选择复验

2026-12-29（UTC）。Windows 11、MoonBit RC3。四后端严格检查、调试与发布通过，17 项 Python 单测通过。另在 WSL Ubuntu 24.04、MoonBit RC2 通过 Wasm 严格检查、599 项发布测试、17 项 Python 单测和下述 15 组双模式及 8 次边界复验。没有运行远端 CI 或 macOS。计时只采用同机 Windows 数据。

- **现有行为**　默认全局与局部副本各通过 24 份 Wasm 归档摘要重放。全部 3,534 个全局已判格保留双侧路径。两种模式在 Native、Wasm 各做 M12、M16.3 的 192 份逐包对照报告及 6,000 条规则的零预算检查。两种模式均在 Wasm 检出 M16.3 的 11 个定向变异，前后各跑 9 项对照。保留原网格断言，另加[局部损坏测试](../internal/verify/m1644_integrity_wbtest.mbt)、[扫描回归](../internal/verify/m1644_sweep_wbtest.mbt)与[CLI 选择测试](../cmd/main/compare_range_wbtest.mbt)。
- **独立逐包对照**　按[仓内差分步骤](../benchmarks/m164/differential.md#仓内复验)在两个后端分别重跑 146 组，使用本版全局和本版局部副本。每端核对 106,496 包次。共同已判 22,055，新增已判 38,435（含差异 43），双方未知 46,006（含差异 7,340）。已判退回未知与冲突均为 0，292 份对应报告摘要相同。
- **第二份外审模型**　用 Python 模型按种子 `0x1643AB` 和 `0x4d313331` 重跑 620 对查询、158,720 包次。共同已判 95,048，新增 602（含差异 378），双方未知 63,070（含差异 18,068）。退回未知为 0。另查 125 对定向输入、16 份错误或未支持输入和 130 次单侧回放。两批输入有重叠，分别统计。此前冻结的 MoonBit 模型 C 结果只对应 A 和 B2。
- **实际命令**　[15 组用例](../benchmarks/m164/selection.md#复验)同时核对原型、显式全局和显式局部。Windows 两端报告一致。另查单轴和四轴的 16 MiB 与多一字节边界。后者在局部超限时全局仍可交付差异报告。选型依据和限制见[对照记录](../benchmarks/m164/selection.md)。

## M16.4.3 独立差分复验

2026-12-29（UTC），Windows 11、MoonBit RC3。四后端严格检查、调试和发布测试通过。隔离候选 Wasm 测试 581 项通过。[仓内命令与统计口径](../benchmarks/m164/differential.md)分开列出外审和仓内小域数据。

- **外审模型 C**　冻结 A 和 B2 各 182 组，按版本独立保存。172 份小域逐包检查 147,190 包次。新增已判 57,865 包次，含差异 7 包次。退回未知、动作冲突、路径冲突均为 0。另查两份 IPv6 大域和 8 份错误或未支持输入。Wasm 回放 602 次单侧追踪，Native 复核两版共 364 次比较。
- **仓内对照**　[MoonBit 用户链回归](../internal/verify/m164_differential_wbtest.mbt)检查 40 份报告。[固定种子对照](../benchmarks/m164/differential.py)在两个后端分别验证 146 组、106,496 包次，每端回放 284 次单侧追踪。完整预算的 64 组生成查询两版均全部判定，受限预算下候选新增 211 个已判包次，含 39 个差异包次。
- **检查器复核**　14 项 Python 单测通过。外审脚本的 3 项错误门槛均触发指定断言。仓内另用全局报告替换 7 份有手算门槛的候选报告，分别篡改首差格号、中断侧、待执行行和子链返回，11 次均被拒绝。生成样例按路径和费用复核，不固定格号。

## M16.4.2 局部切分复验

2026-12-29（UTC），Windows 11、MoonBit RC3。主工作区四后端严格检查、调试和发布测试通过。新增 [5 项网格和写出测试](../internal/verify/m164_local_grid_wbtest.mbt)与 [3 项子链和端点测试](../internal/verify/m164_local_edges_wbtest.mbt)。两个差异分别扫过 0–18 个名额和 0–97 步。额外测试累计筛选上限、正向调用域裁剪、取反回退、同动作不同路径及 M12 的差异回放。仓外默认覆盖率 6,520/6,819。10 项 Python 测试通过。

[隔离构建](../benchmarks/m164/stage.py)只为实验 CLI 选择候选网格。原网格和候选分别通过 Native、Wasm 的 M12 检查，手算全 IPv4 域首差门槛分别为 121/122 和 13/14 步。两种构建各在两端通过 M16.3 的 64 对规则、每对 256 点、每端 192 份报告及 6,000 条规则零预算对照。两种构建均检出 M16.3 的 11 项定向变异。默认路径另查 M11 的 11 项变异和 M8b 的 28 份报告。

同输入下[旧网格归档](../benchmarks/m164/reference.json)和[候选归档](../benchmarks/m164/local.json)分别重放。Wasm [逐格检查](../benchmarks/m164/check_prefix.py)确认 3,534 个旧已判格各自在一个候选已判格中，路径和裁决一致。12 组增加已判包，另 12 组持平。首次尝试全库替换时有 13 项原网格测试与新分区不兼容，保留了原库入口及断言。见[复现与局限](../benchmarks/m164/local.md)。

## M16.4.1 分区基准复验

2026-12-29（UTC），Windows 11、MoonBit RC3。本次沿用 M16.3 生产源码。四后端严格检查、调试和发布测试通过，仓外覆盖率 6,508/6,807。新增 [2 项 MoonBit 测试](../internal/verify/m164_partition_wbtest.mbt)核对固定包数下从 5 到 625 格的变化，以及只改一条动作时的已判和未判差异。另有两项 `moon bench` 计时，单独统计。

[24 组输入](../benchmarks/m164/workloads.py)在 Native 和 Wasm 发布版各预热 2 轮、记录 7 轮，共 336 次计时。两端同一输入的报告字节和退出码一致。每端有 14 份 UNKNOWN，另有 4 份 DIFFERENT 含未判区域。四轴样例的 4 个尾块覆盖 74.56% 的报文。详细口径见[分区基准](../benchmarks/m164/README.md)。[进程原始数据](../benchmarks/m164/reference.json)与[分区阶段计时](../benchmarks/m164/partition.txt)分别记录，不能直接相减。

7 项 Python 测试通过。双后端另跑一轮 `--check`，复验 24 组输入、计数和输出摘要。M12 的 89 份历史报告继续通过 Native 与 Wasm 对照。Linux 工作流只新增[归档数据校验](../benchmarks/m164/test_baseline.py)，机器耗时和内存不作 CI 阈值。样本包含主动耗尽预算的输入，不能据此推断真实用户的未知率。

## M16.3 范围证据复验

2026-12-29（UTC），在 Windows 11、MoonBit RC3 上对照 [M16.2 基线 `cba9cff`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/cba9cff2627e13d58097dee53aedb1b74997a4c2)。本次检查在本地完成。[复现命令、预算例子和信任边界](m16-evidence.md)适用于双栈 TCP/UDP 的单表 `filter/INPUT`。

| 检查 | 结果 |
|---|---|
| MoonBit | 四后端严格检查通过。调试、发布各通过 Wasm 581、Wasm GC 528、JS 539、Native 570 项。仓外干净副本测得 6,508/6,807 行，95.61% |
| 20 项专项 | [6 项整格检查](../internal/verify/m163_uniform_wbtest.mbt)、[3 项入口与来源](../internal/verify/m163_origin_wbtest.mbt)、[9 项中断与报告](../internal/verify/m163_evidence_wbtest.mbt)、[2 项预算组合](../internal/verify/m163_budget_wbtest.mbt)均通过 |
| [历史报告](../scripts/check_m12.py) | 当前 Native 与 Wasm 发布版逐字节一致。另对比基线与当前 Wasm，71 份 IPv4 和 18 份 IPv6 的字节与退出码均一致。40 份差异、13 份等价、26 份未知、10 份错误。每端回放 168 条单侧追踪，含差异 80 条、等价 48 条、未知中的完整格 40 条 |
| [独立差分](../scripts/check_m163.py) | Wasm 与 Native 发布版各对照 64 对规则，每对 256 个包。每端 192 份报告中差异 121 份、等价 29 份、未知 42 份。两侧完整 18,210 格，单包中断 327 格，共享步数中断 2,506 格，未分配 138 个矩形。正反序与受限预算含重复输入。另查 6,000 条规则的两种零预算 |
| [定向变异](../scripts/check_m163_mutations.py) | 11/11 命中指定错误，前后各 9 项正常对照通过。7 项涉及漏切，分别改动端口交集、IPv4 交集、网卡前缀、右侧切点、上界后继、子链和 IPv6 高位筛选。其余 4 项分别替换待执行位置、零名额时的入口、首差索引和总步数 |
| 早期回归 | Native 与 Wasm 的 M8a、M8b、M8c 分别复验 36、28、92 份报告。M8b 与 M11 的变异判定器单测通过，M8b、M8c、M11 定向变异分别通过 14/14、18/18、11/11。M10 离线重算 240 条历史裁决和停止行，独立源码调用通过 |

**故障注入的含义。** 在临时副本里把端口交集的一个严格小于改为小于等于，查询 22–23 而右侧只放行 23。早期复核与分区共用相交判断，两者同时漏掉端点，输出错误的等价。改用闭区间端点和独立网卡判断后，同一注入在归纳时退出 2，stdout 为空。未改动的基线正常发现格号 1 的差异。没有从普通 CLI 输入复现该误报。

### 本机耗时对照

Windows 11、Ryzen 9 8945HX，Wasm 发布版。单位为毫秒，括号内是第 25 至第 75 百分位。每例每版预热 4 次、计时 32 次，旧新和新旧顺序交替。每次启动一个 `moonrun` 进程，计入加载、读规则和捕获输出，排除构建和 Python 校验。每轮核对相同输出和退出码。

| 输入 | 格数 / 步数 | M16.2 中位数 | M16.3 中位数 | 中位数变化 |
|---|---:|---:|---:|---:|
| [IPv6 SSH](m16-ipv6.md#回放-ipv6-ssh-变化) | 6 / 26 | 40.96（40.25–42.44） | 41.38（40.88–42.52） | +1.03% |
| [IPv4 默认预算](../scripts/check_m12.py) | 256 / 50,000 | 238.25（236.35–240.69） | 243.45（241.19–250.20） | +2.18% |
| IPv6 UDP，256 层用户链 | 1 / 16,450 | 149.41（146.96–152.15） | 153.34（151.56–156.48） | +2.63% |

深链样例两侧相同，`INPUT` 顺序调用首链 32 次，逐级 `goto`，末链 `RETURN`，最后走默认策略。额外检查随已执行步骤和涉及的端口段数增长。共享步数限制没有包含解析、切点排序、复核或写出所需的实际 CPU 时间。系统负载未锁定，小幅差值仅供参考。本次未测试任意规模吞吐量、真实内核和外部留出集。

## M16.2.4 交付复验

2026-12-29（UTC），按 [#23](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/23) 的四项要求在 Windows RC3 复测。运行 `moon test internal/verify cmd/main --filter 'M16.2*'` 复验 20 项，运行 `python3 scripts/check_m12.py --target native --release` 对照两个发布后端。

| 验收项 | 检查与结果 |
|---|---|
| 128 位覆盖 | [四项覆盖测试](#m1621-ipv6-覆盖校验复验)通过。逐轴检查跨 `/64` 进位，拒绝缺口、重叠、越界回绕及错误的合并后缀。最大地址未分配时保持未知 |
| 固定地址族 | [地址族和命令行测试](#m1622-ipv6-双版接入复验)通过。默认 IPv4，混用地址族在打开规则前退出 2，两侧异族地址保留错误位置 |
| 双侧证据 | [三例手算](m16-ipv6.md#单表基线与双版结果)的首差格号依次为 0、1、4。[SSH 示例](m16-ipv6.md#回放-ipv6-ssh-变化)为 6 格、26 步，首差格号 3。两次 `trace` 的完整追踪均与报告一致。共享预算 15 步时未知，16 步时已证实差异，余两格未知 |
| 独立复核 | [1,024 个包和 516 次比较](#m1623-ipv6-独立复核)通过。Native 与 Wasm 的 71 对 IPv4、18 对 IPv6 报告逐字节一致，退出码相同，每端回放 80 条单侧追踪。与 `v0.3.5` 的 Wasm 发布版复测 71 对 IPv4 报告也一致 |

### 早期错误如何影响最终结论

[五项白盒回归](../internal/verify/m162_evidence_wbtest.mbt)在加固前均能复现错误。以下场景需要包内代码替换预检对象或追踪。CLI 只接受规则和查询，未发现正常输入可注入这类替换。

- 两个空链默认动作相反，走到链尾的步骤和行号却完全相同。将右侧追踪替换为左侧后，原平面检查会误判等价。现在[有序求值器](../internal/verify/ordered_input.mbt)逐步核对每侧规则，平面和链路径共用步骤、停止位置与动作校验。报告快照保留动作和停止位置，写出时拒绝同长度的替换。
- 提前丢掉网卡名可能把未确定的条件当作跳过。侧别错配可能让策略与自身比较。预检后先核对两侧身份和网卡，即使没有可分配的格子也检查。
- 只核对地址族可能接纳域外证据。现在按四轴检查子范围，保留 M14 的合法子范围。逐格核算原分区、单包及共享上限，防止把预算中断解释为完整证据。

复核沿用原分区，只检查实际访问的规则。额外步骤核对的工作量随已消耗步数线性增长，沿用共享 50,000 步上限。过度切分仍可能耗尽名额而返回未知。有限测试不能证明任意规则等价。M11 的 `short-trace` 注入现在先被步数校验拒绝，判定器核对指定断言、报错和预算值，11 项变异均通过。

## M16.2.3 IPv6 独立复核

2026-12-29（UTC），Windows RC3 全目标严格检查、调试和发布测试通过。WSL2 RC2 另通过 Wasm 严格检查、调试与发布各 556 项和发布版进程检查。

```sh
moon test internal/verify/m162_grid_wbtest.mbt
moon test internal/verify cmd/main --filter 'M16.2*'
python3 scripts/check_m12.py --target native --release
```

**逐包路径与覆盖。** [两项测试](../internal/verify/m162_grid_wbtest.mbt)分别检查单包与范围。对[四组输入](m16-ipv6.md#m1623-独立复核)枚举源、目的、源端口、目的端口，共 1,024 个包。两侧共 2,048 次单侧求值，分别与手写预期核对动作、步数、停止链和停止行。另逐包用根包追踪，比对每一步的链名、位置与事件。参考路径复用[递归模型](../internal/verify/chain_oracle_wbtest.mbt)，格号直接由四轴条件得出。

**三类预算。** 两版互换后共 516 次比较。每次都展开报告矩形，逐包检查唯一归属，未分配的合并矩形只能包含剩余包。四组分别有 36、36、108、36 格，各遍历 0 至完整格数的所有名额，再测每侧单包上限、零共享步数、完整步数少一步和两种步数上限相同的情况。有差异的两组还各检查首差完成前 4 步至恰好完成的 5 档。用[独立步数核算](../internal/verify/m14_oracle_wbtest.mbt)核对中断侧、待执行行、首差和未知区域。

**进程与回放。** [M12 进程检查](../scripts/check_m12.py)保留 71 对 IPv4 报告，加入 17 对 IPv6 报告。Native 与 Wasm 发布版的 88 对 JSON 字节及退出码一致。39 份有差异、26 份未知、13 份等价、10 份策略错误。每端用原规则、地址族、协议、网卡和单包步数上限回放 78 条首差单侧追踪，其中 IPv6 有 14 条。

- 在两个地址轴分别检查跨 `/64` 进位与最大地址。用整数核对矩形体积与互斥性，按网络字节序核对八组小写十六进制输出。另测 `eth+` 子链返回的 18、19、24 步，映射地址、缺失网卡、零分区及两侧异族地址的 `PARSE005` 定位。
- 另有 5 类查询在打开规则前退出 2，没有 JSON 报告。判定器拒绝了 10 份篡改报告，包含只改变高 64 位的覆盖缺口、非规范端点、地址族和代表包错误。
- 在仓外重建 [`v0.3.5`](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.5) 的 Wasm 发布版，用该版本脚本对照当前 Wasm。原有 71 对 IPv4 报告及退出码一致，两版各回放 64 条单侧追踪。

**定向复查。** 仓外分别注入只看低 64 位、平面与子链各自交换地址、忽略目的排除、忽略网卡、漏收右侧切点、预算平局归因错误、零步不分格、保留末差及未知误判等价。以上 10 项在 Wasm 调试与发布版均由新测试检出，注入前与还原后均通过。临时注入脚本未入库，结论限于这些离线输入。

## M16.2.2 IPv6 双版接入复验

2026-12-29，Windows RC3 全目标严格检查、调试与发布测试均通过。运行下列命令复测新增的 9 项。

```sh
moon test internal/verify cmd/main --filter 'M16.2.2*'
```

- [双版功能 4 项](../internal/verify/m162_cases_wbtest.mbt)对照[三例手算结果](m16-ipv6.md#单表基线与双版结果)。前两例分别在源、目的地址复测。完整预算下共 14 格，每侧用根包重新解析和追踪，再与有序求值的动作、停止行和步数核对。另测 4/5 步、18/19 步、仅分配一格，以及从不同网卡进入的 UDP 包。
- [地址族 4 项](../internal/verify/m162_family_wbtest.mbt)覆盖 IPv4 映射地址、非法查询、两侧异族策略、零预算、未支持条件和错误证据。把两条步骤完全相同的追踪换成异族包或同格非下界包时，报告应拒绝写出。[命令行 1 项](../cmd/main/compare_range_wbtest.mbt)核对零分区 IPv6 报告与右侧解析错误，另在已有参数测试中检查默认值和显式选择。
- 临时目录中用两种发布后端实跑 13 组 IPv6 查询。跨 `/64` 和最大地址分别检查源和目的，含预算中断。另测子链返回、映射地址和网卡前缀。13 对报告的字节及退出码一致，每端回放首个差异的 14 条单侧追踪。混合查询、错误前缀和 JSON 内的 `family` 在读取规则前退出 2。异族规则交换左右两侧后，`PARSE005` 侧别和位置正确。
- [M12](../scripts/check_m12.py)、[M8b](../scripts/check_m8b.py) 与 [M8a](../scripts/check_m8a.py) 的原有 Native 和 Wasm 对照通过，M11 判定器与 11 项变异通过。M16.2.2 的 M12 进程脚本仅覆盖 IPv4。IPv6 部分见 [M16.2.3 独立复核](#m1623-ipv6-独立复核)。

## M16.2.1 IPv6 覆盖校验复验

2026-12-29，Windows RC3 全目标严格检查、调试与发布测试通过。以下命令分别检查[新用例](../internal/verify/m162_coverage_wbtest.mbt)、原 IPv4 覆盖、单表验证和现有双版比较。

```sh
moon test internal/verify/m162_coverage_wbtest.mbt
moon test internal/verify/m12_coverage_wbtest.mbt
python3 scripts/check_m8b.py --target native --release
python3 scripts/check_m12.py --target native --release
```

- 源、目的地址分别手写跨 `/64` 的正确区间，另构造漏掉整个 `/64`、漏掉一个地址、重叠、混用地址族及越界回绕的无效覆盖。两个地址轴均为 `::/0` 时，对 16 格分区逐一检查 0 到 16 格的分配上限，删除、重复或错误扩大未分配区域均被拒绝。
- 手写最大地址前后的两个区间，用现有单包追踪提供相同的默认丢弃证据。末地址未知时归纳为 `Unknown`，两格均有相同裁决时为 `Equivalent`，缺格时拒绝归纳。另用 `/126` 和端口 22–24 复核切换来源后是否恢复完整的端口范围。
- 仓外逐次注入高位进位错误、低位步长错误、放宽域上界、仅比较外层起点、允许重复覆盖、放宽内层重置、遗漏源或目的末端检查和取消地址族检查。Wasm 调试与发布各检出 9/9，注入前和还原后各通过 4 项。
- Native 与 Wasm 的 M8b、M12 报告和退出码对照均通过。Wasm 发布版的 `compare-range` 仍拒绝 IPv6 查询和 `--family ipv6`，均退出 2。这里验证的是[内部几何覆盖](m16-ipv6.md#m1621-覆盖校验)，双版 IPv6 的端到端验收留待后续。

## M16.1 UDP 范围比较复验

2026-12-28，Windows RC3 全目标严格检查通过，调试与发布各通过 Wasm 541、Wasm GC 489、JS 500、Native 530 项。WSL2 RC2 独立副本通过 Wasm 严格检查、调试和发布各 541 项以及发布版进程对照。以下复验均使用离线输入。

```sh
moon test internal/verify --filter 'M16.1*'
python3 scripts/check_m12.py --target native --release
```

- [协议与证据三项](../internal/verify/m16_protocol_wbtest.mbt)检查协议别名、输入错误优先级、未知报告和两个方向都用错协议的证据。JSON 数字、通配协议及不受支持的查询均被拒绝。已建模的 TCP 和 UDP 规则可以同时出现，未建模条件仍会在两侧完整预检时被识别。
- [平面规则两项](../internal/verify/m16_grid_wbtest.mbt)覆盖两端口轴的 0 和 65535，以及 4 个源地址、2 个目的地址、5 个源端口、6 个目的端口的手写小域。按协议和左右顺序逐包核对 1,920 次单侧动作、步数、停止行与原始追踪。TCP 用 3 格、10 步判等价。UDP 用 120 格、1,035 步查完，6 个包的动作不同。333 步时未知，334 步时首个已证实差异为格号 33。
- [用户链一项](../internal/verify/m16_chains_wbtest.mbt)以[独立的递归路径](../internal/verify/chain_oracle_wbtest.mbt)核对 160 次单侧求值、174 次范围比较，含左右交换和三种预算。UDP 主例 7 格 70 步。共享 40 步仍未知，第 41 步确认端口 53 的差异。单包上限降为 5 步时，端口 53 无完整证据，首个已证实差异变为端口 55。TCP 在两侧均命中第 4 行，只需 1 格 2 步。
- [进程检查](../scripts/check_m12.py)新增 12 份报告。Native 和 Wasm 合计对照 71 对 JSON 和退出码，包括 32 份差异、19 份未知、12 份等价和 8 份策略错误，每端回放 64 条首差单侧证据。单独用 [M14 的 `dab07f1`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/dab07f122c6300f21980fc70dc8b86546da772f5) 和当前 Wasm 发布版逐字节核对 41 对旧报告。旧版只因 UDP 规则而未知的输入现在可判定，未计入这 41 对。
- 在仓外分别注入协议解析、预检、单包约束、平面求值、两种分区路径、代表包、链内复核、证据归纳、报告协议和写出检查共 11 种错误。Wasm 调试与发布各检出 11/11，前后对照各通过 6 项。另复跑 M8b 和 M11 共 25 项变异。

[IPv6 评估](m16-ipv6.md)使用单表 `verify` 和 `trace` 实测进位、最大地址和子链。该评估未验证 IPv6 的双版比较，M16.1 当时仍拒绝 IPv6 查询。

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

**复审边界。** 三位同模型智能体在提交前分查裁决、报告、兼容性。用手写整数条件抽查 39 份合成报告，逐点核对 9,984 次。对 `d1ece15` 的 Windows Native 和 Wasm 发布版每端各比对 66 组常规输入，退出码和两个输出通道均一致。另在左右非法端口分别放入 113 种控制字符，核对预期的消息变化。WSL2 RC2 仓外复测 Wasm，未配置 C 编译器。未复跑缺少生成器的外审随机批次，未使用仓外留出集。[M13](history/roadmap.md#m12-与-m13) 的独立逐包验证仍待开展。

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

2026-12-28，基线为 `d1ece15`。三位同模型智能体分头检查分区、预算与输入优先级、证据回放。已测的正常 CLI 输入未复现误判等价。以下为内部交叉复审结果。后续见[外审复核](#m124-外审复核)，[M13 独立逐包验证](history/roadmap.md#m12-与-m13)仍待进行。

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
- 完整清单（浏览器 Playwright、历史基线、Python 交叉验证与可选内核试验）：[文档与复现](README.md) 与 [M9 规划](m9.md)。
