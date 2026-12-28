# 验证与审计总览

> 一页速览。统计口径和适用边界见下表。当前正式版为 [`v0.3.0`](release.md)，最新 `main` 状态见 [Actions](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain)。自动测试和覆盖率对应 [M12.3 本地复验](#m123-本地复验)，外部基线对应 2026-12-26 的 `c33e4ce`。其余行除特别注明外对应 `518ee12` 及其后的文档提交。再次修改代码后需重新测量。
>
> 相关材料：[架构与关键不变式](ARCHITECTURE.md) · [技术贡献与攻关](CONTRIBUTIONS.md) · [README](../README.md) · [English README](../README.en.md)

## 总览表

| 评审关注点 | 已记录结果 | 口径与边界 | 原始证据 |
|---|---|---|---|
| [M10.2 回环试评](m10-pilot.md) | 在 `21974c6` 上，120 个主样本和 120 个配对查询均与两轮内核裁决及终止行一致；仓库内重跑的两轮原始记录逐项复现 240 个终止行 | 合成双栈 INPUT，限本次 WSL2 环境。探针、两轮原始计数表与环境摘要已入库，可离线从计数表重算 | [配置与查询](../benchmarks/m10/pilot.json)、[观测摘要](../benchmarks/m10/observations.json)、[探针](../benchmarks/m10/probe/probe.py)、[复核](../benchmarks/m10/probe/verify_probe.py) |
| [外部基线](baseline.md) | 4 份示例、13 个查询的裁决、outcome kind 与终止行与真实内核 13/13 一致（10 ACCEPT / 3 DROP）；7/7 示例文件被 `iptables-restore --test`（v6 用 `ip6tables-restore --test`）与 `analyze` 同时接受；外部基线 §4 另记录 Batfish 0.36.0 抽测（11 个 IPv4 查询按动作 8 一致、按裁决+停止行 7/11；ai-order 第 6 行 multiport 未建模，dual-stack.v6 不可比）与 iptables-translate/nft 定位实测 | 无特权 WSL2 用户和网络命名空间；仅覆盖回环可达的 `filter/INPUT` 示例，`ufw.v4`、双网桥与入站路径只查接受性；§4 不是功能或性能基准 | [清单](../benchmarks/baseline/manifest.json)、[内核记录](../benchmarks/baseline/kernel.json)、[检查脚本](../benchmarks/baseline/check_baseline.py)、[工具对照](baseline.md) |
| [M10.1 离线演练](m10.md) | 初筛排除 9 个已见家族的 12 份文件。三次 CLI 调用逐项核对 9 个结果，可比实测为 0，正确率未计算 | `v0.3.0` 有 9 项独立脚本测试，加入历史摘要及 M10.2 后共 15 项。另查结果错位与索引顺序。留出集的封存状态须由保管方确认 | [已见清单](../benchmarks/m10/seen.json)、[复现](../scripts/check_m10.py) |
| 自动测试 · M12.3 | Windows 调试与发布各通过 Wasm 470、Wasm GC 418、JS 429、Native 459 项 | 默认后端 `internal/verify` 通过 99 项，含 M11 的 38 项及 M12 的 23 项。`cmd/main` 通过 41 项。M10.1 脚本测试单独运行 | [M11 语义规范](m11.md)、[M12 判定与覆盖](m12.md#复验与评审)、[回放测试](../internal/verify/m12_replay_wbtest.mbt)、[CI 工作流](../.github/workflows/stable_check.yml) |
| [转换一致性](m11.md#m115-转换一致性) | 每轮 134,695 + 2,574 = 137,269 次单侧对照，含同包不同上限及左右交换 | 规则前缀覆盖 /0 至 /32。全端口枚举只针对一条规则。逐条断言地址区间、端口集合、协议、动作和原文位置 | [参考模型](../internal/verify/m11_reference_wbtest.mbt)、[原有对照](../internal/verify/m11_consistency_wbtest.mbt)、[新增对照](../internal/verify/m11_ipv4_wbtest.mbt) |
| [共同分区](m11.md#双侧判定与预算) | 无关切点反例缩为两格。真实 257 格在限额 256 时保留最后一格未判定 | 区分原始双侧追踪、单包上限、共享预算和未分配区域 | [逐格追踪](../internal/verify/comparison_regions.mbt)、[分区及预算测试](../internal/verify/m11_regions_wbtest.mbt) |
| [M12.1–2 整域判定与回放](m12.md) | A/B 用 20 步为未知，21 步定位第六格差异。A/C 用 15 步完整覆盖四格，判为等价。测试从两份原文回放差异包 | 仅比较给定 IPv4 TCP 范围内两侧最终动作。差异与未知可共存 | [判定实现](../internal/verify/comparison.mbt)、[回放复验](#m122-本地复验) |
| [M12.3 双侧范围比较](m12.md#m123-命令行与-json) | `compare-range` 在 256 格恰好用完 50,000 步时判等价，少一步或一格均保留未知 | 源码命令。三态判定、错误退出与报告写出分别检查 | [进程对照](../scripts/check_m12.py)、[复验记录](#m123-本地复验) |
| M9 接入验收 | Windows 调试与发布各通过 Wasm 405、Wasm GC 357、JS 368、Native 394 项。私有接入仓库用固定 RC3 构建，手动阻断合成回归，重放反例并复验修复 | 2026-12-24 共新增 7 项命令行测试。Windows RC1 与 WSL RC2、RC3 通过 10 组接入回归、27 项报告及退出码负例、2 项构建负例 | [验收记录](m9.md#托管验收记录)、[外审处置](m9-review.md)、[回放](../cmd/main/m9_wbtest.mbt)、[边界](../cmd/main/m9_bounds_wbtest.mbt)、[进程对照](../scripts/check_m9.py) |
| 代码覆盖率 | **6,076 / 6,377 = 95.28%** | Wasm 默认测试，2026-12-28 在 M12.3 仓外副本复测。Linux CI 每次由 [`scripts/check_coverage.py`](../scripts/check_coverage.py) 重测并要求不低于 95.0%。只统计 MoonBit，外部 Python、Node 和浏览器检查不计入 | [覆盖率脚本](../scripts/check_coverage.py)、[开发日志](development-log.md) |
| 变异锁定 | M7 **136/136**（MoonBit 126 + Web 10）、M8b 14 项定向 + 44 项额外、M8c **18/18**、[M11 **11/11**](#m116-复验) | 每项只改一处，必须由指定断言检出。编译失败、超时或其他失败不算检出，变异前后各跑正常对照 | [ADR 001](adr-001-architecture-split.md#变异测试)、[M8b 复测](m8b-retest.md)、[M8c 验收](m8c.md#m8c4-独立验收) |
| 性能 | Native 库内 `sport-mix` 5,000 条：815.125 → 20.604 ms（**约 40×**）；`fixed-src` 约 19× | M6 → `399d389` 同机三版本；预热 3 轮、计时 9 轮，报告逐字节一致。**只代表该受测分布**，部分分布会退化 | [M7 审查](../benchmarks/m7/review.md#三版本复测)、[原始数据](../benchmarks/m7/measurements/review/native.json) |
| 内核源码核对 | 对照 **Linux 6.8** `ip_tables.c`/`x_tables.h`、iptables 1.8.7 源码与 1.8.10 离线翻译 | M7 校正 `-i +`/`-o +` 空前缀和取反语义，当时只核对源码与离线翻译。M10.2 回环试评未覆盖空前缀 | [M7 跨厂商复核](../benchmarks/m7/review.md#跨厂商复核与修复)、[M9 计划](m9.md) |
| 跨厂商/独立审计 | Claude Opus、Gemini Neon 评审，Codex 独立复测；M8b 候选审计后修复并复审 | 发现并修复接口通配、词法转义、孤立 CR/行长、范围分区、路径证据等问题；原报告和工具未入库，独立性有限，大样本数字未全部本地复跑 | [M8b 审计](m8b-cross-audit.md)、[M8c 复核](m8c-review.md)、[M7 跨厂商复核](../benchmarks/m7/review.md#跨厂商复核与修复)、[M5 审计](m5-audit.md) |

## 技术亮点摘要

- **未判定保留原因**　未建模条件、缺失接口或表、预算耗尽可产生 `UncertainMatch`、`StepLimit` 等结果。退出码优先报告错误，其次是已证实的策略违反或双侧范围差异，再检查未裁决和告警阈值。
- **跨后端与历史对照**　M12.3 在 Native 与 Wasm 间核对了 M12 的 19 份、M8c 的 92 份、M8b 的 28 份及 M8a 的 36 份报告，结果一致。早期 M7 验收另与 M6、v0.1.0 各逐字节比对了 1,528 份历史报告。独立参考和定向变异用于检验多后端共用的逻辑。
- **规则输入**　每份规则在 CLI 中限 4 MiB、20,000 行，在工作台中限 256 KiB、2,000 行。CLI 读取和工作台导入规则文件时均拒绝无效 UTF-8、NUL 和孤立 CR。[物理行正文](../internal/terminal/input.mbt#L13-L35)最多 10,238 个 UTF-8 字节，首行计入可选 BOM，行尾 LF 或 CRLF 不计。
- **名称检查**　表名、链名、跳转目标、接口名及未建模的模块和选项名最多 128 个 Unicode 码点，拒绝空白和[控制字符](../internal/terminal/control.mbt)，包括双向格式控制符。查询中的表名、链名和接口名也受检查。注释和普通参数按[分词约定](../README.md#输入约定与限制)处理。
- **CLI 报告与步数**　单份报告上限 16 MiB。`compare`、`compare-range`、`verify` 和 `trace-path` 在限额内预留末尾 LF，`analyze` 和 `trace` 按[补换行前的渲染结果](../cmd/main/main.mbt#L305-L317)计。`compare` 和 `verify` 各有 50,000 步的整批预算。`compare-range` 默认分配 256 格，双侧共享 50,000 步，每侧每包最多 10,000 步。单包 `trace` 的 `--max-steps` 上限为 100,000。
- **性能优化有证据也有边界**：双轴候选索引在源端口互斥等长链上把候选访问降为 0，带来约 40× Native 提速；同时如实记录双轴唯一目的地址在 1,000 条时的退化，以及混合预算回退的额外成本。
- **外部内核基线**：用无特权 WSL2 命名空间对 4 份示例、13 个查询做真实内核对照，裁决、outcome kind、终止行与 `trace` 输出 13/13 一致；7 份示例文件的 `iptables-restore --test`（v6 用 `ip6tables-restore --test`）接受性与 `analyze` 的解析诊断 7/7 一致。[外部基线](baseline.md) §4 另记录 Batfish 0.36.0 抽测（11 个 IPv4 查询按动作 8 一致、按裁决+停止行 7/11；ai-order 的 multiport 行未建模；dual-stack.v6 不可比）与 iptables-translate/nft 的定位实测，非功能/性能基准。
- **明确未验证范围**：三例真实内核试验（M9）尚未执行；真实路由、连接跟踪、服务监听和外部报告的大样本原始批次不在已复现结论内。见 [M9](m9.md) 与 [M10 评测](../ROADMAP.md#集成与独立验证)。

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

**兼容性与限制**　Windows 的 M8a、M8b、M8c 跨后端报告均一致，M8b、M8c、M11 分别检出 14、18、11 项指定变异。独立源码调用方复现 README 中 TCP 443 的第 3 行放行。根包公开接口未变。WSL2 Ubuntu 24.04 RC2 在独立副本通过 Wasm 严格检查、发布版 470 项及 `python3 scripts/check_m12.py --release`。该环境缺少系统 C 编译器，未复验 WSL Native。三平台 CI 均运行进程检查，托管结果按提交 SHA 在 [Actions](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml) 核对。M12.4 交叉复审与 M13 独立验证仍待进行。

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
