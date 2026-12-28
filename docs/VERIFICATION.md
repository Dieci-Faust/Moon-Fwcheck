# 验证与审计总览

> 一页速览。统计口径和适用边界见下表。当前正式版为 [`v0.3.0`](release.md)，最新 `main` 状态见 [Actions](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain)。自动测试和覆盖率对应 [M11.6 复验](#m116-复验)，外部基线对应 2026-12-26 的 `c33e4ce`。其余行除特别注明外对应 `518ee12` 及其后的文档提交。再次修改代码后需重新测量。
>
> 相关材料：[架构与关键不变式](ARCHITECTURE.md) · [技术贡献与攻关](CONTRIBUTIONS.md) · [README](../README.md) · [English README](../README.en.md)

## 总览表

| 评审关注点 | 已记录结果 | 口径与边界 | 原始证据 |
|---|---|---|---|
| [M10.2 回环试评](m10-pilot.md) | 在 `21974c6` 上，120 个主样本和 120 个配对查询均与两轮内核裁决及终止行一致；仓库内重跑的两轮原始记录逐项复现 240 个终止行 | 合成双栈 INPUT，限本次 WSL2 环境。探针、两轮原始计数表与环境摘要已入库，可离线从计数表重算 | [配置与查询](../benchmarks/m10/pilot.json)、[观测摘要](../benchmarks/m10/observations.json)、[探针](../benchmarks/m10/probe/probe.py)、[复核](../benchmarks/m10/probe/verify_probe.py) |
| [外部基线](baseline.md) | 4 份示例、13 个查询的裁决、outcome kind 与终止行与真实内核 13/13 一致（10 ACCEPT / 3 DROP）；7/7 示例文件被 `iptables-restore --test`（v6 用 `ip6tables-restore --test`）与 `analyze` 同时接受；外部基线 §4 另记录 Batfish 0.36.0 抽测（11 个 IPv4 查询按动作 8 一致、按裁决+停止行 7/11；ai-order 第 6 行 multiport 未建模，dual-stack.v6 不可比）与 iptables-translate/nft 定位实测 | 无特权 WSL2 用户和网络命名空间；仅覆盖回环可达的 `filter/INPUT` 示例，`ufw.v4`、双网桥与入站路径只查接受性；§4 不是功能或性能基准 | [清单](../benchmarks/baseline/manifest.json)、[内核记录](../benchmarks/baseline/kernel.json)、[检查脚本](../benchmarks/baseline/check_baseline.py)、[工具对照](baseline.md) |
| [M10.1 离线演练](m10.md) | 初筛排除 9 个已见家族的 12 份文件。三次 CLI 调用逐项核对 9 个结果，可比实测为 0，正确率未计算 | `v0.3.0` 有 9 项独立脚本测试，加入历史摘要及 M10.2 后共 15 项。另查结果错位与索引顺序。尚未封存留出集 | [已见清单](../benchmarks/m10/seen.json)、[复现](../scripts/check_m10.py) |
| 自动测试 · M11.6 | Windows 调试与发布各通过 Wasm 443、Wasm GC 395、JS 406、Native 432 项 | M11 共 38 项，含 4 项原引擎基线、16 项适配与求值、7 项原一致性、2 项 IPv4 扩展和 9 项分区及预算测试。M10.1 独立脚本测试单独运行 | [语义规范](m11.md)、[基线测试](../internal/verify/m11_baseline_wbtest.mbt)、[适配器测试](../internal/verify/m11_adapter_wbtest.mbt)、[CI 工作流](../.github/workflows/stable_check.yml) |
| [转换一致性](m11.md#m115-转换一致性) | 每轮 134,695 + 2,574 = 137,269 次单侧对照，含同包不同上限及左右交换 | 规则前缀覆盖 /0 至 /32。全端口枚举只针对一条规则。逐条断言地址区间、端口集合、协议、动作和原文位置 | [参考模型](../internal/verify/m11_reference_wbtest.mbt)、[原有对照](../internal/verify/m11_consistency_wbtest.mbt)、[新增对照](../internal/verify/m11_ipv4_wbtest.mbt) |
| [共同分区](m11.md#双侧判定与预算) | 无关切点反例缩为两格。真实 257 格在限额 256 时保留最后一格未判定 | 区分原始双侧追踪、单包上限、共享预算和未分配区域。整域判定仍待 M12 | [逐格追踪](../internal/verify/comparison_regions.mbt)、[分区及预算测试](../internal/verify/m11_regions_wbtest.mbt) |
| M9 接入验收 | Windows 调试与发布各通过 Wasm 405、Wasm GC 357、JS 368、Native 394 项。私有接入仓库用固定 RC3 构建，手动阻断合成回归，重放反例并复验修复 | 2026-12-24 共新增 7 项命令行测试。Windows RC1 与 WSL RC2、RC3 通过 10 组接入回归、27 项报告及退出码负例、2 项构建负例 | [验收记录](m9.md#托管验收记录)、[外审处置](m9-review.md)、[回放](../cmd/main/m9_wbtest.mbt)、[边界](../cmd/main/m9_bounds_wbtest.mbt)、[进程对照](../scripts/check_m9.py) |
| 代码覆盖率 | **5,831 / 6,116 = 95.34%** | Wasm 默认测试，2026-12-28 在 M11.6 仓外副本测得。Linux CI 每次由 [`scripts/check_coverage.py`](../scripts/check_coverage.py) 重测并要求不低于 95.0%。只统计 MoonBit，外部 Python、Node 和浏览器检查不计入 | [覆盖率脚本](../scripts/check_coverage.py)、[开发日志](development-log.md) |
| 变异锁定 | M7 **136/136**（MoonBit 126 + Web 10）、M8b 14 项定向 + 44 项额外、M8c **18/18**、[M11 **11/11**](#m116-复验) | 每项只改一处，必须由指定断言检出。编译失败、超时或其他失败不算检出，变异前后各跑正常对照 | [ADR 001](adr-001-architecture-split.md#变异测试)、[M8b 复测](m8b-retest.md)、[M8c 验收](m8c.md#m8c4-独立验收) |
| 性能 | Native 库内 `sport-mix` 5,000 条：815.125 → 20.604 ms（**约 40×**）；`fixed-src` 约 19× | M6 → `399d389` 同机三版本；预热 3 轮、计时 9 轮，报告逐字节一致。**只代表该受测分布**，部分分布会退化 | [M7 审查](../benchmarks/m7/review.md#三版本复测)、[原始数据](../benchmarks/m7/measurements/review/native.json) |
| 内核源码核对 | 对照 **Linux 6.8** `ip_tables.c`/`x_tables.h`、iptables 1.8.7 源码与 1.8.10 离线翻译 | M7 校正 `-i +`/`-o +` 空前缀和取反语义，当时只核对源码与离线翻译。M10.2 回环试评未覆盖空前缀 | [M7 跨厂商复核](../benchmarks/m7/review.md#跨厂商复核与修复)、[M9 计划](m9.md) |
| 跨厂商/独立审计 | Claude Opus、Gemini Neon 评审，Codex 独立复测；M8b 候选审计后修复并复审 | 发现并修复接口通配、词法转义、孤立 CR/行长、范围分区、路径证据等问题；原报告和工具未入库，独立性有限，大样本数字未全部本地复跑 | [M8b 审计](m8b-cross-audit.md)、[M8c 复核](m8c-review.md)、[M7 跨厂商复核](../benchmarks/m7/review.md#跨厂商复核与修复)、[M5 审计](m5-audit.md) |

## 技术亮点摘要

- **宁可不判，也不假判**：未建模条件、缺失接口或表、预算耗尽保留 `UncertainMatch`、`StepLimit` 等原因；退出码按解析错误、策略违反、未裁决、阈值告警的顺序判定。
- **跨后端与历史对照**　本轮在 Native 与 Wasm 间核对了 M8c 92 份、M8b 28 份及 M8a 36 份报告，结果一致。早期 M7 验收另与 M6、v0.1.0 各逐字节比对了 1,528 份历史报告。独立参考和定向变异用于检验多后端共用的逻辑。
- **规则输入**　每份规则在 CLI 中限 4 MiB、20,000 行，在工作台中限 256 KiB、2,000 行。CLI 读取和工作台导入规则文件时均拒绝无效 UTF-8、NUL 和孤立 CR。[物理行正文](../internal/terminal/input.mbt#L13-L35)最多 10,238 个 UTF-8 字节，首行计入可选 BOM，行尾 LF 或 CRLF 不计。
- **名称检查**　表名、链名、跳转目标、接口名及未建模的模块和选项名最多 128 个 Unicode 码点，拒绝空白和[控制字符](../internal/terminal/control.mbt)，包括双向格式控制符。查询中的表名、链名和接口名也受检查。注释和普通参数按[分词约定](../README.md#输入约定与限制)处理。
- **CLI 报告与步数**　单份报告上限 16 MiB。`compare`、`verify` 和 `trace-path` 在限额内预留末尾 LF，`analyze` 和 `trace` 按[补换行前的渲染结果](../cmd/main/main.mbt#L280-L292)计。`compare` 和 `verify` 各有 50,000 步的整批预算。单包 `trace` 的 `--max-steps` 上限为 100,000。
- **性能优化有证据也有边界**：双轴候选索引在源端口互斥等长链上把候选访问降为 0，带来约 40× Native 提速；同时如实记录双轴唯一目的地址在 1,000 条时的退化，以及混合预算回退的额外成本。
- **外部内核基线**：用无特权 WSL2 命名空间对 4 份示例、13 个查询做真实内核对照，裁决、outcome kind、终止行与 `trace` 输出 13/13 一致；7 份示例文件的 `iptables-restore --test`（v6 用 `ip6tables-restore --test`）接受性与 `analyze` 的解析诊断 7/7 一致。[外部基线](baseline.md) §4 另记录 Batfish 0.36.0 抽测（11 个 IPv4 查询按动作 8 一致、按裁决+停止行 7/11；ai-order 的 multiport 行未建模；dual-stack.v6 不可比）与 iptables-translate/nft 的定位实测，非功能/性能基准。
- **明确未验证范围**：三例真实内核试验（M9）尚未执行；真实路由、连接跟踪、服务监听和外部报告的大样本原始批次不在已复现结论内。见 [M9](m9.md) 与 [M10 评测](../ROADMAP.md#集成与独立验证)。

## M11.6 复验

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
