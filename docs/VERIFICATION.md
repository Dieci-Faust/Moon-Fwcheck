# 验证与审计总览

> 一页速览。原始记录及保存位置见下表，统计口径和适用边界见表格与备注；本版为 [`v0.3.0`](release.md)。M8c 基线 `518ee12` 已通过三平台和 Pages，最新 `main` 状态见 [Actions](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain)。除特别注明外，下表数字对应 `518ee12` 及其后的文档提交；再次修改代码后需重新测量。
>
> 相关材料：[架构与关键不变式](ARCHITECTURE.md) · [技术贡献与攻关](CONTRIBUTIONS.md) · [README](../README.md) · [English README](../README.en.md)

## 总览表

| 评审关注点 | 已记录结果 | 口径与边界 | 原始证据 |
|---|---|---|---|
| [M10.2 回环试评](m10-pilot.md) | 在 `21974c6` 上，120 个主样本和 120 个配对查询均与两轮内核裁决及终止行一致 | 合成双栈 INPUT，限本次 WSL2 环境。仓库内为离线回放，原始计数与探针保留在本地交付包中 | [配置与查询](../benchmarks/m10/pilot.json)、[终止行及摘要](../benchmarks/m10/observations.json) |
| [M10.1 离线演练](m10.md) | 初筛排除 9 个已见家族的 12 份文件。三次 CLI 调用逐项核对 9 个结果，可比实测为 0，正确率未计算 | `v0.3.0` 有 9 项独立脚本测试，加入历史摘要及 M10.2 后共 15 项。另查结果错位与索引顺序。尚未封存留出集 | [已见清单](../benchmarks/m10/seen.json)、[复现](../scripts/check_m10.py) |
| 自动测试 · M9 | `moon test` **405 项**通过。Windows 同轮 Wasm GC 357、JS 368、Native 394 项 | 默认 Wasm 计数。调试与发布版均在 Windows、macOS、Linux CI 执行。M10.1 独立脚本测试单独运行 | [开发日志](development-log.md)、[CI 工作流](../.github/workflows/stable_check.yml) |
| M9 接入验收 | Windows 调试与发布各通过 Wasm 405、Wasm GC 357、JS 368、Native 394 项。私有接入仓库用固定 RC3 构建，手动阻断合成回归，重放反例并复验修复 | 2026-12-24 共新增 7 项命令行测试。Windows RC1 与 WSL RC2、RC3 通过 10 组接入回归、27 项报告及退出码负例、2 项构建负例 | [验收记录](m9.md#托管验收记录)、[外审处置](m9-review.md)、[回放](../cmd/main/m9_wbtest.mbt)、[边界](../cmd/main/m9_bounds_wbtest.mbt)、[进程对照](../scripts/check_m9.py) |
| 代码覆盖率 | **5,597 / 5,873 = 95.3%** | Wasm 默认测试，在仓库外隔离副本测得；只统计 MoonBit，外部 Python、Node 和浏览器检查不计入 | [开发日志 M8c 复检](development-log.md)、[M8c 验收](m8c.md#m8c4-独立验收) |
| 变异锁定 | M7 **136/136**（MoonBit 126 + Web 10）；M8b 14 项定向 + 44 项额外；M8c **18/18** | 每项只改一处，必须由指定断言检出；编译失败、超时或其他失败不算检出，变异前后各跑正常对照 | [ADR 001](adr-001-architecture-split.md#变异测试)、[M8b 复测](m8b-retest.md)、[M8c 验收](m8c.md#m8c4-独立验收) |
| 性能 | Native 库内 `sport-mix` 5,000 条：815.125 → 20.604 ms（**约 40×**）；`fixed-src` 约 19× | M6 → `399d389` 同机三版本；预热 3 轮、计时 9 轮，报告逐字节一致。**只代表该受测分布**，部分分布会退化 | [M7 审查](../benchmarks/m7/review.md#三版本复测)、[原始数据](../benchmarks/m7/measurements/review/native.json) |
| 内核源码核对 | 对照 **Linux 6.8** `ip_tables.c`/`x_tables.h`、iptables 1.8.7 源码与 1.8.10 离线翻译 | M7 校正 `-i +`/`-o +` 空前缀和取反语义，当时只核对源码与离线翻译。M10.2 回环试评未覆盖空前缀 | [M7 跨厂商复核](../benchmarks/m7/review.md#跨厂商复核与修复)、[M9 计划](m9.md) |
| 跨厂商/独立审计 | Claude Opus、Gemini Neon 评审，Codex 独立复测；M8b 候选审计后修复并复审 | 发现并修复接口通配、词法转义、孤立 CR/行长、范围分区、路径证据等问题；原报告和工具未入库，独立性有限，大样本数字未全部本地复跑 | [M8b 审计](m8b-cross-audit.md)、[M8c 复核](m8c-review.md)、[M7 跨厂商复核](../benchmarks/m7/review.md#跨厂商复核与修复)、[M5 审计](m5-audit.md) |

## 技术亮点摘要

- **宁可不判，也不假判**：未建模条件、缺失接口或表、预算耗尽保留 `UncertainMatch`、`StepLimit` 等原因；退出码按解析错误、策略违反、未裁决、阈值告警的顺序判定。
- **负向验证成体系**：变异检验、独立 Python 参考模型、Native/Wasm/JS 多后端、历史版本逐字节回放与定向反例互相校验，避免共享实现“自证正确”。M8c 85 份、M8b 28 份、M8a 22 份报告在 Native 与 Wasm 间一致，与 M6/v0.1.0 各 1,528 份历史报告逐字节一致。
- **规则输入**　每份规则在 CLI 中限 4 MiB、20,000 行，在工作台中限 256 KiB、2,000 行。CLI 读取和工作台导入规则文件时均拒绝无效 UTF-8、NUL 和孤立 CR。[物理行正文](../internal/terminal/input.mbt#L13-L35)最多 10,238 个 UTF-8 字节，首行计入可选 BOM，行尾 LF 或 CRLF 不计。
- **名称检查**　表名、链名、跳转目标、接口名及未建模的模块和选项名最多 128 个 Unicode 码点，拒绝空白和[控制字符](../internal/terminal/control.mbt)，包括双向格式控制符。查询中的表名、链名和接口名也受检查。注释和普通参数按[分词约定](../README.md#输入约定与限制)处理。
- **CLI 报告与步数**　单份报告上限 16 MiB。`compare`、`verify` 和 `trace-path` 在限额内预留末尾 LF，`analyze` 和 `trace` 按[补换行前的渲染结果](../cmd/main/main.mbt#L280-L292)计。`compare` 和 `verify` 各有 50,000 步的整批预算。单包 `trace` 的 `--max-steps` 上限为 100,000。
- **性能优化有证据也有边界**：双轴候选索引在源端口互斥等长链上把候选访问降为 0，带来约 40× Native 提速；同时如实记录双轴唯一目的地址在 1,000 条时的退化，以及混合预算回退的额外成本。
- **明确未验证范围**：三例真实内核试验（M9）尚未执行；真实路由、连接跟踪、服务监听和外部报告的大样本原始批次不在已复现结论内。见 [M9](m9.md) 与 [M10 评测](../ROADMAP.md#集成与独立验证)。

## 一键复现

在仓库根目录复制运行（Linux/macOS/WSL；Windows 将 `python3` 换成 `py -3`）。需要 MoonBit、Python 3.10+、Git；`--target all` 和 Native 另需 Node.js 18+ 与 C 工具链。

```sh
moon check --target all --deny-warn
moon test --target all && moon test --target all --release
python3 scripts/check_examples.py
python3 scripts/check_m8a.py --target native --release
python3 scripts/check_m8b.py --target native --release
python3 scripts/check_m8c.py --target native --release
python3 scripts/check_m8c_mutations.py
python3 scripts/check_m9.py
python3 scripts/check_m10.py
python3 benchmarks/m7/check_mutations.py
python3 benchmarks/m7/check_extra_mutations.py
python3 benchmarks/m7/check_measurements.py
python3 scripts/test_m8b_mutations.py
python3 scripts/check_m8b_mutations.py
python3 scripts/test_release_provenance.py
```

[check_m8a.py](../scripts/check_m8a.py)（compare）、[check_m8b.py](../scripts/check_m8b.py)（verify）、[check_m8c.py](../scripts/check_m8c.py)（trace-path）和 [check_web.py](../scripts/check_web.py)（JS 桥）共同读取[词法回归表](../examples/tokenization-cases.json)，用两种换行分别核对裁决、停止原因和行列。当前脚本在原 11 组双版请求上增加 7 组 LF 与 CRLF 对照，共 36 份 JSON 和 SARIF 报告。入站路径增加 7 份 CRLF 报告，共 92 份。

- 覆盖率（建议在仓库外干净副本）：`moon test --enable-coverage && moon coverage analyze -- -f full_summary`
- 完整清单（浏览器 Playwright、历史基线、Python 交叉验证与可选内核试验）：[README · 复现测试与交叉验证](../README.md#复现测试与交叉验证) 与 [M9 规划](m9.md)。
