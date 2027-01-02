# 文档与复现

[首页](../README.md) · [使用手册](usage.md) · [English guide](usage.en.md) · [架构](ARCHITECTURE.md) · [技术贡献](CONTRIBUTIONS.md) · [一月新增工作](m216.md#一月新增工作)

## 先选要验证的版本

| 我想做什么 | 入口 | 可以核对什么 |
|---|---|---|
| 在 MoonBit 项目中使用稳定库 | [Mooncakes 0.5.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.5.0) · [库调用示例](../README.md#库调用示例) | 解析、分析、单包追踪与 SARIF 报告 |
| 下载网页和命令行 | [稳定版 v0.5.0](release.md) · [预发布版 v0.4.0](pre040.md) | 各用同标签示例和附件。v0.5.0 可在网页里比较自己的规则 |
| 评审主仓 | [三分钟演示](../README.md#评委-3-分钟验收捷径) · [抽样与范围](../examples/range-demo/README.md) | 同一组策略的四个样本都不变，扩大到 256 个来源能确认 255 个裁决变化 |
| 复核 0.5.0 | [MoonBit 范围查询](m12.md#独立调用) · [用自己的规则](../web/README.md#比较自己的规则) · [UFW 证据](m25.md#复算-ufw-固定状态) | 原生查询与自定义范围来自第十三轮。`v0.4.1-pre` 的子包只接受查询文件，网页范围比较只提供内置示例 |

## 复现脚本

在 [v0.5.0 源码](https://github.com/Dieci-Faust/Moon-Fwcheck/archive/refs/tags/v0.5.0.zip)或当前主仓根目录按目标选一行。v0.3.0 源码不含 M25 检查器。Python 需 3.10+，可将 `python` 换成 `python3` 或 Windows 的 `py -3`。以下入口都不会修改防火墙。

### 只需 Python，离线运行

| 目标 | 命令 | 预期 |
|---|---|---|
| [三档证据](m25.md) | `python -IB scripts/replay_m25.py` | 另一组端口样例，96 包次，46 已判、50 未知 |
| [0.5.0 的固定状态](m25.md#复算-ufw-固定状态) | 同上，另核对六份 UFW 报告 | RELATED 只给 5 步仍未知，6 步确认收回两包。缺状态时整域未支持 |
| [单份报告](m25.md#从一份报告开始) | `python -IB scripts/check_m25.py examples/compare/eth-prefix.v4 examples/compare/exclusions.v4 examples/range-demo/ports-41.json examples/range-demo/reports/ports-41.json` | 41 步，新增放行 6、收回 2、未变 24、未知 0 |
| 检查器回归 | `python -IB scripts/test_m25.py` | 核对分区、用户链和错误证据的拒绝行为 |
| [历史内核记录](m10-pilot.md) | `python -IB benchmarks/m10/probe/verify_probe.py` | 两轮各 240 个查询。旧归档缺少部分退出码，会提示 `NOTE c4e0812`。本次复核看末尾 `PASS` 及退出 0，不发起新观测 |

独立检查器覆盖受限小域，包括首页 SSH、UDP、IPv6 子集和多层调用。局部报告需显式传 `--partition local`。IPv6 另加 `--family ipv6`。检查通过表示报告与输入相符，报告仍可为 `UNKNOWN`。紧凑报告超出该检查器的支持范围。v0.4.0 标签中的检查器不支持 UFW 固定状态。

### 需要 MoonBit 工具链

先按[环境说明](../agent.md#第一次运行)安装工具。Native 需要本机 C 工具链，JS 需要 Node.js。构建会写入 `_build/` 或临时目录。

| 目标 | 命令 | 预期与额外依赖 |
|---|---|---|
| [发布包消费](../scripts/check_package.py) | `python -B scripts/check_package.py --version 0.5.0 --range` | 从 Mooncakes 安装，核对注册表来源、随包示例和 Wasm、JS 查询。需 Node.js |
| [本地源码消费](../scripts/check_source.py) | `python -B scripts/check_source.py` | 依赖指向当前检出。与上一行均应得到 TCP 443、第 3 行 ACCEPT、TRACE001 |
| [本地打包演练](../scripts/check_candidate.py) | `python -B scripts/check_candidate.py`，加 `--output FILE` 保存到新文件 | 仓外空项目从解压的包运行根示例与 [SSH 查询](m12.md#独立调用)，Wasm、JS 均应得到 255、128、0。需 Node.js，未上传 |
| [0.5.0 的范围审核](m12.md#独立调用) | `moon test range` 逐格对照两种入口。`python -B scripts/check_range_api.py`，另加 `--target native` 复跑 Native | 独立模块读取 JSON 对照 CLI，两种分区均在 13 步要求复核、20 步确认收回 |
| [开发源码的四轴隔离试验](../benchmarks/m263/README.md) | `python -IB benchmarks/m263/run.py _build/m263-trial`，输出目录须不存在 | Wasm 对照生产与候选。候选第 136 步确认差异，192 步判完 4,096 个组合 |
| [开发源码的自适应分区试验](../benchmarks/m264/README.md) | `python -IB benchmarks/m264/run.py _build/m264-trial`，输出目录须不存在 | Wasm 核对三版和 8 组负载。另加 `--target both --rounds 12` 测 Native、Wasm 耗时与峰值 |
| [首页范围演示](../scripts/check_range_demo.py) | `python -B scripts/check_range_demo.py` | Native 和 Wasm 分别重算两种分区，SSH 样例应有 `lost` 255、`unknown` 0 |
| [从原文重建报告](../scripts/replay_m25.py) | `python -IB scripts/replay_m25.py --rebuild` | 另建 Native 和 Wasm 程序，核对报告原始字节及检查器拒绝样例 |
| [状态和预算](m19.md) | `python -B scripts/check_m12.py --target native --release` | 双端复核 UFW、IPv6、两种分区、报告限额和回放 |
| [网页审核](../web/README.md#比较自己的规则) | `python -B scripts/build_web.py` | 打开 `_build/web/index.html`，加 `#range` 试用 SSH。用 `python -B scripts/check_web.py` 对照 JS 与 Wasm，另需 Node.js。独立复算 12 个自定义用例，含预算中断 |
| [开发源码的公开评测演练](m10.md) | `python -IB benchmarks/m10/external/test_run.py` | 固定公开样例并复核历史计数。未使用新内核观测或外部留出集 |
| [四端回归](../.github/workflows/stable_check.yml) | `moon check --target all --deny-warn`，再执行 `moon test --target all` 及 `moon test --target all --release` | 库覆盖 Wasm、Wasm GC、JS 和 Native。文件 CLI 只跑 Wasm 和 Native |

**从 0.3.0 升级到 0.5.0。** 旧的 `Packet::new` 仍可用。因新增连接状态，完整解构原七个字段并启用 `--deny-warn` 时会失败。兼容两版可[直接读字段或部分解构](m19.md#兼容性)。范围子包支持[原始查询及强类型调用](m12.md#独立调用)。

**打包前核对文件。** 从审阅过的干净源码副本运行。打包工具也可能收入本地笔记和旧 ZIP。导出到仓外或 `_build/` 下已存在且支持硬链接的目录。脚本会执行包内代码，只使用可信来源。演练不验证注册表安装。

### 专项复现与历史证据

| 要查的证据 | 从哪里开始 |
|---|---|
| 判定与反例 | [双版比较](m8a.md) · [策略要求](m8b.md) · [入站首包](m8c.md) · [范围比较](m12.md) · [独立整数模型](m13.md) · [逐包断言如何检出总数不变的错误](VERIFICATION.md#范围变化演示复验) |
| 分区与输出 | [用户链](m14.md) · [排除条件](m15.md) · [UDP](m16.md) · [IPv6](m16-ipv6.md) · [入口](m18.md) · [同预算分区对照](../benchmarks/m164/selection.md) · [紧凑报告与展开](../benchmarks/compact/README.md) |
| 性能 | [词法计数](../benchmarks/m215/verification.md) · [完整命令](../benchmarks/m216/focus.md) · [进程内解析](../benchmarks/m216/short.md)。使用指定历史源码和全新输出目录，区分功能冒烟和正式计时 |
| 外部对照 | [成熟工具与限制](baseline.md) · [历史样本复验](m10.md#一次复现) · [留出状态](holdout.md) · [外部接入](integration.md) · [Ubuntu 实测范围](r7-linux.md)。历史取源需完整 Git 仓库。新增真实内核观测按[专机说明](../scripts/linux_lab/README.md)单独安排 |
| 回归与发布 | [完整 CI 命令](../.github/workflows/stable_check.yml) · [验证与审计总览](VERIFICATION.md) · [浏览器与移动布局](../web/README.md#验证) · [附件校验](release.md) · [CI 失败记录](ci-failures.md) |

[当前路线](../ROADMAP.md) · [开发交接](../agent.md) · [开发日志](development-log.md) · [配套仓](ecosystem.md) · [旧路线与手算](history/roadmap.md) · [历史专项检查](history/handoffs.md#按改动选检查)
