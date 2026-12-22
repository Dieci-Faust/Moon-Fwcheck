# Moon-Fwcheck 开发交接

> **MoonBit 月赛提交要求（项目维护者指定）**
>
> 每次最终提交必须全绿。推送后核对远端 `main` 的提交 SHA，确认[该提交的 Actions 运行](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain)中 Windows、macOS、Linux 三项检查和 Pages 部署全部为 `success`。交付时附上 SHA 和运行链接。仅改文档也要复核新提交。
>
> 若有任务排队、运行中、失败、取消或跳过，先等结果或排查原因。修复后按新的 SHA 重新验收。把失败原因、修复提交和验证结果记入 [CI 失败日志](docs/ci-failures.md)。已删除的运行只保留编号，移除失效链接。

## 2026-12-22 · M7 修复与复测完成，待提交验收

本节更新下方旧交接中的待办。两家厂商的评审范围与独立性限制、修复前后的 CLI 差异和三版本计时见 [M7 记录](benchmarks/m7/review.md#跨厂商复核与修复)。

- `7ad8c75` 将 `-i +` 和 `-o +` 作为空前缀处理，取反恒假。离线核对了 legacy 与 Linux 源码和双栈 nft 翻译，未加载真实内核规则。具体接口条件仍参与子链缓存匹配。
- `9036638` 补齐十个协议名称和 IPv6 点分尾部。`399d389` 在同一入口和通道内合并来源覆盖范围，只有加入未知端口证据才达到阈值时仅报通用 `FW008`。
- `7a70cea` 归档了 JS 与 Native 的逐轮数据。以 `399d389` 为被测实现，相对发布版没有足够证据调整选轴。混合回退会重复扫描未切换的链，后续可评估只重算切换链的计数。复跑见[基准说明](benchmarks/m7/README.md#三版本退化复测)。
- [本地验证](benchmarks/m7/review.md#本轮本地回归)通过四目标调试和发布版、双基线各 1,528 份报告、2,950 组预算、136 项变异及离线工作台。公开接口未变。远端三平台及 Pages 以文首要求核验，未经授权不推送、不关单、不发布。
- `0c0fcad` 补了 [M8a 验收设计](docs/m8a.md)和 `python3 scripts/check_m8a.py --release`。M7 验收后再接入批量对比，每版只解析一次，保留双侧未裁决原因、表选择和导航。

以下各节保留当时的判断和历史基线。

## 2026-12-22 交接 · 合并重复判断

本轮以 [`d0dab53`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51062740082) 为重构前的全绿基线。当前提交的运行按文首要求单独核验。

- [匹配逻辑](flow_match.mbt)统一处理入口接口、地址和端口求交。`ACCEPT`、`JUMP` 和 `GOTO` 共用条件，源地址的资格判断仍由调用方负责。改动时跑 [分区与独立区间回归](flow_wbtest.mbt) 和 [跨入口缓存回归](flow_entry_audit_wbtest.mbt)。
- [链尾返回](flow_state.mbt)和[子链放行](flow_accept.mbt)按确定、可能的顺序处理。保留证据合并顺序，尤其是同一行有多个来源或解释被截断时。
- CLI 和工作台共用[输入校验](internal/terminal/input.mbt)。只有 [internal/terminal 的生成接口](internal/terminal/pkg.generated.mbti) 新增了内部校验函数和错误类型。根包和两个命令入口的接口与发布版一致。[工作台](web/app.js)按当前请求恢复控件，忽略已取消任务的迟到结果。

### 本轮本地验收（Windows）

- 调试和发布版均为 Wasm 274、Wasm GC 260、JS 267 项通过，默认覆盖率 4251/4496。Native 由三平台 CI 验收。
- 定向变异 70/70、56/56、工作台 10/10，零幸存、零错误。发布版对照 205/205 通过。离线 Chromium、项目子路径、源码调用方、工作台与 Wasm 的 28 份报告均通过。
- Wasm 扩展对照与 `d0dab53`、`d73a0ac`、`a91052c` 各 1,528 份报告逐字节一致。`check_flow.py` 默认的 246 份策略、2,950 组预算通过。另用临时探针补充 144 份双栈、接口通配、否定网段和跳转组合，合计 390 份策略、4,678 组预算与 `d0dab53` 的诊断和计数完全一致。补充用例未加入常规 CI。

### 下一步

1. 继续 M7 [#7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7) 的跨厂商模型独立复核和 Native 耗时表。复核时区分发布版、修复前基线和本轮新增用例，保留原始测量。
2. 修改工作台时保留同名表的选中序号。重复表保持未裁决，页面和两种导出都应定位到选中表。修改跨链逻辑时分别复核入口相关的子链缓存和可跨入口复用的缓存。

## 上轮审计修复记录（`d0dab53`）

**[原审计的八项发现](docs/audit-86319e1.md)及复核发现的同名表追踪问题均已修复。** `86319e1` 是[修复前的全绿基线](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/50805000358)。交接时用 `git rev-parse HEAD` 获取当前 SHA，在顶部的 Actions 列表按 SHA 核对，避免引用旧结果。

### 上轮提交前复核（Windows）

- MoonBit `0.1.20261126`、Python 3.12.14、Node.js 26.13.0。`moon check --target all --deny-warn` 通过。调试和发布版均为 Wasm 272、Wasm GC 258、JS 265 项通过，默认覆盖率 4296/4572。此机缺少 MSVC，Native 由三平台 CI 验收。
- [桥接回归](cmd/web/bridge_wbtest.mbt)覆盖按名称兼容、索引越界、名称不符和静态报告顺序。[离线浏览器](scripts/test_web.cjs)验证第 6 行表缺少 COMMIT、第 8 行表存在解析错误，页面、JSON 和 SARIF 定位一致。补测 Worker 构造失败、空回包、真实 Worker 重试，以及导出失败与追踪失败相互独立。
- [跨链探针](benchmarks/m7/check_flow.py)的 246 份策略和 2,950 组预算与 `86319e1` 完整一致。JS 桥与 Wasm 的 28 份报告、图布局 7 项、源码调用方、示例、52 条参考追踪、108 条长链追踪和边界检查通过。
- 现行变异共 136/136 检出（70 + 56 + 10），零幸存、零错误。历史模式复现 194 项原测试、32 检出、38 幸存、0 错误。发布版对照 205/205 通过。
- 扩展对照与 `d73a0ac`、`a91052c` 各 1,528 份报告逐字节一致，结论限于这些样本。

### 首轮验收（Linux，补充同名表追踪前）

环境为 Linux x86_64、MoonBit `0.1.20261207`、Python 3.10.12、Node.js 22.24.0、Playwright 1.62.1。这个 MoonBit 版本对基线没有格式或接口改动。

- **测试**　`moon check --target all --deny-warn` 通过。调试和发布版均为 Wasm 270、Wasm GC 258、JS 263、Native 265 项。默认覆盖率 4284/4563。`.mbti` 与 `a91052c` 一致。
- **变异**　MoonBit 70/70 和 56/56，工作台 10/10，均无幸存或错误。`--release-control` 205/205。`--original` 为 32 检出、38 幸存、0 错误。
- **对照**　扩展报告与 `d73a0ac`、`a91052c` 各 1,528 份一致。`check_flow.py` 的 246 份策略、2,950 组预算与 `86319e1` 一致。
- **示例和工作台**　Wasm、Native 的示例、52 条参考追踪和 108 条长链追踪通过，边界检查与源码调用方通过。JS 桥与 Wasm 的 28 份报告一致，图布局 7 项和 Chromium 全部场景通过。
- **P0 复现**　含垂直制表和换页的规则文件让 `86319e1` 的 Native CLI 在 1.5 GB 内存上限下崩溃，修复后正常输出报告。

### 上轮新增

- [词法与拓扑回归](lexer_topology_audit_wbtest.mbt) 8 项。换回 `86319e1` 的拓扑代码有 4 项失败，换回旧词法器会耗尽内存。
- [check_web_mutations.py](benchmarks/m7/check_web_mutations.py) 先跑未变异对照，每项变异只认指定小节里的指定断言。缺依赖、启动失败、其他断言和超时均计为错误。判定负例在 [test_web_mutations.py](benchmarks/m7/test_web_mutations.py)。

## 任务进展

- M6.5 [#9](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/9) 及 #10–#13 已完成拆分与[历史兼容性验收](docs/adr-001-architecture-split.md)。工作台 [#14](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/14) 的 FW008 分组已实现。双网桥第 14、17 行可分别定位，原始报告仍保留两条证据。
- M7 [#7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7) 已有 JS 退化基准、Wasm CLI 计时、五项遗留问题修复和两轮加固。跨厂商模型独立复核、Native 耗时表仍待补充。此次审计不计作跨厂商复核。
- 核对时 GitHub 开放事项为 #7、#9–#14，未见开放 PR。实现状态与关单分开记录，保持 Issue 开放。先读 [AGENTS.md](AGENTS.md)，再看 [README](README.md)、[路线图](ROADMAP.md) 和 `git log --oneline 960dd5d..HEAD`。

## 对照和复核提交

| 版本 | 用在哪里 |
|---|---|
| `d73a0ac` | M7 优化前的对照。[preflight.py](benchmarks/m7/preflight.py) 和 [check_equivalence.py](benchmarks/m7/check_equivalence.py) 共用这个默认值 |
| `a91052c` | `v0.1.0` 标签所指提交，已含索引优化与工作台修复。M6.5 检查重构是否改变了这个版本的公开行为 |
| `d9ff87f` | M6.5 开始前的 `main`，[当时的三平台检查及部署通过](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/50633546784)。相比发布版，补了验收脚本、部署与文档，`.mbt`、`.mbti` 没有变化 |
| `2109fbe` | M6.5 拆分后的原测试基线。历史复现需要这个提交的源码和测试，以及下一行的清单 |
| `3809f26` | 历史变异清单。在当前检出运行 `python3 benchmarks/m7/check_mutations.py --original`。确认 194 项测试、32 检出、38 幸存、0 错误，仅退出码 1 不足以证明复现 |
| `755f6fd`、`31724a9`、`3c48934` | 工作台分组、[退化基准](benchmarks/m7/degradation.py)以及扩展变异测试 |
| `7d79462`、`d2262b1`、`86319e1` | [五项遗留问题修复](flow_bugfix_wbtest.mbt)、[第一轮](round1_redteam_wbtest.mbt)及[第二轮](round2_redteam_wbtest.mbt)加固。跨链诊断和计数已出现经审查的差异，详见 [M7 记录](benchmarks/m7/review.md) |

M6.1 已完成。[发布附件](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0)、[在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/)和 [Mooncakes 模块](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck)已验收。保留已有标签和附件，重构期间无需重新发包。

## 第一次运行

从仓库根目录执行。需要 MoonBit、Git、Python 3.10+，JS 探针还用到 Node.js。下文用 `python3` 表示本机可用的解释器，Windows 先确认它能打印版本号。若只有 `py` 启动器且 `py -3 --version` 失败，改用实际安装的 Python 可执行文件。历史对照需要相应的提交对象，浅克隆缺对象时先补齐对应历史。

```sh
git status --short --branch
git log -1 --oneline
git rev-parse --verify 'v0.1.0^{commit}'
git rev-parse --verify 'd73a0ac^{commit}'
moon version --all
moon check --target all --deny-warn
moon test
python3 benchmarks/m7/test_mutations.py
python3 benchmarks/m7/test_web_mutations.py
python3 benchmarks/m7/check_mutations.py
python3 benchmarks/m7/check_mutations.py --release-control
python3 benchmarks/m7/check_extra_mutations.py
python3 scripts/check_examples.py --release
python3 scripts/check_source.py
python3 benchmarks/m7/test_equivalence.py
python3 benchmarks/m7/check_equivalence.py
python3 benchmarks/m7/check_equivalence.py --baseline v0.1.0
python3 benchmarks/m7/check_flow.py
python3 benchmarks/m7/preflight.py --current --build-only
```

## 86319e1 历史验收结果（修复前）

- **变异测试**　根包 Wasm 244 项。现行清单检出 70/70 和 56/56，均无编译错误或超时。工作台正常对照通过，另跑 10 个 JS 变异，逐条确认均出现断言失败。`--release-control` 只将最初 27 项补测放到发布版上，205/205 通过。
- **报告和退出码**　CI 的两条默认 Wasm 对照各 142 份，另在本地加 `--extended` 后各 1,528 份一致。负例 `test_equivalence.py` 应打印预期的 `changed-driver` 差异并以 `OK` 结束。
- **库调用和接口**　CI [源码调用方](scripts/check_source.py)核对实际依赖路径并执行 README 示例，得到 SARIF 2.1.0 的 `TRACE001`，TCP 443 在 `filter/INPUT` 第 3 行 `ACCEPT`。所有 `.mbti` 与 `a91052c` 一致。
- **跨链**　[JS 对照](benchmarks/m7/check_flow.py)覆盖 246 份策略、2,950 组预算。默认模式通过，计数为 `staleDefaultDropped=116`、`staleReasonDropped=20`、`earlierRelatedLine=53`、`addedReasons=229`、`extraExpansion=1`。`--strict` 实测在预算 185 首次报差，关联行从 10 变为 9。不要将默认通过解读为逐字节相同。
- **测试环境**　Linux CI 调试和发布版均为 Wasm 256、Wasm GC 244、JS 249、Native 251 项通过。Windows 本地复跑默认与三个非 Native 发布目标，默认覆盖率 4236/4521，工具链为 MoonBit `0.1.20261126`、Python `3.12.14`、Node.js `26.13.0`。
- **示例和浏览器**　Wasm、Native 分别通过 12 条 A/B/C 追踪、52 条参考追踪和 108 条长链追踪。JS 桥与 Wasm 的 28 份报告一致。图布局 7 项、Chromium 离线 10 个场景及本机项目子路径通过。

## 从哪里继续查代码

| 任务 | 先看哪里 | 回归时盯住什么 |
|---|---|---|
| [#10 基线](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/10) | [架构决策](docs/adr-001-architecture-split.md)、[报告对照](benchmarks/m7/check_equivalence.py)、[负例](benchmarks/m7/test_equivalence.py) | `--baseline v0.1.0` 选发布版，`--extended` 只扩大用例集。探针在独立临时副本构建，索引和预算保持私有 |
| [#11 索引](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/11) | [选轴](candidate_axes.mbt)、[写入](candidate_index.mbt)、[查询](candidate_query.mbt)、[最终判断](rule_conflicts.mbt)、[回归](rule_conflicts_wbtest.mbt) | 第 4 行头插后先命中，第 5 行的 `FW001` 关联第 4 行。70 列用例中第 4,096 对为 132/39，首个省略对为 132/40 |
| [#12 跨链](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/12) | [规则匹配](flow_match.mbt)、[共享预算](flow_budget.mbt)、[状态](flow_state.mbt)、[单步](flow_step.mbt)、[子链返回](flow_calls.mbt)、[放行证据](flow_accept.mbt)、[入口审计](entry_audit.mbt)、[回归](flow_wbtest.mbt) | 子链返回必须保留接口条件、来源和原因。只有兜底的 `FW008` 打印候选计数，切换过索引且需要此提示时才用旧轴重算 |
| [#13 解析器](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/13) | [策略数据](policy.mbt)、[表和恢复](parser.mbt)、[规则草稿](parser_rule.mbt)、[选项](parser_options.mbt)、[匹配](parser_match.mbt)、[扩展与动作](parser_extensions.mbt)、[回归](parser_test.mbt) | 首个错误保留原始行列，坏行不写入链。后续合法规则保留，出错表返回 `IncompletePolicy`，其他表可追踪 |
| [#14 工作台](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/14) | [results.js](web/results.js) 的 `groupFindings` / `renderFindings`、[app.js](web/app.js)、[style.css](web/style.css) 与 [浏览器测试](scripts/test_web.cjs) | 已完成。用 `d.code === "FW008"`、表名唯一、非不完整表、同表同链同 `cidr` 同服务集合和 `gated by unmodeled condition(s)` 控制折叠。[双网桥第 14、17 行](examples/docker-bridges.v4#L14-L17)各能定位，原始计数、复制和下载内容不变 |

[审计记录](docs/audit-86319e1.md)包含复现结果和验收条件。后续修改若改变报告，分别检查 CLI 样本和预算探针，记录具体策略、预算及字段差异。

## 按改动选检查

| 范围 | 从仓库根目录执行 |
|---|---|
| 分析与追踪 | `python3 scripts/crosscheck.py`，再用 `--target native --release` 复跑 |
| 索引和长链 | `python3 benchmarks/m7/check_dense.py`，再加 `--target native` 复跑。需要比较性能时运行 `python3 benchmarks/m7/preflight.py --current` |
| 解析与历史边界 | `python3 benchmarks/m7/check_boundaries.py` 和 `python3 benchmarks/m7/check_equivalence.py --extended`，再加 `--baseline v0.1.0` 复跑报告对照 |
| 工作台 | 依次执行 `python3 scripts/build_web.py`、`node --test web/graph.test.cjs`、`python3 scripts/check_web.py`、`node scripts/test_web.cjs`。按[验证说明](web/README.md#验证)配置 Playwright 和 Chrome，再跑 `python3 benchmarks/m7/test_web_mutations.py` 和 `python3 benchmarks/m7/check_web_mutations.py`。改动 `test_web.cjs` 的分组断言时同步更新变异清单里的见证 |

跨目标测试需要 Node.js 和本机 C 工具链。改动完成后按 [AGENTS.md](AGENTS.md) 收尾，查看所有生成接口的差异。`git diff --check` 只检查格式，仍要看实际变更。

```sh
moon check --target all --deny-warn
moon test
moon test --target all --release
moon test --enable-coverage
moon coverage analyze -- -f full_summary
moon info
moon fmt
git diff --exit-code a91052c -- pkg.generated.mbti 'cmd/*/pkg.generated.mbti'
git diff -- internal/terminal/pkg.generated.mbti
git diff --check
git status --short
```

[现有 CI](.github/workflows/stable_check.yml) 在 PR、推送到 `main` 或手动触发时运行。普通功能分支单独推送不会触发。Linux 已配置双基线、负例、根包接口、源码调用方、预算对照、JS 探针、浏览器验收和两套变异判定单测。实际变异注入、覆盖率、扩展对照、`check_boundaries.py` 和完整基准测量仍需另跑。只有 `main` 的非 PR 检查全部通过后才会[部署工作台](.github/workflows/pages.yml)。

## 留给下一位的记录

每步保留可独立回退的改动，写清触发场景、对照提交、实际跑过的检查和未验证项。原始大日志放在 `_build/`。**测覆盖率时，把不同版本的源码副本放到仓库外**，否则嵌套的 `.trace.source` 可能导致 `conflicting trace metadata`。按用户要求保持 Issue 开放，提交可写 `Refs #12`。推送、关单和发布分别按当次授权执行。
