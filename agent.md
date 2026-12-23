# Moon-Fwcheck 开发交接

## 开发原则 · 以 MoonBit 为核心

**维护者明确要求以 MoonBit 作为项目的核心开发语言。** 规则解析、匹配、分析、追踪、策略验证、报告语义和关键回归测试优先使用 MoonBit。命令行和工作台共用同一套核心逻辑。Python 保留独立对照、基准和构建职责，JavaScript 负责浏览器交互及其测试。

新增功能优先完善可独立验证的 MoonBit 核心，再按实际需要扩展界面与外围工具。语言占比仅作开发方向参考，保留有效测试和独立验证，不通过修改统计配置或堆砌代码提高占比。

## 每位接手者都要亲自写交接和开发日志

**除非用户明确说明本次只读，每位接手任务的人或 AI 都要在交付前亲自更新本文件，并在[开发日志](docs/development-log.md)中写下自己这一轮的记录。** 只改文档、测试或 CI 也一样。只读任务保持仓库不变，直接在对话中报告结论。

接手时先看本页的[接手状态](#接手状态)和最新一条开发日志，再核对工作区和提交。收尾时分别处理两处记录。

- **`agent.md` 写给下一位。** 更新当前状态、验证依据、未解决项和下一步。已完成事项移出待办，保留仍适用的约定与前人的有效结论。
- **开发日志写本轮经过。** 在顶部新增一条，写明日期、接手者、任务、关键改动及理由、实际验证结果、未验证范围和后续工作。有提交或运行链接时附上。保留旧条目，不把前人的验证写成本轮实测，也不留给下一位代写。

若因阻塞需要交接，照实记录进度与阻塞原因。写交接和日志不代表已获推送、关单或发布授权。

## 月赛提交验收

> **MoonBit 月赛提交要求（项目维护者指定）**
>
> 每次最终提交必须全绿。推送后核对远端 `main` 的提交 SHA，确认[该提交的 Actions 运行](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain)中 Windows、macOS、Linux 三项检查和 Pages 部署全部为 `success`。交付时附上 SHA 和运行链接。仅改文档也要复核新提交。
>
> 若有任务排队、运行中、失败、取消或跳过，先等结果或排查原因。修复后按新的 SHA 重新验收。把失败原因、修复提交和验证结果记入 [CI 失败日志](docs/ci-failures.md)。已删除的运行只保留编号，移除失效链接。

## 接手状态

**M8a.1 是 M8b 开发前的稳定基线，使用带注释的 Git 标签 `m8a.1-stable` 固定。** 包含双版比较、回放与首轮审查修复，未引入 M8b 实现。标签在同一提交的三平台检查及 Pages 全部成功后创建，标签注释记录验收 SHA 和运行链接。保留该标签，后续修复另建版本。下载附件和 Mooncakes 包仍为 `v0.1.0`。

**M8b 已建立[跟踪 Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15)，四个实现阶段均未验收。** [路线图进度表](ROADMAP.md#m8b-开发进度)与 Issue 清单对应。下一步做 M8b.1，先在 MoonBit 内用现有追踪结果区分符合、违反和未裁决。四包样例与 16 个地址端口组合已用现有命令复核，尚无自动验证命令。

接手时先读 [AGENTS.md](AGENTS.md)、[README](README.md) 和[最新开发日志](docs/development-log.md)。用以下命令核对基线。需要复现或恢复时，可用最后一条命令在独立工作树中检出已验收版本，保留当前目录中的开发进度。

```sh
git fetch origin tag m8a.1-stable
git rev-parse --verify 'm8a.1-stable^{commit}'
git show --no-patch m8a.1-stable
git worktree add --detach ../Moon-Fwcheck-m8a1 m8a.1-stable
```

| 用途 | 固定版本与证据 |
|---|---|
| M8b 开发前的恢复点 | [M8a.1 稳定标签](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/m8a.1-stable)指向 `e2381b9be8bb52c74738c6bdb2b8ec1825eda749`。[该提交的三平台检查及 Pages 部署](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51230903731)均成功。见[比较与验收说明](docs/m8a.md) |
| 增量修复与 M8a 方案 | `1ec35391cd29c556bc2f1fcd0c9ae3a84bce02fd` 的 [Windows、macOS、Linux 和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51215698802) 均为 `success`。新增的两个 Linux 验收步骤均通过。后续提交另按上方清单核验 |
| 增量审查 | [`c09b818` 的检查和部署](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51113829659)在本轮修复之前。工作台恢复、Native 比较器和 CI 变更的复现见[修复记录](docs/audit-c09b818.md) |
| M7 修复与基准归档的交付提交 | `38538ef122fbe85147f19aea68c6045bd8268401` 的 [Windows、macOS、Linux 和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51109650997) 全部为 `success`。[在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/) 已核对 10 个新增协议选项 |
| 三版本复测 | [原始数据与结论](benchmarks/m7/review.md#三版本复测)比较优化前 `d73a0ac`、发布版 `a91052c`、修复后 `399d389`。`7a70cea` 归档数据，后续文档提交未改分析器 |
| 跨厂商评审 | Opus 和 Neon 评审的是 `4fc09b0`。[反馈、验证依据和行为差异](benchmarks/m7/review.md#跨厂商复核与修复)已归档 |
| 下载版与库 | [v0.1.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0) 的附件和 [Mooncakes 0.1.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck) 保持原版。本轮没有重新发包 |

[M6.5 拆分与验证](docs/adr-001-architecture-split.md)、工作台 [#14](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/14) 分组和 [M7 #7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7) 已完成，对应的历史 Issue 均已关闭。

- **M8a 比较核心**　[双侧追踪](internal/compare/compare.mbt)按零基序号记录首次不同。序号等于某侧步骤数时，取该侧停止位置，缺少位置时只展示原因。[回归](internal/compare/compare_wbtest.mbt)覆盖未裁决优先和未知原因。未建模的参数值可能不在追踪中，`firstDifference: null` 不能证明两版规则等价。

- **M8a 命令行**　[`compare LEFT RIGHT PACKETS`](cmd/main/args.mbt) 默认输出 JSON，可选 SARIF。两侧表序号分别从零开始。退出码按解析错误、未裁决、静态阈值的顺序判定，单纯改变裁决返回 0。[命令行测试](cmd/main/compare_wbtest.mbt)含标准输入、来源、选表和退出码。

- **M8a 双侧回放**　[工作台](web/compare.js)首次打开「双版对比」会回放 A → C。选第 4 包，点右侧「首次不同」和「最终裁决」应分别定位第 6、8 行。[浏览器验收](scripts/test_web.cjs)已通过，复测时保留两侧不同表序号、渲染失败后原报告可导出和窄屏长路径定位。

- **M8a.1 双版验收**　[验收脚本](scripts/check_m8a.py)对两侧分别运行 `analyze`，即便显式选表也要保留完整文件的诊断和顺序。11 组样例包含先停止侧在左、在右两种情况，首次差异分别验证第 3 行停止和第 5 行继续执行。[JS 对照](scripts/check_web.py)沿用同一检查。

- **M8a.1 工作台**　[双侧回放](web/compare.js)首步与停止位置共用同一个进度，点击「首次不同」要同时核对两侧高亮。双版报告使用紧凑 JSON。[浏览器回归](scripts/test_web.cjs)覆盖带 BOM 的查询、协议别名、异常回包和表控件渲染失败后的恢复。

- **M8a.1 命令行**　[路径转换](cmd/main/main.mbt)按主机分隔符处理文件名。POSIX 的反斜线编码为 `%5C`，Windows 扩展长度路径保留盘符和 UNC 主机名。双版报告的 16 MiB 限额包含末尾换行。[路径测试](cmd/main/main_wbtest.mbt)和[字节边界测试](cmd/main/compare_wbtest.mbt)可用 `moon test cmd/main` 复核。

## 第一次运行

从仓库根目录执行。需要 MoonBit、Git、Python 3.10+，JS 探针还用到 Node.js。下文用 `python3` 表示本机可用的解释器，Windows 先确认它能打印版本号。若只有 `py` 启动器且 `py -3 --version` 失败，改用实际安装的 Python 可执行文件。历史对照需要相应的提交对象，浅克隆缺对象时先补齐对应历史。

```sh
git status --short --branch
git rev-parse HEAD
git log -1 --oneline
git rev-parse --verify 'v0.1.0^{commit}'
git rev-parse --verify 'd73a0ac^{commit}'
moon version --all
moon check --target all --deny-warn
moon test
```

比较基线之后的改动时，先看 `git log --oneline m8a.1-stable..HEAD`，再检查未提交的文件。执行 `python3 scripts/check_m8a.py --release` 核对单包参考结果和批量命令。

## M8a.1 验收与下一步

用 [M8a 样例](docs/m8a.md#第一组验收)从源码复跑。管理网 SSH 的首次差异在第 6 行，右侧最终命中第 8 行。若第 6 行只改了行号或仍匹配所测 HTTPS 包，路径应相同。Docker 连接状态未知仍未裁决，不得默认成 `NEW`。

```sh
moon run cmd/main -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json
python3 scripts/check_m8a.py --target native --release
python3 scripts/build_web.py
python3 scripts/check_web.py
```

- M8a.1 固定前的本地调试和发布版各通过 Wasm 305、Wasm GC 281、JS 292、Native 294 项。Windows 上测试前三个后端及离线 Chrome，Native 在 WSL Ubuntu 24.04 使用 MoonBit 与 Zig CC。覆盖率在仓库外的独立源码副本测得 4695/4957。三平台和部署结果见上方稳定标签记录。
- [双侧对照](scripts/check_m8a.py)含 11 组输入。Native 和 JS 各有 22 份报告与 Wasm 一致，保留 URI 和表序号。单版桥接 34 份报告通过。原有 136 项变异和本次另外注入的 4 项双版错误均检出。根包及两命令入口接口不变，新包见 [internal/compare](internal/compare/pkg.generated.mbti)。
- [查询校验](internal/compare/input.mbt)依赖 `preserve_number_repr=true` 检查原始十进制数字。工作台支持原始查询文本开头的一个 BOM。[双版来源](cmd/web/compare.mbt)要求已编码的 ASCII URI 引用，错误转义在追踪前拒绝。
- [报告组装](internal/compare/report.mbt)分段写入，校验完整输出大小后才交付。复用单版紧凑报告的数组边界，调整 [report.mbt](report.mbt) 时复查[转义、步骤顺序与大小边界](internal/compare/report_wbtest.mbt)。仍需在内存中保留整批追踪及最终字符串。满步数 SARIF 的 Windows 进程峰值工作集中位数为 Wasm CLI 97.6 MiB、Node 运行 JS 桥 148.4 MiB，输入与对照方法见[本轮日志](docs/development-log.md)。
- **后续建议**　从包含本轮规划的检出单独开 M8b 开发分支，保留 `m8a.1-stable` 作为行为对照。按[第一轮验收](ROADMAP.md#第一轮验收)核对三版规则，保留 `compare` 的查询格式和退出码。当前只做离线模拟，未测试真实内核。后续推送按当次授权执行，按新 SHA 检查三平台和 Pages。

## M7 本轮结论

| 已处理 | 下次改动时保留的行为 |
|---|---|
| `7ad8c75` 接口通配 | `-i +` 和 `-o +` 匹配空前缀，取反恒假。具体接口约束参与缓存匹配。覆盖[跨入口复用](flow_entry_audit_wbtest.mbt)和[自定义链](trace_entry_test.mbt) |
| `9036638` 输入兼容 | [十种协议名称](match_space_test.mbt)与数字等价。仅 TCP/UDP 建模端口。未支持的扩展仍可能未裁决。[点分 IPv4 尾部](ipv6_test.mbt)仍属于 IPv6 |
| `399d389` 混合端口证据 | 同一入口和通道内，已知和未知端口的来源各自不足半空间，合并去重才达到阈值时，只给通用 `FW008`。[回归](entry_scope_wbtest.mbt)检查证据行与服务名 |
| 性能复测 | 保留当前选轴策略。混合链预算回退会重扫未切换的链。若单独优化，核对旧计数、预算和诊断顺序。复测时区分输入行数、遮蔽索引实际写入数和端口段引用数 |

[本地回归](benchmarks/m7/review.md#本轮本地回归)的调试和发布版均通过 Wasm 285、Wasm GC 271、JS 278、Native 278 项。两条历史对照各 1,528 份报告一致，跨链对照 246 份策略、2,950 组预算通过，变异检出 136/136，工作台与 Wasm 对照 34 份报告。新增行为差异由[边界检查](benchmarks/m7/check_boundaries.py)单独验证。一致性结论仅覆盖已测样本。

复现 [JS 和 Native 计时](benchmarks/m7/README.md#三版本退化复测)时固定被测提交。测新版本再把参数改为相应 SHA，保留历史数据。

```sh
python3 benchmarks/m7/degradation.py --review --current-ref 399d389
python3 benchmarks/m7/native.py --current-ref 399d389
```

**证据边界**　接口通配已核对 legacy 与 Linux 源码和双栈 nft 离线翻译。未向真实内核加载规则。维护者提供的 `Moon-Fwcheck-独立评审报告-最终版.md`（Opus）和 `moon-fwcheck-acceptance-review-gemini-neon-r2.md`（Neon）未入库。Opus 可能参与过早期修复，两方都看过部分历史结论。缺少 Opus 工具包和 Neon 逐轮数据，未独立复跑原 50 套样例或复现原报告比值。CLI 前导零约定、工作台按文案折叠和进一步拆分分析器可单独评估。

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
| 双版本对比样例 | `python3 scripts/check_m8a.py --release`，再用 `--target native --release` 复跑。`python3 scripts/check_examples.py --release` 另查 A/B/C 的单次报告和诊断 |
| 分析与追踪 | `python3 scripts/crosscheck.py`，再用 `--target native --release` 复跑 |
| 索引和长链 | `python3 benchmarks/m7/check_dense.py`，再加 `--target native` 复跑。需要比较性能时运行 `python3 benchmarks/m7/preflight.py --current` |
| 解析与历史边界 | `python3 benchmarks/m7/check_boundaries.py` 和 `python3 benchmarks/m7/check_equivalence.py --extended`，再加 `--baseline v0.1.0` 复跑报告对照 |
| 工作台 | 依次执行 `python3 scripts/build_web.py`、`node --test web/graph.test.cjs`、`python3 scripts/check_web.py`、`node scripts/test_web.cjs`。按[验证说明](web/README.md#验证)配置 Playwright 和 Chrome，再跑 `python3 benchmarks/m7/test_web_mutations.py` 和 `python3 benchmarks/m7/check_web_mutations.py`。改动 `test_web.cjs` 的分组断言时同步更新变异清单里的见证 |

改动涉及历史等价性、桥接或变异测试时，按需补跑以下命令。`test_equivalence.py` 的负例会打印 `changed-driver` 差异，最终应显示 `OK`。

```sh
python3 scripts/check_source.py
python3 benchmarks/m7/test_equivalence.py
python3 benchmarks/m7/test_measurements.py
python3 benchmarks/m7/check_measurements.py
python3 benchmarks/m7/check_flow.py
python3 benchmarks/m7/preflight.py --current --build-only
python3 benchmarks/m7/test_mutations.py
python3 benchmarks/m7/check_mutations.py
python3 benchmarks/m7/check_mutations.py --release-control
python3 benchmarks/m7/check_extra_mutations.py
```

跨目标测试需要 Node.js 和本机 C 工具链。改动完成后按 [AGENTS.md](AGENTS.md) 收尾，查看所有生成接口的差异。`git diff --check` 只检查格式，仍要看实际变更。

```sh
moon check --target all --deny-warn
moon test
moon test --target all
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

[当前 CI 配置](.github/workflows/stable_check.yml) 在 PR、推送到 `main` 或手动触发时运行。普通功能分支单独推送不会触发。Linux 已配置双基线、负例、根包接口、源码调用方、预算对照、JS 探针、浏览器验收和两套变异判定单测。Linux 还会执行 `check_boundaries.py`、Wasm 和 Native 两次 `check_m8a.py`、`test_measurements.py` 和 `check_measurements.py`。最后两项只运行比较器测试和[归档核验](benchmarks/m7/README.md#核验归档与新测量)。实际变异注入、覆盖率、扩展报告对照和完整基准计时仍需另跑。只有 `main` 的非 PR 检查全部通过后才会[部署工作台](.github/workflows/pages.yml)。

## 提交与复测注意事项

每步保留可独立回退的改动，写清触发场景、对照提交、实际跑过的检查和未验证项。原始大日志放在 `_build/`。**测覆盖率时，把不同版本的源码副本放到仓库外**，否则嵌套的 `.trace.source` 可能导致 `conflicting trace metadata`。若旧构建目录不可读，可在仓库外的干净副本测同一 SHA，避免改动原目录权限。M8b 跟踪 Issue 保持开放，提交可写 `Refs #15`。推送、关单和发布分别按当次授权执行。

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

## 历史验收记录

<details>
<summary>展开查看重构与审计时的测试规模、环境和已知差异</summary>

### 重构记录 · 合并重复判断（`4fc09b0`）

重构前的全绿基线为 [`d0dab53`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51062740082)。以下是当时的实现和验收记录。

- [匹配逻辑](flow_match.mbt)统一处理入口接口、地址和端口求交。`ACCEPT`、`JUMP` 和 `GOTO` 共用条件，源地址的资格判断仍由调用方负责。改动时跑 [分区与独立区间回归](flow_wbtest.mbt) 和 [跨入口缓存回归](flow_entry_audit_wbtest.mbt)。
- [链尾返回](flow_state.mbt)和[子链放行](flow_accept.mbt)按确定、可能的顺序处理。保留证据合并顺序，尤其是同一行有多个来源或解释被截断时。
- CLI 和工作台共用[输入校验](internal/terminal/input.mbt)。只有 [internal/terminal 的生成接口](internal/terminal/pkg.generated.mbti) 新增了内部校验函数和错误类型。根包和两个命令入口的接口与发布版一致。[工作台](web/app.js)按当前请求恢复控件，忽略已取消任务的迟到结果。

### 重构时的本地验收（Windows）

- 调试和发布版均为 Wasm 274、Wasm GC 260、JS 267 项通过，默认覆盖率 4251/4496。Native 由三平台 CI 验收。
- 定向变异 70/70、56/56、工作台 10/10，零幸存、零错误。发布版对照 205/205 通过。离线 Chromium、项目子路径、源码调用方、工作台与 Wasm 的 28 份报告均通过。
- Wasm 扩展对照与 `d0dab53`、`d73a0ac`、`a91052c` 各 1,528 份报告逐字节一致。`check_flow.py` 默认的 246 份策略、2,950 组预算通过。另用临时探针补充 144 份双栈、接口通配、否定网段和跳转组合，合计 390 份策略、4,678 组预算与 `d0dab53` 的诊断和计数完全一致。补充用例未加入常规 CI。

### 上轮审计修复记录（`d0dab53`）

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

### 86319e1 历史验收结果（修复前）

- **变异测试**　根包 Wasm 244 项。现行清单检出 70/70 和 56/56，均无编译错误或超时。工作台正常对照通过，另跑 10 个 JS 变异，逐条确认均出现断言失败。`--release-control` 只将最初 27 项补测放到发布版上，205/205 通过。
- **报告和退出码**　CI 的两条默认 Wasm 对照各 142 份，另在本地加 `--extended` 后各 1,528 份一致。负例 `test_equivalence.py` 应打印预期的 `changed-driver` 差异并以 `OK` 结束。
- **库调用和接口**　CI [源码调用方](scripts/check_source.py)核对实际依赖路径并执行 README 示例，得到 SARIF 2.1.0 的 `TRACE001`，TCP 443 在 `filter/INPUT` 第 3 行 `ACCEPT`。所有 `.mbti` 与 `a91052c` 一致。
- **跨链**　[JS 对照](benchmarks/m7/check_flow.py)覆盖 246 份策略、2,950 组预算。默认模式通过，计数为 `staleDefaultDropped=116`、`staleReasonDropped=20`、`earlierRelatedLine=53`、`addedReasons=229`、`extraExpansion=1`。`--strict` 实测在预算 185 首次报差，关联行从 10 变为 9。不要将默认通过解读为逐字节相同。
- **测试环境**　Linux CI 调试和发布版均为 Wasm 256、Wasm GC 244、JS 249、Native 251 项通过。Windows 本地复跑默认与三个非 Native 发布目标，默认覆盖率 4236/4521，工具链为 MoonBit `0.1.20261126`、Python `3.12.14`、Node.js `26.13.0`。
- **示例和浏览器**　Wasm、Native 分别通过 12 条 A/B/C 追踪、52 条参考追踪和 108 条长链追踪。JS 桥与 Wasm 的 28 份报告一致。图布局 7 项、Chromium 离线 10 个场景及本机项目子路径通过。

</details>
