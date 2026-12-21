# Moon-Fwcheck 开发交接

**M6.5（[#9](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/9) 下的 #10–#13）已在本地完成实现和回归。** 先用 `git status --short --branch` 和 `git log --oneline d9ff87f..HEAD` 核对交接范围。接手复核时从 [ADR 001](docs/adr-001-architecture-split.md) 和下方两条报告对照开始。尚未推送或运行本轮远端三平台 CI，Issue 保持开放。

先读 [AGENTS.md](AGENTS.md) 的 MoonBit 开发约定。阶段目标和取舍见 [ROADMAP.md](ROADMAP.md)，复现用户操作见 [README.md](README.md)。下一项可独立推进[工作台 #14](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/14)，保留原始报告中的全部证据。M7 的不同模型复核仍单独跟踪。

## 三个提交各有什么用

| 版本 | 用在哪里 |
|---|---|
| `d73a0ac` | M7 优化前的对照。[preflight.py](benchmarks/m7/preflight.py) 和 [check_equivalence.py](benchmarks/m7/check_equivalence.py) 共用这个默认值 |
| `a91052c` | `v0.1.0` 标签所指提交，已含索引优化与工作台修复。M6.5 检查重构是否改变了这个版本的公开行为 |
| `d9ff87f` | M6.5 开始前的 `main`，[当时的三平台检查及部署通过](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/50633546784)。相比发布版，补了验收脚本、部署与文档，`.mbt`、`.mbti` 没有变化 |

M6.1 已完成。[发布附件](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0)、[在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/)和 [Mooncakes 模块](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck)已验收。保留已有标签和附件，重构期间无需重新发包。

## 第一次运行

从仓库根目录执行。需要 MoonBit、Git、Python 3.10+，JS 探针还用到 Node.js。下文用 `python3` 表示本机可用的解释器，Windows 先确认它能打印版本号。若只有 `py` 启动器且 `py -3 --version` 失败，改用实际安装的 Python 可执行文件。历史对照需要本地有两个提交对象，浅克隆缺对象时先补齐对应历史。

```sh
git status --short --branch
git log -1 --oneline
git rev-parse --verify 'v0.1.0^{commit}'
git rev-parse --verify 'd73a0ac^{commit}'
moon version --all
moon check --target all --deny-warn
moon test
python3 scripts/check_examples.py --release
python3 scripts/check_source.py
python3 benchmarks/m7/test_equivalence.py
python3 benchmarks/m7/check_equivalence.py
python3 benchmarks/m7/check_equivalence.py --baseline v0.1.0
python3 benchmarks/m7/check_flow.py
python3 benchmarks/m7/preflight.py --current --build-only
```

## 本轮验收结果

- **报告和退出码**　两条默认对照各 142 份。两条命令分别加 `--extended` 后各 1,528 份，JSON 1,496 份，Text 和 SARIF 各 16 份。负例会打印预期的 `changed-driver` 差异，首个不同字节偏移为 159，双方退出码均为 0，最终应看到 `OK`。
- **库调用和接口**　[源码调用方](scripts/check_source.py)检查 `moon tree --json` 中的实际依赖路径，再执行 README 示例。另用 `python3 scripts/check_package.py --version 0.1.0` 验证已发布包。两者均得到 SARIF 2.1.0 的 `TRACE001`，TCP 443 在 `filter/INPUT` 第 3 行 `ACCEPT`。所有生成接口与 `a91052c` 一致。
- **跨链和索引**　[JS 对照](benchmarks/m7/check_flow.py)检查 246 份双栈策略、2,950 组预算，诊断及 12 项计数与状态一致。2 次切轴后按旧索引重算，26 次切轴后耗尽预算且无需重算。完整 `preflight.py --current` 的 21 组分析计数和节点数与 [M7 记录](benchmarks/m7/measurements/after/results.jsonl)一致。
- **测试环境**　Windows 使用 MoonBit `0.1.20261126`、Python `3.12.14`、Node.js `26.13.0`。默认 Wasm 206 项，发布构建 Wasm 206 项、Wasm GC 194 项、JS 199 项。Windows 缺 MSVC，Native 在 WSL Ubuntu 24.04 的源码快照上单独通过 201 项，工具链为 MoonBit `0.1.20261207` 和 Zig `0.14.1`。覆盖率只比较同一 Windows 工具链，发布版 **3929/4435**，拆分后 **4002/4279**，差异见 [ADR 001](docs/adr-001-architecture-split.md)。
- **示例和浏览器**　Wasm、Native 分别通过 12 条 A/B/C 追踪、52 条参考追踪和 108 条长链追踪。JS 桥与 Wasm 的 28 份报告一致。图布局 7 项、Chromium 离线 10 个场景及本机项目子路径通过。

## 从哪里继续查代码

| 任务 | 先看哪里 | 回归时盯住什么 |
|---|---|---|
| [#10 基线](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/10) | [架构决策](docs/adr-001-architecture-split.md)、[报告对照](benchmarks/m7/check_equivalence.py)、[负例](benchmarks/m7/test_equivalence.py) | `--baseline v0.1.0` 选发布版，`--extended` 只扩大用例集。探针在独立临时副本构建，索引和预算保持私有 |
| [#11 索引](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/11) | [选轴](candidate_axes.mbt)、[写入](candidate_index.mbt)、[查询](candidate_query.mbt)、[最终判断](rule_conflicts.mbt)、[回归](rule_conflicts_wbtest.mbt) | 第 4 行头插后先命中，第 5 行的 `FW001` 关联第 4 行。70 列用例中第 4,096 对为 132/39，首个省略对为 132/40 |
| [#12 跨链](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/12) | [共享预算](flow_budget.mbt)、[状态](flow_state.mbt)、[单步](flow_step.mbt)、[子链返回](flow_calls.mbt)、[放行证据](flow_accept.mbt)、[入口审计](entry_audit.mbt)、[回归](flow_wbtest.mbt) | 子链返回必须保留接口条件、来源和原因。只有兜底的 `FW008` 打印候选计数，切换过索引且需要此提示时才用旧轴重算 |
| [#13 解析器](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/13) | [策略数据](policy.mbt)、[表和恢复](parser.mbt)、[规则草稿](parser_rule.mbt)、[选项](parser_options.mbt)、[匹配](parser_match.mbt)、[扩展与动作](parser_extensions.mbt)、[回归](parser_test.mbt) | 首个错误保留原始行列，坏行不写入链。后续合法规则保留，出错表返回 `IncompletePolicy`，其他表可追踪 |
| [#14 工作台](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/14) | [results.js](web/results.js) 的 `renderFindings` 与 [浏览器测试](scripts/test_web.cjs) | 用 `d.code` 识别 `FW008`，其他 Info 诊断也会显示相同标题。仅在表、链、原因和服务集合均能确认相同时折叠。[双网桥第 14、17 行](examples/docker-bridges.v4#L14-L17)各能定位，原始计数、复制和下载内容不变 |

[M7 #7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7) 仍开放。[现有审查](benchmarks/m7/review.md)已记录 Python 独立实现对照和 JS 基准，不同模型的独立复核仍需单列证据。M8–M10 留在总路线图，本轮不改追踪语义或报告格式。

## 按改动选检查

| 范围 | 从仓库根目录执行 |
|---|---|
| 分析与追踪 | `python3 scripts/crosscheck.py`，再用 `--target native --release` 复跑 |
| 索引和长链 | `python3 benchmarks/m7/check_dense.py`，再加 `--target native` 复跑。需要比较性能时运行 `python3 benchmarks/m7/preflight.py --current` |
| 解析与历史边界 | `python3 benchmarks/m7/check_boundaries.py` 和 `python3 benchmarks/m7/check_equivalence.py --extended`，再加 `--baseline v0.1.0` 复跑报告对照 |
| 工作台 | 依次执行 `python3 scripts/build_web.py`、`node --test web/graph.test.cjs`、`python3 scripts/check_web.py`、`node scripts/test_web.cjs`。浏览器依赖见[验证说明](web/README.md#验证) |

跨目标测试需要 Node.js 和本机 C 工具链。改动完成后按 [AGENTS.md](AGENTS.md) 收尾，查看所有生成接口的差异。`git diff --check` 只检查格式，仍要看实际变更。

```sh
moon check --target all --deny-warn
moon test
moon test --target all --release
moon coverage analyze -- -f full_summary
moon info
moon fmt
git diff --exit-code a91052c -- pkg.generated.mbti
git diff --check
git status --short
```

[现有 CI](.github/workflows/stable_check.yml) 在 PR、推送到 `main` 或手动触发时运行。普通功能分支单独推送不会触发。Linux 已配置双基线、负例、接口、源码调用方、预算对照及 JS 探针构建。覆盖率、扩展对照、`check_boundaries.py` 和完整基准测量仍需另跑。只有 `main` 的非 PR 检查全部通过后才会[部署工作台](.github/workflows/pages.yml)。

## 留给下一位的记录

每步保留可独立回退的改动，写清触发场景、对照提交、实际跑过的检查和未验证项。原始大日志放在 `_build/`。**测覆盖率时，把不同版本的源码副本放到仓库外**，否则嵌套的 `.trace.source` 可能导致 `conflicting trace metadata`。按用户要求保持 Issue 开放，提交可写 `Refs #12`。推送、关单和发布分别按当次授权执行。
