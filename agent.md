# Moon-Fwcheck 开发交接

## 接手状态

**2027-01-02 UTC · 剩余验收开发分支，未合并 main。** 预检按查询入口和静态可达性缩小，保留语法全文件检查和截断循环的保守未知。`--partition adaptive` 接入已修复顺序相关查找的 M26.4 算法；`--partition local` 仍是原局部切点。M25 现可复算首页 SSH、UDP、IPv6 子集和多层 `goto`。范围子包提供停止位置、`PolicyPair` 和批量查询。公开回放在本机得到 12/14 可比、9/12 可判、误放 0、误拒 0，但这不是外部留出。团队外采用仍无真实项目。仓外与 Ubuntu CI 的 Wasm 行覆盖率均为 7314/7670（95.36%）。[PR #28](https://github.com/Dieci-Faust/Moon-Fwcheck/pull/28) 已接受两项非阻断审查： [M12.1](docs/m12.md#如何读取结果) 补上与 [M14](docs/m14.md#支持范围) 一致的静态可达范围，M14 预检失败消息改为静态可达。行为未改。本机 `moon check --target all --deny-warn`、`moon test --target all`（Wasm 708、Wasm GC 639、JS 662、Native 685）和 `python3 -B scripts/check_m10.py` 通过。当前头的三平台 Actions 随交付回复提供。推荐安装仍为 0.5.0。

**2027-01-02 UTC · 联合发行已完成。** 推荐 [Mooncakes 0.5.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.5.0) 和 [GitHub Latest v0.5.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.5.0)。标签指向 `700dadb76e188c0504072afac06d4c74605f14c5`，[Actions #114](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53281108473) 四项通过，部署 9021912952。[五包实装](docs/ecosystem.md#配套版本实装)和 [VS Code 0.13.0](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.13.0) 公开下载已核实。0.6.0 为收官目标，未开启第十六轮。授权已执行，后续发行另行确认。

### 发行前各阶段记录

**2027-01-02 UTC · 0.5.0 联合发行。** [241a292](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53277937964) 已通过 Windows、macOS、Ubuntu 和 Pages，部署 9021571715。已获依次发布授权。本版[安装和下载说明](docs/release.md)随包分发，推荐版本以实际发版和空项目验收为准。按[发行顺序](ROADMAP.md#第十五轮补充--r155-联合发行准备)复核标签、四附件、五个团队包及扩展。精确提交和结果见本机 `_build/release050-20270102/handoff.md`。以下为此前各阶段记录。

**2027-01-02 UTC · [R15.5 联合发行准备](ROADMAP.md#第十五轮补充--r155-联合发行准备)。** 四仓远端与本地起点一致，已核对上轮 39 + 33 份文件。冻结新增功能，暂停第十六轮。0.5.0 候选在 Windows 和 Ubuntu 四目标通过。五个下游使用本地 ZIP 联调。核对[兼容性](docs/m19.md#兼容性)、[新实测](docs/m10-pilot.md#发行候选复验)和本机 `_build/r155-20270102/handoff.md`。推荐安装仍为 0.3.0。提交推送、标签和发布均待当次授权。

**2027-01-02 UTC · R15.5 发布冒烟。** [发行检查](scripts/build_release.py)与 [M8a 汇总](scripts/check_m8a.py)拒绝把布尔值或浮点数当作整数。Windows 本机 0.5.0 和四版旧档副本通过，14 个变异均被拒绝。冻结后用最终产物复跑，见本机 `_build/r155-20270102/strict/handoff.md`。

**2027-01-02 UTC · R15.5 安装验收。** [安装脚本](scripts/check_package.py)在运行示例前核对注册表来源和精确版本。Windows 已实装 0.3.0，0.5.0 仅通过本地归档双端演练。待 0.5.0 正式上架后，从对应发行源码运行 `python -B scripts/check_package.py --version 0.5.0 --range`，核对 Wasm 与 JS 的 README 报告和 SSH 收回数 255、128、0。见本机 `_build/r155-20270102/registry/handoff.md`。

**2027-01-02 UTC · [第十五轮](ROADMAP.md#第十五轮计划)本地验收完成。** 总负责人复核[空白起步、指定要求与按原范围复查](web/README.md#比较自己的规则)。8443 三档预算的浏览器下载、M25、VS Code 直接比较和只读 MCP 结果一致。10 位独立审查者交叉复核。Windows 四目标调试与发布、Wasm 行覆盖率 95.88% 和边界见本机 `_build/r15-20270102/handoff.md`。第十三至十五轮均未提交、推送或发布。

**2027-01-02 UTC · 第十五轮工作台独立复算。** [工作台检查](scripts/check_web.py)已在 Windows 核对 12 份 M25 报告和 36 份带要求响应。全判时 20 份单版验证与双版结果一致。合并后重跑 `python -B scripts/check_web.py`，另验浏览器交互。原始输入、报告和变异结果见本机 `_build/r15-20270102/oracle/handoff.md`。

**2027-01-02 UTC · Codex 第十五轮 MoonBit 工作台审核负责人。** [范围请求](cmd/web/range.mbt)可选 `expect`，在同一次比较中[按组合数审核](cmd/web/review.mbt)。8443 示例给 3 步时确认收回 4 个来源，另有 4 个未知。5 步时仍收回 4 个，全部判完。Windows 本机 Wasm、JS 调试和发布各 23 项通过。联调时核对每侧 `first` 指向的格下标与未知原因，见本机 `_build/r15-20270102/moon/handoff.md`。

**后续轮次。** [第十六轮](ROADMAP.md#第十六轮计划)验真实客户端、编辑器和 CI 中的建议、确定性审核、人工修正和复查。[第十七轮](ROADMAP.md#第十七轮计划)再按使用证据恢复隔离分区研究，查分散条件退化和峰值。两轮尚未启动。推荐包、生产分区、独立留出候选不变。

**2027-01-02 UTC · 第十四轮本地验收，未提交或推送。** 总负责人已复核工作台、[空目录调用](docs/m12.md#独立调用)、[五包迁移](docs/ecosystem.md#依赖与职责)及仓外 0.5.0 升号演练。本机记录见 `_build/r14-20270102/handoff.md`。正式安装仍用 0.3.0。

**2027-01-02 UTC · 第十四轮 M25 独立复算。** [连续端口](docs/m25.md#复算工作台的连续端口)已覆盖七组工作台自定义输入。Windows 本机 Native 与 Wasm 两种分区逐字节一致。第八组的 `goto` 仍超出子集。合并后重跑 `python -B scripts/check_web.py` 和 `python -IB scripts/test_m25.py`。原件见本机 `_build/r14-20270102/check/handoff.md`。

**2027-01-02 UTC · 第十四轮本地候选包。** [归档演练](scripts/check_candidate.py)从真实 `moon package` 产物验证独立调用。Windows 上 Wasm、JS 的 README 追踪一致，M12 的 SSH 收回数均为 255、128、0。合并后重跑 `python -B scripts/check_candidate.py --output FILE`，给下游使用新文件和该次 SHA256。无需 Git，未发布。见本机 `_build/r14-20270102/package/handoff.md`。

先看 [AGENTS.md](AGENTS.md)、[最新开发日志](docs/development-log.md)和[路线与下一步](ROADMAP.md#第十五轮补充--r155-联合发行准备)。[首页](README.md)保留稳定安装和三分钟验收。[文档与复现](docs/README.md)按任务找脚本。旧轮次见[历次交接](docs/history/handoffs.md)和[历史路线](docs/history/roadmap.md)。

| 要核对的对象 | 当前依据 |
|---|---|
| 迁移前安装 | [Mooncakes 0.3.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0) 和 [GitHub 稳定版 v0.3.0](docs/release.md)。五个旧版下游包依赖这个版本 |
| 评委复核 | [v0.4.0 预发布](docs/pre040.md) · [f79632bed1d18ec5b3da72a9da2bb6a1a4ccf5d2](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/f79632bed1d18ec5b3da72a9da2bb6a1a4ccf5d2) · [Actions #109 四项通过](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53144585918)。Pages 部署 9005811943，非 Latest。发布交接在本机 `_build/pre040-20270101/handoff.md` |
| 入口整理基线 | [8d7b0eb](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/8d7b0ebff1860d7b28755e23044fd6e354b280be) 的 [Actions #110](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53151806114) 四项通过，Pages 9006589279。见本机 `_build/docs-20270101/push/handoff.md` |
| 开发源码 | [审核子包与独立调用方](docs/m12.md#独立调用)、[工作台范围演示](web/README.md#评委-3-分钟验收捷径)、[固定状态独立复算](docs/m25.md#复算-ufw-固定状态)均在 v0.4.0 标签之后新增。0.5.0 需比对安装来源及发行提交 |
| 第十轮主线 | 10 位独立审查者复核后交付 [5467c55](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/5467c55c053c13cd432ff738557df199c69763ac)。[Actions #111](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53227028906) 三平台及 [Pages](https://dieci-faust.github.io/Moon-Fwcheck/#range) 通过，部署 9015527946。推送授权已执行。本机记录见 `_build/r10-20270102/push/handoff.md` |
| 首个盲测候选 | 固定上述提交和 Wasm 发布构建，按 [M10.3](docs/m10.md#独立保管方的预登记检查)登记，勿用后续 main 或同版本发行包替代。本机交接与指纹见 `_build/r10-20270102/baseline-5467c55/handoff.md`。开发侧仅准备候选，评测进度由保管方确认 |
| 第十一轮 | [M26.3 隔离试验](benchmarks/m263/README.md)验证第 136 步确认收回。长链耗时和峰值回退，生产分区不变。[P23 迁移审核](docs/ecosystem.md#moon-fwcheck-playgrounds)限固定 IPv4 TCP 的单链对照。11 位独立审查者完成复核。配套仓 [4ba172b](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/commit/4ba172b5741f13449956902fb6688811342d4189) 已补齐公开规则清单，[Actions #45](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/actions/runs/53241064891) 检查清单，完整 P23 另做本机复验 |
| 第十二轮 | [M26.4 自适应分区](benchmarks/m264/README.md)与 M26.3 在 Windows Native、Wasm 各 63 组报告和退出码一致。原长链耗时接近生产，但 33 组分散条件仍退化，保留隔离试验。10 位独立审查者完成复核 |
| 推送基线 | [v0.4.1-pre](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.4.1-pre) 指向 `3551897e3be1394c8b1b04776a9a7afa5bfea85a`。[Actions #112](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53241202751) 四项通过，部署 9017203291。授权已用完。Playgrounds [4ba172b](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/actions/runs/53241064891) 23 项通过 |
| 第十三轮 | [自己的规则](web/README.md#比较自己的规则)与[原生查询](docs/m12.md#独立调用)已在本机复核。四个目标调试及发布、Wasm 95.85%、断网浏览器、P23 候选双端与十人只读审查见 `_build/r13-20270102/handoff.md`。未发布或部署 |
| 首页补充 | 中英文各 82 行，共用[在线演示截图](docs/images/range-ssh.png)。CI 徽章跟随远端 main，另两枚标示推荐包和覆盖率门槛。该标签 Wasm 行覆盖率 95.84%。首页记录见 `_build/homepage-20270102/handoff.md` |
| 结论边界 | [公开回放](docs/m10.md)仍用已见家族。维护者另行保管独立留出集，开发侧不接触样本或预期。真实外部采用仍待验证。P23 属团队复用，依赖固定开发源码 |

**第十三轮 · 工作台跨后端复核。** [原检查入口](scripts/check_web.py)已在隔离副本通过 5 组内置、8 组自定义对照。复核最终合并版时重跑 `python -B scripts/check_web.py`，另验浏览器交互。证据见本机 `_build/r13-20270102/oracle/handoff.md`。

**2027-01-02 UTC · 第十三轮工作台范围引擎。** [浏览器桥](cmd/web/range.mbt)保留已确认的差异，对单包超限、共享预算中断、未分配区域和不支持的规则分别返回未知及原始原因。Wasm、JS 本机发布测试各 17 项通过，见 `_build/r13-20270102/worker/handoff.md`。界面与 CLI 对照另验。

**2027-01-02 UTC · 第十三轮 MoonBit 原生查询。** [Query::new](range/query.mbt) 和 [compare_query](range/compare.mbt) 可供 P23 接入。旧 JSON 调用保持兼容。Windows 四个目标调试和发布测试各 14 项通过，独立调用方编译通过，6 种非法写法被拒绝。P23 双端整体验收由配套仓负责，见本机 `_build/r13-20270102/api/handoff.md`。

**第十三轮 · 自定义范围浏览器复验。** [断网交互回归](scripts/test_web.cjs)已验证左右改稿、预算中断、未知与拒绝替换。手改 SSH 规则后，四个样本仍相同，范围收回数依次为 255、128、0。合并后重测最终 HTML。本机记录见 `_build/r13-20270102/browser/handoff.md`。

## 下一位 AI 从这里开始

1. 先核对 `git status --short --branch`、`git log -1 --oneline` 和独立会话进度。主仓是唯一参赛仓。配套仓见[生态职责](docs/ecosystem.md)。保留原始资料、历史测试证据和构建产物。
2. 先核对本机 `_build/release050-20270102/handoff.md` 和 `_build/r155-20270102/push/handoff.md`。Playgrounds 复验必须核对注册表整包和解包指纹。Git 检出与源码归档分别验包。暂缓 M26.4 生产接入。旧计量与标签分别见 `_build/r12-20270102/handoff.md`、`_build/push-20270102-pre041/handoff.md`。
3. 每轮先更新[总路线图](ROADMAP.md)，再划分互不覆盖的任务。完成后至少 10 位独立子智能体交叉审查，并行至多 16 位。长任务优先另开独立会话。
4. 常规复现仅使用离线样例。通过 `ssh home` 使用 Ubuntu 专机做新增内核观测须另行明确安排，见[实验室说明](scripts/linux_lab/README.md)。保留回放和新观测的区别。
5. 按当次授权交付。完整轮次获准推送后，先核对精确 SHA 的三平台与 Pages，再按授权打回溯标签并核对解引用。若仅推主线则不打标签。默认不发 Release 或 Mooncakes、不操作 Issue。推荐安装版本只在正式发布、独立安装与示例通过后更新。

## 开发原则 · 以 MoonBit 为核心

**维护者明确要求以 MoonBit 作为项目的核心开发语言。** 规则解析、匹配、分析、追踪、策略验证、报告语义和关键回归测试优先使用 MoonBit。命令行和工作台共用同一套核心逻辑。Python 保留独立对照、基准和构建职责，JavaScript 负责浏览器交互及其测试。

新增功能优先完善可独立验证的 MoonBit 核心，再按实际需要扩展界面与外围工具。语言占比仅作开发方向参考，保留有效测试和独立验证，不通过修改统计配置或堆砌代码提高占比。

[生态边界与外部参考](docs/ecosystem.md)已整理到仓库中，接手无需本地简报。主仓维护 iptables 语义、稳定网络类型与唯一浏览器工作台。配套仓通过已发布的公共接口复用主仓，各自负责语法、语义、测试和外部对照。联合示例单独组织，避免主仓反向依赖、配套核心库互相依赖或为转发少数函数拆包。升级依赖时按[发布验收](docs/history/roadmap.md#v030-发布验收)核对独立项目中的安装和调用结果。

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

## 第一次运行

从仓库根目录执行。需要 MoonBit、Git、Python 3.10+。跨目标测试另需 Node.js 和本机 C 工具链。Windows 可用 `python` 或 `py -3`。本机新开 PowerShell 后，运行 `& "$env:LOCALAPPDATA\Programs\MoonBit-MSVC\Enable-MoonBitMSVC.ps1"` 启用已安装的 MSVC x64，仅影响当前进程。

```sh
moon version --all
moon check --target all --deny-warn
moon test
```

## 按改动选检查

先查[复现清单](docs/README.md)。[按模块细分的旧命令](docs/history/handoffs.md#按改动选检查)用于追溯原实验，执行前核对版本和依赖。历史手算、测量与未完成事项保留在[原路线图](docs/history/roadmap.md)。

- 文档与安装要分别验证 `python -B scripts/check_package.py --version 0.5.0 --range` 和 `python -B scripts/check_source.py`。后者读取根 README 的「库调用示例」下首个 MoonBit 代码块。
- 代码收尾运行 `moon info`、`moon fmt`，检查接口和格式差异，再跑 `moon test` 与对应专项。不要把归档中的测试数量当作当前结果。

## 提交与复测注意事项

每步保留可独立回退的改动，写清触发场景、对照提交、实际跑过的检查和未验证项。原始大日志放在 `_build/`。**测覆盖率时，把不同版本的源码副本放到仓库外**，否则嵌套的 `.trace.source` 可能导致 `conflicting trace metadata`；`scripts/check_coverage.py` 在全新检出（CI）中先清理覆盖率数据再测量，本地请在仓库外干净副本运行。若旧构建目录不可读，可在仓库外的干净副本测同一 SHA，避免改动原目录权限。推送、关单和发布分别按当次授权执行。
