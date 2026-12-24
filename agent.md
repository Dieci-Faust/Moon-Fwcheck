# Moon-Fwcheck 开发交接

## 开发原则 · 以 MoonBit 为核心

**维护者明确要求以 MoonBit 作为项目的核心开发语言。** 规则解析、匹配、分析、追踪、策略验证、报告语义和关键回归测试优先使用 MoonBit。命令行和工作台共用同一套核心逻辑。Python 保留独立对照、基准和构建职责，JavaScript 负责浏览器交互及其测试。

新增功能优先完善可独立验证的 MoonBit 核心，再按实际需要扩展界面与外围工具。语言占比仅作开发方向参考，保留有效测试和独立验证，不通过修改统计配置或堆砌代码提高占比。

[生态边界与外部参考](docs/ecosystem.md)已整理到仓库中，接手无需本地简报。主仓维护 iptables 语义、稳定网络类型与唯一浏览器工作台。候选配套仓只依赖已发布的主仓公共接口，各自负责语法、语义、测试和外部对照。避免反向依赖、配套仓互相依赖或为转发少数函数拆包。首个配套项目待 M8b 验收和发布包独立安装验证后再评估。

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

**正式版 [v0.2.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.2.0)**　`moon.mod`、库与 CLI 版本统一为 `0.2.0`。从通过三平台和 Pages 验收的同一提交构建 GitHub 附件和 [Mooncakes](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck) 模块。按[发布说明](docs/release.md)核对附件中的 `build.json`、`SHA256SUMS` 与独立项目的安装结果。保留 `m8a.1-stable` 作为 M8b 开发前的基线，`v0.1.0` 用于根接口和历史行为对照。

**一页验证总览**　[docs/VERIFICATION.md](docs/VERIFICATION.md) 汇总 398 项测试、95.3% Wasm 覆盖率、M7/M8b/M8c 变异锁定、Native 约 40× 提速、Linux 6.8 源码核对、跨厂商审计与一键复现命令；[README](README.md) 顶部已加入显眼入口。各项数字均引用既有记录并标明边界，未新增实测结论。

**英文 README**　新增完整英文入口 [README.en.md](README.en.md)，与 [README.md](README.md) 顶部互链；功能说明、CLI 用法、输入限制、验证总览、路线图和复现命令与中文版同步。

**架构与技术贡献材料**　新增 [架构与关键不变式](docs/ARCHITECTURE.md)（数据流、模块职责、关键不变式）与 [技术贡献与攻关](docs/CONTRIBUTIONS.md)（五项攻关的取舍与证据）；README 顶部把“内核考证/跨厂商审计”改为“源码核对（未加载内核）/外部审计摘要”，[VERIFICATION](docs/VERIFICATION.md) 标明数字对应的代码状态。删除低增量记录 `docs/security-learning-notes.md` 与 `docs/ui-exploration.md` 并同步清理引用；新增 [GitHub Actions 示例](examples/github-actions/firewall-check.yml) 与自动化/AI 代理说明。另已校正 [技术贡献与攻关](docs/CONTRIBUTIONS.md) 第 2 节的审计链接，改指 [M5 审计](docs/m5-audit.md) 与 [2026-12-21 功能与回归审计](docs/audit-86319e1.md)。

**2026-12-24 复审修正与中英文 README 更新。** 已按提交核实 `main` 上的增量审计修复 `9731a8636c3e66c76e550934977cbfff4c2704dd`（[运行 #61](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51549396555)）及交接提交 `4d1388e062c9daf92a9ad22f61ee2fab87532b88`（[运行 #62](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51550242622)）的三平台和 Pages 均成功。复审修正已随 `61921df` 推送。[中文](README.md)和[英文](README.en.md)入口已同步版本选择、双版诊断截图、输入上限、四包工作流及预期退出码。[运行 #63](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51554401309) 的 Linux 发布步骤失败，Pages 跳过。[`07b66a3`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/07b66a3157dffa0846fffe62a52414cedf08b580) 已修正 `v0.1.0` 在 RC3 上的重建，三个版本的工具链本地复验通过，见 [CI 失败日志](docs/ci-failures.md)。最终提交的三平台与 Pages 结果按上方清单核对，准确 SHA 和运行链接随交付回复提供。

**工作台验收。** 先用 `python3 scripts/build_web.py` 生成 `_build/web/index.html`，按[双版诊断样例](web/README.md#验收双版诊断)核对「相同 4」、左版 `PARSE006` 第 3 行及修正后清除提示。完整结果见[开发日志](docs/development-log.md)。

- **发布复核。** [溯源校验](scripts/check_release_provenance.py)必填来自可信记录的完整 `--commit`，只核对元数据与文件一致性。[发布构建](scripts/build_release.py)按标签或完整 SHA 分目录。`v0.1.0` 验证两个命令，`v0.2.0` 与开发版验证四个命令、SARIF 定位和原版 `verify` 退出 4 的反例。请在干净副本按[发布说明](docs/release.md)复验，旧版 HTML 用标签自带的测试。当前机器原有的 `_build/release/v0.2.0/build.json` 记录的是 `7df3647`，本轮未覆盖。历史正式版仍早于词法修复。
- **跨入口回归。** [共享词法样例](examples/tokenization-cases.json)用 LF 和 CRLF 分别检查规则命中第 2 列与默认策略第 3 列。Windows 上四后端调试与发布测试均通过，Native 与 Wasm 的双版 36 份、策略验证 28 份及额外 14 个词法用例、入站路径 92 份均通过。JS 桥与 Wasm 单版 62 份、双版 36 份一致。离线浏览器、10 项工作台变异和 18 项 M8c 变异均通过。未改 MoonBit 核心或公开接口。

**M8b 技术验收 4/4。** `97853e7` 包含 [`verify`](docs/m8b.md) 与审计修复，`45f82845b78d6ac81c69c96db09b8a02b53f85fc` 补齐 README、M8c 设计与示例。[运行 #51](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51297995833) 的三平台检查及 Pages 均通过，三个平台都执行了 28 份 Native 与 Wasm 报告及退出码对照。详见[修复复测](docs/m8b-retest.md)与[路线图](ROADMAP.md#m8b-开发进度)。[Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) 保持开放，清单状态单独跟踪。

**M8c 技术验收 4/4。** 开发版 [`518ee12`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/518ee12acb0f5450b0ba99b2dfac22da41009463) 已在 `main` 通过 Windows、macOS、Linux 和 Pages 验收，见[运行 #53](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777)。[`trace-path FILE QUERY`](docs/m8c.md) 追踪 IPv4 入站首包。先用[本机](examples/path/local.json)与[转发](examples/path/forward.json)查询重放[十行双表规则](examples/path/ingress.v4)。已完成[外审复测与修正](docs/m8c-review.md#外审复测)。[Issue #16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) 已按完成关闭，四项清单均已勾选。验收范围限于离线模型。正式版 `v0.2.0` 附件仍不含此命令。

**主仓下一步 · [M9 规划](docs/m9.md)**　M8c 验收文档 `7a239533d4a91babba331c2bb3b18487aab5518e` 的[运行 #54](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51350856827)已核实三平台与 Pages 全绿。维护者已确认 M9 的优先顺序。[四包 CI 示例](examples/github-actions/firewall-check.yml)固定工具源码到 `9731a86`，已在 WSL 跑通脚本步骤与插入空行的定位对照。待维护者验收示例及[分词修复的交付方式](docs/release.md)，尚未在托管环境运行示例或发布补丁。三例内核试验为可选项，尚未执行。CI 示例可单独验收。

**M9 的语言分工**　`5aa1812` 已通过[三平台和 Pages 验收](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51356505428)。该提交的 MoonBit 占比按 Git 文件字节估算为 68.10%，计算口径见[开发日志](docs/development-log.md)。后续功能提交前比较各语言的字节增量。优先在 MoonBit 中补齐 [SARIF 定位](report_test.mbt#L190)、[相对路径](cmd/main/main_wbtest.mbt#L222)与[退出码](cmd/main/verify_wbtest.mbt#L331)回归。Actions 负责调用现有 CLI 和保存报告，避免在脚本中重复实现判定。保留 Python 的独立模型与跨后端检查。

**M8c.1 目标证据**　[内部包](internal/path/evidence.mbt)依据原表序号、链名和指令位置核对停止事件。仅接受规则末尾无引号的 `-j DNAT --to-destination A[:P]`，端口沿用规则的十进制写法，范围 1–65535。后续改词法器或追踪原因时复跑[十三项回归](internal/path/evidence_wbtest.mbt)，保留四例单表追踪相同、插入及计数器、链名冲突、相邻词元缺空格和额外未知条件的检查。Windows 四后端调试及发布均已通过。 [共享词法器](lexer.mbt)按空格与水平制表符分隔字段，垂直制表符和换页符作为参数内容。双引号内反斜线转义紧随的非换行字符。复跑[词法回归](lexer_topology_audit_wbtest.mbt)时保留列宽、连续特殊字符和 LF/CRLF 恢复检查。

**M8c.2 跨表执行**　[路径执行](internal/path/path.mbt)先确认新连接首包。仅在目标证据充分时解释原单表的未裁决事件，并在改写后核对路由。NAT 的 ACCEPT 只允许继续。默认 DROP 是最终裁决，规则级 DROP 或 REJECT 停在 `unsupportedNatAction`。`ignoredTables` 列出两表模型以外的表及原序号。两阶段共用步数，最后一步发生改写时仍需核对路由。过滤入口有效但剩余为零时，报告含空步骤和下一位置。实际走到闭引号或独立 `!` 后缺分隔的规则时，在该行前报 `missingSeparator`，只保留此前的步骤。保留[路径回归](internal/path/path_wbtest.mbt)中的子链终止、返回、表反序、预算耗尽、未知条件和省略字段回放。

**M8c.3 命令与输入**　[`trace-path FILE QUERY`](cmd/main/args.mbt) 支持 `--format json`，两个输入至多一个用 `-`。续改[查询解析](internal/path/input.mbt)时保留顶层 `maxSteps`、仅转发路由可带 `outIface` 和省略字段回放。Windows Wasm、Native 的 [CLI 回归](cmd/main/path_wbtest.mbt)已通过。核对输出时保留含末尾 LF 的 UTF-8 字节限制，规则有解析诊断时退出 2 并保留报告，优先于未裁决的 3。改动 `parse_policy` 时复跑[空表回归](cmd/main/path_wbtest.mbt#L112)，仅含 `*nat` 和 `COMMIT` 两行的规则应退出 3，报告 `missingEntryChain` 且不消耗步数。

**M8c.4 独立进程对照**　运行 `python3 scripts/check_m8c.py --target native --release` 可复核[八组独立预期与边界](scripts/check_m8c.py)。本轮 Windows 上 Native 与 Wasm 的 92 份报告逐字节一致，退出码相同。两端各用报告中的查询重放 91 组，另 1 份用于核对 16 MiB 限额。每端 52 次过滤段回放，覆盖显式表缺入口、缺 COMMIT 与解析错误。隐式表、重复表、`missingSeparator` 或剩余零步只重放全程。后续若调整序列化，请复核 25,460 步样例中 28 字节的文件名，确保计入末尾 LF 后恰好达标，多 1 字节则无部分输出。

**多厂商审计后的修复**　[原候选审计](docs/m8b-cross-audit.md)只描述旧 ZIP。修复、独立复审和复审问题处置均已完成。拒绝孤立 CR 和单行超过 10,238 个 UTF-8 字节的规则。Windows 和 WSL 分别检出 14 项定向变异与 44 项额外变异，已还原并通过正常对照。两系统调试与发布均通过 Wasm 357、Wasm GC 321、JS 332、Native 346 项。Windows 开新 PowerShell 后先执行 `& "$env:LOCALAPPDATA\Programs\MoonBit-MSVC\Enable-MoonBitMSVC.ps1"`，启用已装的用户级 MSVC x64，仅影响当前进程。

**M8b 回滚点**　带注释的标签 [`m8b-checkpoint`](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/m8b-checkpoint) 固定审计修复提交 `97853e7806535ab8d9fe853970de5bb687677b58`。可用 `git rev-parse 'm8b-checkpoint^{commit}'` 核对提交，或用 `git worktree add --detach ../Moon-Fwcheck-m8b m8b-checkpoint` 在独立目录恢复这版源码。若要回到开发前的稳定版本，仍使用 `m8a.1-stable`。后续先看[复测与交付步骤](#下一位-ai-从这里开始)。

接手时先读 [AGENTS.md](AGENTS.md)、[README](README.md) 和[最新开发日志](docs/development-log.md)。用以下命令核对基线。需要复现或恢复时，可用最后一条命令在独立工作树中检出已验收版本，保留当前目录中的开发进度。

```sh
git fetch origin tag m8a.1-stable
git rev-parse --verify 'm8a.1-stable^{commit}'
git show --no-patch m8a.1-stable
git worktree add --detach ../Moon-Fwcheck-m8a1 m8a.1-stable
```

| 用途 | 固定版本与证据 |
|---|---|
| M8b 规划起点 | `b33452504ff2d54be5dbbafe51b6a1a0c0d54b3d` 仅在稳定标签之后更新四份文档。[该次检查与部署](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51233412251)通过。恢复代码时仍使用下方标签 |
| M8b 开发前的恢复点 | [M8a.1 稳定标签](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/m8a.1-stable)指向 `e2381b9be8bb52c74738c6bdb2b8ec1825eda749`。[该提交的三平台检查及 Pages 部署](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51230903731)均成功。见[比较与验收说明](docs/m8a.md) |
| 增量修复与 M8a 方案 | `1ec35391cd29c556bc2f1fcd0c9ae3a84bce02fd` 的 [Windows、macOS、Linux 和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51215698802) 均为 `success`。新增的两个 Linux 验收步骤均通过。后续提交另按上方清单核验 |
| 增量审查 | [`c09b818` 的检查和部署](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51113829659)在本轮修复之前。工作台恢复、Native 比较器和 CI 变更的复现见[修复记录](docs/audit-c09b818.md) |
| M7 修复与基准归档的交付提交 | `38538ef122fbe85147f19aea68c6045bd8268401` 的 [Windows、macOS、Linux 和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51109650997) 全部为 `success`。[在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/) 已核对 10 个新增协议选项 |
| 三版本复测 | [原始数据与结论](benchmarks/m7/review.md#三版本复测)比较优化前 `d73a0ac`、发布版 `a91052c`、修复后 `399d389`。`7a70cea` 归档数据，后续文档提交未改分析器 |
| 跨厂商评审 | Opus 和 Neon 评审的是 `4fc09b0`。[反馈、验证依据和行为差异](benchmarks/m7/review.md#跨厂商复核与修复)已归档 |
| 下载版与库 | [v0.2.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.2.0) 的四个附件与 [Mooncakes 0.2.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck) 共用版本号。早期 [v0.1.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0) 附件保持原样 |

[M6.5 拆分与验证](docs/adr-001-architecture-split.md)、工作台 [#14](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/14) 分组和 [M7 #7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7) 已完成，对应的历史 Issue 均已关闭。

- **M8a 比较核心**　[双侧追踪](internal/compare/compare.mbt)按零基序号记录首次不同。序号等于某侧步骤数时，取该侧停止位置，缺少位置时只展示原因。[回归](internal/compare/compare_wbtest.mbt)覆盖未裁决优先和未知原因。未建模的参数值可能不在追踪中，`firstDifference: null` 不能证明两版规则等价。

- **M8a 命令行**　[`compare LEFT RIGHT PACKETS`](cmd/main/args.mbt) 默认输出 JSON，可选 SARIF。两侧表序号分别从零开始。退出码按解析错误、未裁决、静态阈值的顺序判定，单纯改变裁决返回 0。[命令行测试](cmd/main/compare_wbtest.mbt)含标准输入、来源、选表和退出码。

- **M8a 双侧回放**　[工作台](web/compare.js)首次打开「双版对比」会回放 A → C。选第 4 包，点右侧「首次不同」和「最终裁决」应分别定位第 6、8 行。[浏览器验收](scripts/test_web.cjs)已通过，复测时保留两侧不同表序号、渲染失败后原报告可导出和窄屏长路径定位。

- **M8a.1 双版验收**　[验收脚本](scripts/check_m8a.py)对两侧分别运行 `analyze`，即便显式选表也要保留完整文件的诊断和顺序。18 组样例包含 7 组词法对照和先停止侧在左、在右两种情况，首次差异分别验证第 3 行停止和第 5 行继续执行。[JS 对照](scripts/check_web.py)沿用同一检查。

- **M8a.1 工作台**　[双侧回放](web/compare.js)首步与停止位置共用同一个进度，点击「首次不同」要同时核对两侧高亮。双版报告使用紧凑 JSON。[浏览器回归](scripts/test_web.cjs)覆盖带 BOM 的查询、协议别名、异常回包和表控件渲染失败后的恢复。

- **M8a.1 命令行**　[路径转换](cmd/main/main.mbt)按主机分隔符处理文件名。POSIX 的反斜线编码为 `%5C`，Windows 扩展长度路径保留盘符和 UNC 主机名。双版报告的 16 MiB 限额包含末尾换行。[路径测试](cmd/main/main_wbtest.mbt)和[字节边界测试](cmd/main/compare_wbtest.mbt)可用 `moon test cmd/main` 复核。

- **M8b.1 判定与 M8b.2 输入**　[验证器](internal/verify/verify.mbt)只从规则裁决和默认策略读取结果，区分单包 `StepLimit` 和整批超限。[最小回归](internal/verify/minimal_wbtest.mbt)固定了禁止放行与必须丢弃的差别，五项反向变异均已检出。[要求解析](internal/verify/input.mbt)先取出 `expect`，再复用 [M8a 单包校验](internal/compare/input.mbt)。后续改动时保留 `compare` 对额外字段的拒绝。

- **M8b.3 范围划分**　[分区器](internal/verify/partition.mbt)已修复 F3、P2-05。按整条要求排除确定不匹配的协议、接口、地址和端口，保留可能未裁决的切点。跳转只有在可能进入目标时才收集子链切点，确定结束当前链时停止扫描。实际追踪仍执行原表。[路径和预算回归](internal/verify/range_wbtest.mbt)保留接口未知、取反、跳过规则的步数及共享预算的两种顺序。[几何](internal/verify/partition_wbtest.mbt)与[报告](internal/verify/report_wbtest.mbt)核对四轴覆盖、IPv6 端点、顶层键和两类预算原因。Windows Wasm 与 Native 的 24,960 点对照一致。扩展追踪器时同步核对字段歧义、返回和跳转语义。分区器没有沿每条调用路径继续缩小要求范围，仍可能保留多余切点。

- **M8b 独立验收**　[进程验收](scripts/check_m8b.py)对照 13 份具体包、15 份范围报告和 34 次范围回放。Windows Native 与 Wasm 发布版的 28 份报告和退出码一致，WSL RC3 Wasm 亦通过。保留显式选表的全文件诊断、第二张同名表的序号和停止原因、`assumptions` 的触发条件与顺序。[范围对照](scripts/check_m8b_ranges.py)逐点检查小范围互斥与覆盖，对 IPv6 `/63` 断言两段 `/64` 的完整区间和四个端点，回放所有违反分区并抽查其余路径。若修改序列化格式，一并调整 16 MiB 见证的填充长度，确认含末尾 LF 恰好达标和多一字节拒绝。

- **M8b 命令与范围输入**　[`verify FILE REQUIREMENTS`](cmd/main/args.mbt) 默认核对至多 256 个具体包，显式 `--mode ranges` 时接受至多 16 项[范围要求](internal/verify/range_input.mbt)。[入口测试](cmd/main/verify_wbtest.mbt)保留退出码顺序 `2 → 4 → 3 → 1 → 0` 与输出字节边界。后续如增加依赖根包的 CLI 内部包，同步更新[探针导出清单](benchmarks/m7/check_equivalence.py)中的 `CLI_HELPERS`，复跑 [Native 库探针](benchmarks/m7/native.py)。

- **M8b 命令回归**　[入口测试](cmd/main/verify_wbtest.mbt)已覆盖 `FORWARD`、误选 `nat`、未选表的解析错误、符合分区的追踪步骤、256/257 项和具体包 50,000/50,001 步边界。[命令行输出](cmd/main/main_wbtest.mbt)保留单个末尾 LF、用法换行和不可信文本转义。Windows Wasm 与 Native 调试和发布各通过 25 项。

- **M8b 输入复核**　[共用检查](internal/terminal/input.mbt)按原始字节拒绝孤立 CR 和单行超过 10,238 个 UTF-8 字节的规则，首行计入 BOM，行尾 LF 或 CRLF 不计。[工作台](web/app.js)在文本框归一化换行前检查导入文件和浏览器提供的粘贴、拖放文本。根包直接解析保持原行为。Windows 双后端已复核 20 组规则的两种验证模式，离线 Chrome 已通过[浏览器回归](scripts/test_web.cjs)。后续跨平台复测保留[长注释和临界字节样本](benchmarks/m7/check_boundaries.py)。

- **M8b 工作台样例**　[正式构建](scripts/build_web.py)和 [M7 变异](benchmarks/m7/check_web_mutations.py)共用样例读取函数，按原始字节校验，保留 BOM、行尾空格和制表符。Windows 已通过[样例与判定器测试](benchmarks/m7/test_web_mutations.py) 9 项及离线 Chrome 回归，10 项浏览器变异均在指定断言检出。后续调整输入限额时同步核对 [MoonBit 桥](cmd/web/bridge.mbt)和样例读取函数，保留拒绝无效 UTF-8、NUL 或孤立 CR 后仍能导出原报告的检查。

- **M8b 审计修复**　[定向变异](scripts/check_m8b_mutations.py)由 8/14 提升至 14/14，Windows 和 WSL 上均使用 Wasm。两组双栈样本共 236,160 个组合，裁剪前后逐点结果一致。只含无关 UDP 规则或未引用链的两条专项回归，各用一个分区证明符合。保留真正需要 257 个分区时的 `regionLimit`。

- **M8b 变异判定复核**　[预算对照](scripts/check_m8b.py)逐项核对表、链、代表包、停止位置和全部步骤，包括奇数端口对应的 LOG 命中。[变异脚本](scripts/check_m8b_mutations.py)只接受指定模块、文件和完整用例名下已核实的断言内容及差异。Windows RC1 与 WSL RC3 分别通过 [11 项判定单测](scripts/test_m8b_mutations.py)和 14/14 项 Wasm 变异。改用例名或升级 SDK 时，先在独立副本核实真实失败输出，再调整预期。

- **M8b F4 追踪性能**　[追踪器](trace.mbt)在一次追踪内复用已找到的目标链。前 32 个不同目标按名称逆序查找，再遇到新目标才建整表索引。入口仍取首个同名项，跳转仍取最后一项。[回归](trace_entry_test.mbt)覆盖调用间修改链数组、深层跳转与停止位置。Windows 上 19,000 条未引用链、4,096 个双跳分区已复测。超过 32 个不同目标的路径仍可能逐包建索引，后续评估时保留阈值两侧样本。

- **v0.2.0 版本核对**　[模块清单](moon.mod)、[库与命令行版本](moon_fwcheck.mbt)和[版本测试](moon_fwcheck_test.mbt)已同步。后续升版同时更新三处和 README 安装命令。[本地发布构建](scripts/build_release.py)检查附件 `main.wasm --version`，[独立调用方](scripts/check_package.py)对照实际导入包的 `version()` 与该包清单。历史对照保留 `v0.1.0`。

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

比较基线之后的改动时，先看 `git log --oneline m8a.1-stable..HEAD`，再检查未提交的文件。执行 `python3 scripts/check_m8a.py --release` 核对单包参考结果和批量命令。 再跑 `python3 scripts/check_m8b.py --release` 复核预期判定和分区。

## M8a.1 基线验收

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

## 下一位 AI 从这里开始

先核对当前分支和未提交文件。M8b、M8c 已通过技术验收，正式版仍是 `v0.2.0`。下一阶段见[集成与独立验证](ROADMAP.md#集成与独立验证)。

### M9 先做什么

1. 复核[四包基线](docs/m9.md#先验证使用者能否读对报告)。`compare` 有两个裁决变化仍退出 0。`verify` 在原规则上退出 4，在修改版上退出 0。核对 SARIF 定位与非零退出时的报告。记录源码 SHA 或附件摘要，`v0.2.0` 与开发版的[分词结果](docs/m8c-review.md#分词对照)不同。
2. [可选三例](docs/m9.md#内核试验先选三例)先按 [M8c 查询](docs/m8c.md)离线重放。只改地址时把转发查询的 `maxSteps` 提到 3。另获授权后才在隔离环境独立核对运行时行为。保留三平台与 Pages 原有流程，不直接加载仓库示例。
3. M10 再扩展到共享子链、接口通配和跳转等情形。先核对整份测试配置能否被接受。[跳转回归](scripts/check_m8c.py#L248-L258)包含 NAT 子链的规则级 DROP，即使所测 TCP 包不会匹配该条，也不能据此推断配置可加载。

### M8c.4 复核与交付

1. 运行下方[按改动选检查](#按改动选检查)和 [M8c 验收](docs/m8c.md#m8c4-独立验收)。Windows RC1 与 WSL RC3 的全目标严格检查、调试及发布均已通过，Wasm 398、Wasm GC 357、JS 368、Native 387 项。两系统各检出 18 项定向变异，前后各 65 项路径和 CLI 正常对照通过。修改序列化或追踪事件时保留原事件和改写证据两者。
2. 根接口与 `a91052c` 一致。新增的 [`internal/path` 接口](internal/path/pkg.generated.mbti)已随源码提交。历史版本导出和 Native 探针共用 [`CLI_HELPERS`](benchmarks/m7/check_equivalence.py)，增加依赖根包的 CLI 内部包时继续同步更新。
3. [运行 #53](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777) 已核实 `518ee12acb0f5450b0ba99b2dfac22da41009463` 的三平台 Native 与 Wasm 入站路径对照、Linux 的 Wasm 定向变异及 Pages 部署。后续每次推送按[月赛提交验收](#月赛提交验收)核对最新 SHA。[M8b #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) 单独跟踪。
4. [外审六项处置](docs/m8c-review.md#外审复测)已记录。原差分脚本仍按旧语义判断 NAT 规则级 DROP。复测时区分它与默认策略 DROP，按记录单独核对差异。P3-1 和 P3-3 保留保守语义，共享子链的出接口行为待 [M10](ROADMAP.md#集成与独立验证) 核实。

### M8b 回归参考

1. 按[检查清单](#按改动选检查)复跑。A 的[四包要求](examples/verify/requirements.json)有 2 个违反，C 全部符合。A 的[范围要求](examples/verify/ranges.json)中，第三条的 `counterexample` 为 0，`203.0.113.8:42000 → 198.51.100.20:22` 仍由第 6 行放行。C 三条均为 `PROVEN`。逐点用[独立模型](scripts/check_m8b_ranges.py)核对，范围判定不依赖静态诊断或比较报告。
2. 保留[反例优先级](internal/verify/range.mbt)。分区与整批步数若耗尽，记录未覆盖区域。仅在完整覆盖且全部符合时给出证明。具体包模式累计超过 50,000 步则整批拒绝。验证根包接口与 `a91052c` 一致，按[体积复测](docs/m8b.md#本地验收)核对构建产物。若修改单包报告布局，同时检查[双版与验证共用的追踪片段](internal/compare/report.mbt)。
3. 保留[复测样本和证据范围](docs/m8b-retest.md)。范围按输入顺序共享 50,000 步，重要要求可独立执行。检查报告可选的 `assumptions`，以及等号写法 `--in-iface=-eth0`。涉及分区或追踪的改动复跑双栈逐点、跨链与历史对照。改动工作流时从干净副本检查 `moon check` 产生的接口首行变化。
4. 检查 [CI](.github/workflows/stable_check.yml) 上远端 `main` 的准确 SHA、三平台和 Pages。按上方月赛要求附运行链接。按授权范围同步 [Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15)，保留讨论和未完成项。按照[发布验收](ROADMAP.md#v020-发布验收)核对独立调用方，配套项目另行评估。

**工具链与兼容**　[三平台工作流](.github/workflows/stable_check.yml)按独立步骤运行判定器与进程对照。`moon check` 在 RC3 已可能改写接口首行，[接口检查](scripts/check_interfaces.py)以已提交的 HEAD 为对照。在干净检出中执行 `moon info` 和 `moon fmt` 后，运行 `python3 scripts/check_interfaces.py` 检查七份接口（含新增的 `internal/path`）。未提交的新接口可先在独立临时 Git 树中核对。保留与 `a91052c` 的根包逐字节门禁。RC1 无法指定警告 102，三处结构体声明只启用 1–99 号警告。升级最低 SDK 后复核该例外。帮助换行已修复，保留[受信用法与普通错误分开处理](cmd/main/main.mbt)。

### v0.2.0 使用说明与示例

[发布说明](docs/release.md)按附件、库与源码分别列出复核步骤。Windows 隔离副本通过 [README 库调用](scripts/check_source.py)和五条 Wasm 命令。两条 `verify` 换回原规则后均退出 4。复验正式版时，下载同一标签下的四个附件核对摘要，并在独立调用方检查 [Mooncakes 的精确版本](scripts/check_package.py)。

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
| 入站首包 | `moon test internal/path cmd/main`，`python3 scripts/check_m8c.py --target native --release`，`python3 scripts/check_m8c.py --release` 和 `python3 scripts/check_m8c_mutations.py`。核对 92 份报告与 18 项指定断言 |
| 单表策略验证 | `python3 scripts/check_m8b.py --release` 检查具体包、范围及反例回放，`python3 scripts/check_m8b.py --target native --release` 同时对照两端的 JSON 和退出码 |
| M8b 反向检验 | `python3 scripts/test_m8b_mutations.py` 单测判定逻辑和错误输出。另按需运行 `python3 scripts/check_m8b_mutations.py`，在临时副本逐项注入 14 个错误，核对变异前与还原后的正常结果。若 MoonBit 变更失败格式，先确认指定用例、断言和汇总信息，再更新判定逻辑 |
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

[当前 CI 配置](.github/workflows/stable_check.yml) 在 PR、推送到 `main` 或手动触发时运行。普通功能分支单独推送不会触发。Linux 已配置溯源负例、历史标签与 HEAD 的构建冒烟、双基线、负例、根包接口、源码调用方、预算对照、JS 探针、浏览器验收和两套变异判定单测。Linux 还会执行 `check_boundaries.py`、Wasm 和 Native 两次 `check_m8a.py`、Native 与 Wasm 的 `check_m8b.py`、`check_m8c.py` 对照、`test_measurements.py` 和 `check_measurements.py`。最后两项只运行比较器测试和[归档核验](benchmarks/m7/README.md#核验归档与新测量)。实际变异注入、覆盖率、扩展报告对照和完整基准计时仍需另跑。只有 `main` 的非 PR 检查全部通过后才会[部署工作台](.github/workflows/pages.yml)。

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
