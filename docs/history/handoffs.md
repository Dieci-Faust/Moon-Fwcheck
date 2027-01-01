> **截至 [v0.4.0](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.4.0) 的历史记录。** 当前任务见[路线图](../../ROADMAP.md)和[交接](../../agent.md)。下文的版本、授权和待办仅适用于各自记录日期。

# Moon-Fwcheck 开发交接

## 接手状态

**2027-01-01（UTC） · 主仓 v0.4.0 预发布交付。** 按用户授权，仅提交、推送主仓并发布 GitHub 预发布版，显式关闭 Latest。稳定版和 Mooncakes 仍用 `0.3.0`。见[本版验收](../pre040.md)、[最新进展](roadmap.md#最新进展)和[开发日志](../development-log.md)。下方“未推送”“待授权”与旧版本说明保留各轮当时情况。

**交付核对。** 第八、九轮原始验收树单独保存在 [85d12d7](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/85d12d785b3a4c9cba544c4ad84b0f8d381bfdcd)。升版后四端调试及发布、公开接口、范围对照、独立检查器与复建验证通过。[月赛提交验收](#月赛提交验收)以最终主线的精确 SHA 为准。最终提交、Actions、Pages、标签解引用和四件附件的下载复核记录随交付回复和本机 `_build/pre040-20270101/handoff.md` 提供。此版本不改变默认分区或计费方式。保留原始性能证据及所有试验目录。

**2027-01-01（UTC） · v0.4.0 基线复建。** [M21.6 复建工具](../../benchmarks/m216/rebuild_r8.py)现接受第九轮 [85d12d7](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/85d12d785b3a4c9cba544c4ad84b0f8d381bfdcd) 和仅更改版本的发布源码。两侧复建的第八轮 64 件 CLI 文件逐件一致。M21.6 共 14 项离线测试通过。实际复跑参见[操作说明](../../benchmarks/m216/focus.md#操作)，本机专项证据在 `_build/pre040-20270101/rebuild/`。

**2027-01-01（UTC） · 第九轮 M21.6 本地验收通过。** 先读[总路线图](roadmap.md#第九轮-m216-生产性能与月赛复验)、[一月贡献和两类性能证据](../m216.md)、[本次开发日志](../development-log.md#2027-01-01utc--codex--第九轮生产优化与月赛复验)。主仓保留三份生产文件的变更，64 件生产源码指纹为 `b7c5e79f3fcde8dd3d338835b2dc386c3bd0e464fab417f28fe2a87c6be4e058`。Windows 与 Ubuntu 四端调试及发布均通过，覆盖率 95.87%，11 位独立审查完成。第八轮基线可从第九轮[精确复建](../../benchmarks/m216/focus.md#操作)。短命令仍有波动。两条工具线已整合，下方“另验”属于专项交接时点。

**下一步以交付为主。** 保持第八、九轮工作树和全部证据。本机总交接在 `_build/r9-20270101/handoff.md`，实测的离线网页为 `_build/r9-20270101/demo/index.html`。最近线上主仓仍是第七轮 [7502020](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53131813866)。本轮未提交、推送或发布。若获授权，完整纳入两轮新增文件，推送后按[月赛提交验收](#月赛提交验收)核对精确 SHA 三平台和 Pages。只有主仓参赛。

**2027-01-01（UTC） · 第九轮 M21.6 短输入工具。** 在 `_build/r9-20270101/bench` 独立副本完成[进程内解析对照](../../benchmarks/m216/short.md)。原文固定为 M21.3 的 12 例，五个 UFW 查询共用同一对策略，另按 8 组不同文本汇总。Windows 通过四项单测、八进程冒烟和八种反例。正式测量由总负责人单独安排。见[专项日志](../development-log.md#2027-01-01utc--codex--m216-进程内短输入)与该副本 `_build/handoff.md`。

**2027-01-01（UTC） · M21.6 配对复验工具。** 在独立副本完成[原始输出与性能配对入口](../../benchmarks/m216/focus.md)。基线为第八轮验收的本地源码，64 件 CLI 文件组合摘要须与 `cec85d5a` 开头的记录一致。六个大例和四个短例正式方案共 720 次，Ubuntu 可再用 GNU time 独立复测 Native 360 次。本线同源 48 次冒烟通过。正式采集及生产取舍由总负责人另验。见[专项日志](../development-log.md#2027-01-01utc--codex--m216-配对复验工具)及本机 `_build/r9-20270101/focus/_build/handoff.md`。

**2027-01-01（UTC） · 第八轮 M21.5 本地验收通过。** 从[总路线图](roadmap.md#第八轮生产扫描优化)、[生产验收报告](../m215.md)和[本次开发日志](../development-log.md#2027-01-01utc--codex--第八轮生产扫描验收)接手。主仓工作树已启用逐行解析，准入复用原文标记。双侧通过预检时词法调用由 4 次变为 2 次。原接口保留，新增 [`parse_iptables_with_markers`](../m215.md#公开接口)。CLI 长报告先完整核对预算再分块写出。版本仍为 `0.3.9`，未提交、推送或发布本轮改动。下方各专项的待整合说明和第一批数据属于历史记录。

**复核与下一步。** 最终 64 件 CLI 源码摘要 `cec85d5ab1afcd281018cae78eebf9512cb1261188ceaed25205107e2df99cf2`。两平台四端调试与发布通过。12 位独立审查完成。大负载完整命令耗时中位降幅为 Windows Native 28.98%、Wasm 19.27%，Ubuntu Native 37.34%、Wasm 21.55%。[复跑方法](../../benchmarks/m215/performance.md)和[逐侧计数](../../benchmarks/m215/verification.md)都需要含第七轮提交的 Git 工作树，历史 M21.2–3 还需第六轮对象。保留所有原件，详见本机 `_build/r8-20270101/handoff.md`。先查短输入与预算中断例的峰值，再考虑进一步优化。最近一次线上验收对应第七轮 [7502020](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53131813866)。第八轮推送需另获授权，随后按精确 SHA 核对三平台和 Pages。

**2027-01-01（UTC） · 第八轮 M21.5 逐行词法器。** 独立工作树 `_build/r8-stream` 完成[词法实现](../../lexer.mbt)和[四项白盒](../../lexer_stream_wbtest.mbt)。调用方须在下一次读行前消费视图，纯错误行也返回。公开词法结果保留真实换行，四端调试与发布模式每组均通过 89,910 次旧版对照。详见[开发日志](../development-log.md#2027-01-01utc--codex--m215-逐行词法器)和本工作树 `_build/r8-stream/handoff.md`。此处仍用旧解析器，生产接入、计量及取舍由总负责人另验。

**2027-01-01（UTC） · 第八轮 M21.5 词法计数与报告对照已在 Windows 本机通过。** [复跑说明](../../benchmarks/m215/verification.md)及[专项日志](../development-log.md#2027-01-01utc--codex--m215-词法计数与报告对照)。从第七轮 `7502020` 与当前生产候选（CLI 摘要 `903f31b0` 开头）各建普通和计数版。31 组共 496 次调用，逐分区核对 Native 和 Wasm 的原始报告和退出码。108 对双侧通过预检时从 4 次变为 2 次，另 16 对中每个拒绝侧均为零次。

本线证据在独立工作树 `_build/r8-proof/_build/proof01/`，另查 `review01.log`。请整合 `benchmarks/m215/` 下的 `verify.py`、`test_verify.py`、`verification.md` 与本线两处交接。须同时采用历史线 `stage.git_sources` 及新生产词法器。若最终生产源码有变化，应对合并后的副本重跑。未测性能或托管 CI。

**2027-01-01（UTC） · 第八轮 M21.5 配对复验工具。** [运行说明](../../benchmarks/m215/performance.md)与[本线日志](../development-log.md#2027-01-01utc--codex--m215-配对复验工具)。从含 `7502020` 的 Git 工作树执行 `python -IB benchmarks/m215/run.py prepare $run --candidate .`。整合时带上历史线 `benchmarks/m212/stage.py` 的取源函数和新旧两版入口。采集、复验用同一目录的 `measure` 和 `review`。正式数据由总负责人在安静机器上另测。优先检查短例、千条密集和取反、万条共享链及中断例的逐组耗时与峰值。

本线证据保留在独立工作树 `_build/r8-perf/_build/`。同源冒烟 48 次、新旧工具 6 和 9 项测试、旧 Windows 三批和 Linux 一批只读复验通过。历史原件与冒烟均不能证明当前生产树的性能。

**2027-01-01（UTC） · 第八轮 M21.5 历史实验复建。** 在 `_build/r8-history` 独立工作树完成 [M21.2 取源](../../benchmarks/m212/README.md#固定双扫描源码)和 [M21.3 复核](../../benchmarks/m213/README.md#复跑)。构建和插桩单测需要完整 Git 仓库中的第六轮 `506d983`。缺对象或指纹不符会报错。已有结果可用 `--review` 从保留的源码副本复核。M21.1 仍默认核对工作树，M21.4 和生产代码未改。

Windows 复建两项历史实验的 12 个发布程序，528 次功能调用、离线复核和四个普通版 CLI 的范围回归均通过。见[本线日志](../development-log.md#2027-01-01utc--codex--m215-历史实验复建)及本工作树 `_build/r8hist/handoff.md`。整合时一并带上 `benchmarks/m21/measure.py` 的可选指纹回调。当前生产候选另验，本线没有性能结论，未提交或推送。

**2027-01-01（UTC） · 第八轮启动。** 先读[生产扫描优化计划](roadmap.md#第八轮生产扫描优化)和[本轮日志](../development-log.md)。第七轮线上 [7502020](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53131813866) 为本轮基线，四仓 34/34 已核对。本轮只开发主仓 M21.5，原始证据留在各自目录。新工作记录在本机 `_build/r8-20270101/`。

**2027-01-01（UTC） · 第七轮四仓主线交付，主仓准备 `v0.3.9`。** 先看[总路线图](roadmap.md#最新进展)与[本次开发日志](../development-log.md#2027-01-01utc--codex--第七轮主线交付与-v039-准备)。主仓版本、CLI 横幅和测试已同步。可下载预发布仍为 `v0.3.7`，稳定版和 Mooncakes 仍为 `0.3.0`。本次仅推送四仓 `main`，不建标签或 Release。下方“未授权”“未提交”等均为当时记录。

三个配套仓沿用验收件，见 [P22 a55ede6](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/commit/a55ede625b2829533bdee440604fda9bd32e2d20)、[M3.1 1ae98a1](https://github.com/Dieci-Faust/Moon-Netpol/commit/1ae98a1ff397723490f42c40d947b64b72430829) 和 [M4.6 d1db814](https://github.com/Dieci-Faust/Moon-Nftcheck/commit/d1db8146421a8c51d69653f9a03a4aea8e5b61dc)。四仓最终 SHA、Actions、主仓 Pages 部署及本地构建摘要随交付回复和本机 `_build/r7-push-20270101/handoff.md` 提供。复建一次扫描实验请用[指定的两份源码](../m214.md#从第六轮复建)。下一步先解决接口和共享链峰值问题，生产扫描与默认分区保持原样。

**2027-01-01（UTC） · 总负责人完成第七轮 [Ubuntu 专项补验](../r7-linux.md)。** 已按用户授权通过 `ssh home` 进行专项。两轮隔离内核对照 188 次符合预期。Ubuntu 四端调试与发布通过。M21.4 计量 1,872 次，另有 936 次 Native RSS 复验，跨平台原始输出一致。保留一次扫描隔离候选，优先查共享链峰值、接口边界和历史实验取源。本轮未提交或部署，下一轮未派单。下方保留初验时的状态和第六轮线上链接。

**本机交接。** 读 `_build/r7-linux-20270101/handoff.md`、[最新日志](../development-log.md)与[实测摘要](../../benchmarks/m214/linux.json)。原 Windows 清单绑定补验前的文件，新清单单列。保留远端私有目录、初次失败、原始流和本地取回件。旧实验室入口未变。此次为用户批准的专门样本，后续新实测另行安排。

**2027-01-01（UTC） · 总负责人完成第七轮四仓本地验收。** 从[最新进展](roadmap.md#最新进展)、[整合复验](../VERIFICATION.md#第七轮本地整合)和[第七轮开发日志](../development-log.md#2027-01-01utc--codex--第七轮四仓本地验收)开始。本机完整交接为 `_build/r7-kickoff-20270101/acceptance.md`。下文的“待测”“待整合”保留当时状态。线上主仓仍是 [506d98343c54f8d5d1aa404cac4bbb635700e73e](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53120899916) 和第六轮统一标签。版本与发布渠道未变。

- **主仓。** 独立工作树的 M25.3、M26.1 和配对工具已逐项移入主树。M25.3 检查器、白盒及域外拒绝已验。M26.1 只做实验。[一次扫描](../m214.md)仍是补丁加独立复建。根声明和历史实验均须另审，先看[三批对照](../../benchmarks/m214/README.md#第七轮正式测量)。保留所有独立工作树、原件、失败记录和新副本。
- **配套。** P22 以修复预览及输入复查后的双向记录和 `cli-guuq_kvm` 为准，Netpol 用 `_build/a7n10-2e74cf17/` 复核 68 项包，Nftcheck 用 `_build/m46-r7-nzivx3jh/handoff.log`。仅主仓参赛。
- **交付边界。** 未获本轮推送授权。后续须核对最终源清单，包括所有新增文件，按实际提交检查各平台、Pages 和标签解引用。未执行真实系统观测或真人跨机。M21.4 初次试验刷新默认构建下两份缓存索引，详情见日志。

**2027-01-01（UTC） · 第七轮 M21.4 独立性能复测准备。** [配对工具与复跑步骤](../../benchmarks/m214/README.md)已用第六轮相同源码验证流程。原工作树 `_build/r7-perf` 仍可提供基线源码。生产候选完成后，在新目录分别构建两套 release CLI，待并发任务停止再串行测量 26 个输入，随后离线复核。正式性能结论待测，不能使用冒烟耗时替代。记录见[开发日志](../development-log.md)。

**2027-01-01（UTC） · 第七轮 [M26.1 离线对照](../../benchmarks/m26/README.md)本地通过。** 在 `_build/r7-m26` 独立工作树以分离的 `506d983` 为基线，保留下方启动记录。排除例两序同给 13 步，来源优先确认新增 2 包，端口优先确认收回 2 包。端口优先在三例上的完整代表数依次为 11→8、16→16、6→12。复用内部节点不减免代表追踪，容量不足时丢弃候选，按来源优先无缓存重建。

[复跑说明](../../benchmarks/m26/README.md#复跑与独立核对)使用新目录。四端调试、发布各 5 项通过，每端核对 24 组构图、33,280 次逐点归属和 1,536 档预算。另验 22 项拒绝。证据在本工作树 `benchmarks/m26/_build/r7-506d983/`，取 `07-cross/` 四端原件和 `11-accepted/` 最终复跑。总负责人请整合 `benchmarks/m26/` 下 9 个顶层文件、本段和[本轮日志](../development-log.md#2027-01-01utc--codex--m261-切分顺序与子树复用)，不带构建目录。没有计时、生产接入或远端操作，待第七轮统一复审。

**2027-01-01（UTC） · [第七轮 M25.3 本地复验通过](../VERIFICATION.md#m253-单层用户链复验)。** 我在独立工作树 `_build/r7-m25`、detached HEAD `506d98343c54f8d5d1aa404cac4bbb635700e73e` 上完成本线候选，保留五份启动改动。只改独立复核、测试、工作流步骤说明与文档。未改生产求值、接口或 M21、M26。总负责人尚需整合及交叉复审。

- **入口。** [四文件命令](../m25.md#从一份报告开始)默认全局。仅 INPUT 可普通跳入一层，子链可显式或链尾返回。7 步时 81 未知，8 步才证实新增。单侧 2 步时 80 未知，81 仍可在第 5 步证实新增。不得用足额轨迹补未知。
- **验收。** [专项手算](roadmap.md#m253-专项手算与反例)与[开发记录](../development-log.md#2027-01-01utc--codex--m253-单层用户链独立复核)。黑盒 23 组，Native 与 Wasm 201 对正例四文件相同，另有 8 对拒绝例。四端调试与发布通过，8 份接口正文一致。证据见本工作树 `_build/r7m25/handoff.md`。
- **整合。** 保留新增未跟踪的 [m25_chains_wbtest.mbt](../../internal/verify/m25_chains_wbtest.mbt)。合并三个 M25 脚本、三平台工作流两处步骤名、手册、验收总览和本线三处交接记录，勿覆盖其他线进展。合并后用实际候选重跑本页 M25 命令。尚未暂存、提交或推送，本次无远端 CI 或 Pages 结果。

**2027-01-01（UTC） · [第七轮 M21.4 隔离候选](../m214.md)。** 基于第六轮 `506d983`。本机先看 `_build/r7-kickoff-20270101/m21-ready.md`，性能线取 `_build/r7-m214-20270101/pair-02/candidate`，CLI 源码摘要以 `82ca6be6` 开头。主树保留五份启动记录、原生产实现、版本和 CI。复建需保留新增的 `benchmarks/m214/` 三份文件、[准入测试](../../internal/verify/m214_wbtest.mbt)及专项交接。

- **复验。** `python -B benchmarks/m214/candidate.py _build/m214-pair` 后运行 `python -B benchmarks/m214/verify.py _build/m214-pair _build/m214-proof`，两个路径均须全新。496 次功能调用通过，双侧扫描 4→2，四端调试与发布、M12 双端、M25.2 黑盒及 75 对重建均通过。新旧调用方和错误归属见[开发日志](../development-log.md#2027-01-01utc--codex--m214-同步回调隔离候选)。
- **未合入。** 原接口检查在主树副本通过，候选多一条 `inspect_iptables` 声明，两个原门槛均拒绝。M21.2 和 M21.3 历史插桩须从 `original/` 或原主树运行。直接指向候选时两项锚点检查失败。独立性能线需复核短输入和长共享链峰值，总负责人再评审接口、版本和历史任务取源。未改门槛，未暂存或推送。

**2027-01-01（UTC） · [第七轮启动](roadmap.md#最新进展)。** 第六轮四仓 41/41 项已通过，注释标签 `checkpoint-2027-01-01-r6` 与各仓主线对齐。主仓 [506d98343c54f8d5d1aa404cac4bbb635700e73e](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53120899916) 三平台与 Pages 部署 9003010160 成功。本机终验见 `_build/r6-checkpoint-20270101/handoff.md`。下方保留各阶段记录。

第七轮优先做 M21.4 解析与准入共用扫描。M25.3 单层用户链和 M26.1 离线基准分别在独立工作树进行，性能复测用独立副本。各负责人保留总仓启动记录，写自己的手算、验收、专项交接与日志。启动材料和工作树位置见本机 `_build/r7-kickoff-20270101/handoff.md`。本轮只做本地开发，未授权推送或新的内核实测。

**2027-01-01（UTC） · 第六轮授权推送与回溯。** 本轮对应 [M25.2](../VERIFICATION.md#m252-双分区复验)、[P21 aa4850b](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/commit/aa4850bcea958437f514283c31a3a8bb49e029d9)、[M2.6.5 af6d038](https://github.com/Dieci-Faust/Moon-Netpol/commit/af6d038f5a1d9b4b1aaea85da60ded3cd1984ed0)、[M4.5 6e34759](https://github.com/Dieci-Faust/Moon-Nftcheck/commit/6e34759c3dbc5c927687cf5ffa5328fb02954384)。跨仓统一回溯标签为 `checkpoint-2027-01-01-r6`。推送前已逐文件核对 977 份工作树文件与 138 项产物及日志摘要，另补总仓的推送记录。各仓以实际 main 提交和注释标签的解引用为准。最终四仓 SHA、Actions、Pages 与标签复测结果另存本机 `_build/r6-checkpoint-20270101/handoff.md` 和交付回复。下文“未提交”等描述保留对应阶段的状态。仅主仓参赛，版本及发布渠道不变。

**2027-01-01（UTC） · [第六轮四仓本地验收通过](../development-log.md#2027-01-01utc--codex-总负责人--第六轮四仓验收)。** M25.2、P21、M2.6.5、M4.5 已完成十二位独立审查者交叉复核。验收报告、四仓文件清单和最终包摘要在本机 `_build/r6-accept-20270101/handoff.md`。Playgrounds 请取其仓内 `_build/p21-e1e2c6d/accepted/`，旧的 `final/` 留作对照。已用主仓检查器对新包三档样例复算。

四仓均保留第五轮 HEAD 和空暂存区。后续获明确授权再提交和推送，核对 7 个新增文件均已包含，按各仓精确 SHA 验证全部作业与主仓 Pages，再打回溯标签。第五轮的 41 项通过仅是基线。无新一轮指派、版本发布、内核测试或集群操作。

**2027-01-01（UTC） · [第六轮 M25.2 本地验收通过](../VERIFICATION.md#m252-双分区复验)。** 本仓 `main`、HEAD 和 `checkpoint-2027-01-01-r5^{}` 仍指向 `55510efafe9d42432522c46db1a07a188a99b106`。[Actions 53112551313](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53112551313) 属于第五轮。保留下面的启动记录和总负责人的路线图、日志原文。第六轮尚未暂存、提交或推送。

- **复核入口。** [四文件检查器](../m25.md)默认全局，局部显式用 `--partition local`。4 格 20 步时全局耗 14 步、4 包未知，局部耗 13 步、4 包收回。6 格 17 步全局已收回 2 包，另 2 包未知。07–09 触发整对全局回退，双分区均通过不能说明当时使用了哪种选项。
- **复验结果。** `python -IB scripts/test_m25.py -v` 通过 19 组，`python -IB scripts/replay_m25.py --rebuild` 复验三档原件、每端 21 个旧边界和双分区 24 个新场景。留存 75 对报告一致。四端调试和发布通过，8 份接口正文无变化。手算与独立抽查见[本轮日志](../development-log.md#2027-01-01utc--codex--m252-单链双分区独立复核)。
- **交接。** 新增未跟踪文件 [internal/verify/m25_partition_wbtest.mbt](../../internal/verify/m25_partition_wbtest.mbt) 需随候选保留。证据在 `_build/r6-m25-20270101/`，复审在 `_build/r6-m25-review/`。后续跨仓复核见上方总验收记录。后续如扩展用户链，应先明确调用、返回与分区回退的独立预期。生产 API、默认网格、预算、格式和版本保持原样，未引入词法试验。

**2027-01-01（UTC） · [第六轮启动](roadmap.md#2027-年第六轮目标)。** 第五轮四仓 41 项均已通过。主仓 [55510ef](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53112551313) 三平台和 Pages 部署 9002071945 与 `checkpoint-2027-01-01-r5` 对齐。主仓接 M25.2，先按[八包对照](roadmap.md#两种分区的八包对照)复核分区不同的输入。Playgrounds、Netpol、Nftcheck 分别接 P21、M2.6.5、M4.5。总负责人已写本节、总目标和[启动记录](../development-log.md#2027-01-01utc--codex--第六轮四仓启动)，主仓开发时保留三处已有改动。仅本地开发，推送另行授权。

**2027-01-01（UTC） · [第五轮四仓提交前验收](../development-log.md#2027-01-01utc--codex--第五轮四仓提交前验收)。** 主仓三平台 CI 已加入 [M25.1 黑盒测试和双端重建](../../.github/workflows/stable_check.yml)，Nftcheck 已加入 M4.4 双端测试、手算报告对照与根包排除检查。四仓本地复验通过。配套仓提交见[总路线图](roadmap.md#2027-年第五轮目标)。第五轮源码回溯标签为 `checkpoint-2027-01-01-r5`，推送后以各仓同一 SHA 的作业、主仓 Pages 和标签指向为准。未升级已发布包。

下一轮优先复核两种分区确实不同的单链输入。新任务先更新总路线图，再分仓指派。保留旧工作流记录、试验副本和原始证据。

**2027-01-01（UTC） · [第五轮四仓接手与十二人复审](../development-log.md#2027-01-01utc--codex--第五轮四仓接手与十二人复审)。** 四个开发会话均已交付本地候选，未提交。四仓本地 main 仍在 `checkpoint-2027-01-01-r4`，第四轮 41 项成功记录仅适用于该基线。主仓三份原始报告已重新核对，配套仓 P20、M2.6.4、M4.4 的本地产物与交接相符。保留工作树和全部原件。

**接下来**先核对主仓三个新脚本与 [M25 手册](../m25.md)等四仓共 14 个未跟踪文件。现有 CI 尚未直接运行 M25.1 和 Nftcheck 的独立 M4.4 模块。建议先补这两处验证，再按授权进行提交与远端验收。新一轮先更新[总路线图](roadmap.md)，再安排分工。未启动第六轮或新增实机试验。

**2027-01-01（UTC） · [第五轮 M25.1 本地验收通过](../VERIFICATION.md#m251-小域证据复验)。** 接手先看[使用说明与语法](../m25.md)和[本轮日志](../development-log.md#2027-01-01utc--codex--m251-独立小域证据检查器)。本地 `main` 与注释标签 `checkpoint-2027-01-01-r4` 仍指向 `bedaaf376e31b25938e2f1f6be2b49e9dc437f0a`。[已通过的 Actions](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53106575454) 对应第四轮。第五轮是工作区候选，保留新增的三个脚本和 `docs/m25.md`，未暂存、提交或发布。

- **只用 Python 3.10+** 运行 `python -IB scripts/replay_m25.py`。07–09 各 32 个组合，累计已判 46、未知 50。格 3 在第 13 步首次新增放行，格 5 在第 20 步首次收回。检查器可和四份原件单独带走，固定标签为 `before.v4`、`after.v4`。标签不能证明原文身份。
- **净副本复验** 用 `python -IB scripts/test_m25.py -v` 和 `python -IB scripts/replay_m25.py --rebuild`。12 个正例、79 个拒绝例通过。Native、Wasm 双分区共 12 份输出与固定报告逐字节相同，每端另验 21 组。四端调试与发布通过，接口正文不变。保留原构建、原始证据与旧验收，生产 API、预算、分区和格式不变。
- **下一步** 先在单链上选取真正不同的局部网格，明确独立复核分区所需的外部参数，再考虑用户链与返回。M25.1 限定 IPv4 TCP INPUT、全局网格、单侧最多 32 条和 4,096 个组合。未合入词法优化。其他三仓仍按[第五轮分工](roadmap.md#2027-年第五轮目标)自行验收。远程与真实网络操作需另行安排。

**2027-01-01（UTC） · [第四轮十二人复审](../development-log.md#2027-01-01utc--codex--第四轮四仓复审与第五轮目标)。** 四仓回溯点 `checkpoint-2027-01-01-r4`。接手先看[第五轮目标](roadmap.md#2027-年第五轮目标)与[主仓验收](../VERIFICATION.md#第四轮离线复验)。主仓接 M25.1 小域证据独立检查，另外三仓分别接 P20、M2.6.4、M4.4。保留两批测试机原件、旧 WSL2 记录与全部既有构建。新工作仍限本地，未授权发版。

- [本地复核](../../scripts/linux_lab/README.md#只复核本地归档)用 `python -IB scripts/linux_lab/client.py review all`。两个版本各四份压缩包通过。单项只需该仓固定来源，Docker 仅查日志。M10 六轮的同一组 240+8 项逐 ID 一致。WSL2 的三次读表状态共 1,488 次未知，例外只适用于固定原件。没有压缩包时可用 `review wsl`，其余项保留未验。31 项离线回归不依赖私有归档。
- [M22.3](../../benchmarks/m22/README.md#m223-共享后缀)用 `moon test internal/verify --filter 'M22.3*' --target all --deny-warn`。四端调试和发布分别通过 4,608 次对照。52、60 步的两个同费反例均保留第 1、3 条编辑，逐条删除已验。生产 API、报告、上限、默认分区保持原样。
- 后续可在另行安排的环境中重采带读表状态的 WSL2 记录，另存来源及摘要，保留现有两轮。图性质可继续扩展到更多合流层次与种子。M21 词法复用和 M26 都未进入生产。未连接测试机、访问真实集群或留出集，未操作远端或核对本轮 CI。

**2027-01-01（UTC） · [十人复审](../development-log.md#2027-01-01utc--codex--第三轮四仓复审与第四轮目标)与[第四轮目标](roadmap.md#2027-年第四轮目标)。** 四仓源码回溯标签为 `checkpoint-2027-01-01-r3`，注册表与 Release 保持原样。主仓先做原生 Linux 证据的固定版本离线复核与 M22.3，配套三仓分别做 P19、M2.6.3、M4.3。核对各自基线和真实文件，保留原始归档，后续新任务仅限本地。主仓 M21.3 汇总恢复与 M22 同因缩减复审结果见[验收总览](../VERIFICATION.md#m213-词法复用与-m222-用户链)。

**2027-01-01（UTC） · [原生 Linux 测试机](../../scripts/linux_lab/README.md)已部署并通过[两批验收](../development-log.md#2027-01-01utc--codex--原生-linux-测试机部署与复核)。** 普通 SSH 账户使用 `~/moon-lab/lab status` 查看，`start all` 新建四项串行任务，按 ID 取回并在本地复核。M10.2 的 240 个合成查询在原生 Linux 重建四轮均一致，Playgrounds 28 个可比查询和 5 个对照通过，Nftcheck 的 28 项工具检查符合预期。Docker 自检通过。原 WSL2 归档保留。尚无 nftables 逐包对照或 Netpol 集群验收。不要将固定测试输入当作当前未发布业务代码的验收。

**2027-01-01（UTC） · [Docker 接入检查](../development-log.md#2027-01-01utc--codex--docker-接入检查)。** 普通 SSH 账户无需 sudo 即可访问本机 Docker 29.10.2。仅核对服务连接，未创建容器。M10.2 仍使用独立网络命名空间。

**2027-01-01（UTC） · [原生 Linux 权限复测](../development-log.md#2027-01-01utc--codex--原生-linux-权限复测)。** [首次预检](../development-log.md#2027-01-01utc--codex--原生-linux-接入预检)的命名空间阻塞已解除。Ubuntu 24.04.5 LTS 普通账户通过 [M10.2 探针](../../benchmarks/m10/probe/probe.py)的 8 项双栈回环校准，隔离环境内 nftables 规则读写也通过。当前路径不需要免密 sudo 或虚拟机。正式的 240 项双轮对照尚未在该机运行，[既有归档](../m10-pilot.md)仍来自 WSL2。

**2027-01-01（UTC） · [第三轮主仓本地验收通过](../VERIFICATION.md#m213-词法复用与-m222-用户链)。** [M21.3](../../benchmarks/m213/README.md) 在隔离候选中把两侧共四次扫描减至两次。2,080 次串行调用，独立复核 1,820 次归属和 26 条非法输入诊断。万条取反全局在 Native / Wasm 的配对时间比分别为 0.764 / 0.870。短输入有 25/48 组未降，万条共享链局部 Wasm 峰值工作集中位数上升 6.66 MiB。临时跨包函数只在副本，生产源码与接口保持原样。[M22.2](../../benchmarks/m22/README.md#m222-用户链) 通过 1,728 次用户链隔离对照，覆盖共享目标、普通调用、goto、显式和隐式返回、预算及同格异因重放。见[本轮日志](../development-log.md#2027-01-01utc--codex--m213-词法复用与-m222-用户链)。基线 `edc4929` 加工作区成果，保留 M19、M21.1、M21.2、M22 首批及其他三仓分工。未提交或发布。

**2027-01-01（UTC） · [四仓十人复审](../development-log.md#2027-01-01utc--codex--四仓十人复审与第三轮分工)后转入[第三轮](roadmap.md#2027-年第三轮目标)。** 主仓已补 M21.2 历史表校验与 M22 同格中断缩减回归，复跑见[验证总览](../VERIFICATION.md#m212-阶段成本与-m22-链隔离)。主仓接 M21.3 隔离词法复用试验与 M22.2 用户链性质，Playgrounds 接 P18 选点恢复，Netpol 接 M2.6.2 全端口比较，Nftcheck 接 M4.2 匿名端口集合。保留各自工作区及原始候选。未发布的源码不能用同版本号的旧二进制代替。

**2027-01-01（UTC） · [Netpol 与 Nftcheck 已分别接单](../development-log.md#2027-01-01utc--codex--netpol-与-nftcheck-并行指派)。** [并行目标和验收样例](roadmap.md#netpol-与-nftcheck-并行任务)已写入总路线图。Netpol 从 0.2.0 开始做 M2.6.1 指定查询的双版比较。Nftcheck 从 0.1.0 开始核对 M3.4 发布与联合回放记录，并实施 M4.1 单个 TCP 目的端口闭区间。两项均处于开发阶段。接收时分仓核对各自的路线图、专项验收、`agent.md` 与开发日志，现有发布版、主仓和 Playgrounds 的任务不变。

**2027-01-01（UTC） · [M21.2](../../benchmarks/m212/README.md) 与 [M22 首批](../../benchmarks/m22/README.md)已在主仓本地通过。** 基线 `edc4929` 加工作区改动。两端两分区 672 次串行调用，独立复核 1,792 次逐包归属。每侧万条取反同给 8,020 步，`global` 判完 36/64，`local` 判完 64/64。足额时后者少用 4,012 步但进程中位数没有下降。万条共享链局部回退，长报告生成是主要成本。[三链属性](../../internal/verify/m22_isolation_wbtest.mbt)通过 2,688 次隔离对照，合成费用错误由四条缩至一条。四后端调试、发布均通过，Wasm 行覆盖率 95.67%。[验收](../VERIFICATION.md#m212-阶段成本与-m22-链隔离) · [开发记录](../development-log.md#2027-01-01utc--codex--m212-阶段成本与-m22-链隔离)。保留首轮 13 份文件、原始数据和 M19 本地成果。P17 仍由 Playgrounds 负责。未提交、未发布。

**2027-01-01（UTC） · [六人交叉复审与第二轮目标](../development-log.md#2027-01-01utc--codex--六人交叉复审与第二轮目标)。** 主仓 M21.1、M23 首批样本和 Playgrounds P16 本地候选通过交叉复核。主仓已补轮换、环境与真值顺序检查，保留 [M21.1 基线](../../benchmarks/m21/reference.json)和 13 份尚未跟踪的基准文件。接手先读[第二轮目标](roadmap.md#2027-年第二轮目标)。主仓负责 M21.2 和 M22 首批，Playgrounds 负责候选打包检查和 P17 选中包复算。两仓均保留现有未提交改动，交付时各自更新路线图、专项交接、`agent.md` 与最新日志。未安排远端操作。

**2027-01-01（UTC） · [M21.1 与 M23 首批样本](../../benchmarks/m21/README.md)已完成本地验收。** 15 组输入、双端双分区，360 次串行进程测量。每侧万条规则时，稀疏组共享 10,014 步，全局判完 6/16，局部判完 16/16。全失配组的每侧 10,000/10,001 步边界已纳入[回归](../../benchmarks/m21/workloads.py)。[独立 MoonBit 真值](../../benchmarks/m21/oracle/main.mbt)覆盖 4,384 个点，按预算与分区核对 8,896 次归属。三档排除例与[共用验收样例](roadmap.md#共用验收样例)一致。见[开发记录](../development-log.md#2027-01-01utc--codex--m211-与-m23-首批样本)与[固定摘要](../../benchmarks/m21/reference.json)。接手先用新目录跑 `python -B benchmarks/m21/run.py --check --warmups 0 --rounds 1 --output _build/m21-replay`。下一轮按[路线图](roadmap.md#基准与逐包对照)处理 M21.2 和 M22。P16 分工不变，未启动生产分区改造。

**2027-01-01（UTC） · [两仓交叉审查通过](../development-log.md#2027-01-01utc--codex--两仓交叉审查与首轮目标)，转入[第一轮目标](roadmap.md#2027-年第一轮目标)。** 主仓负责 M21.1 性能基线与 M23 首批独立对照，Playgrounds 负责 P16 双向变化证据和小域矩阵。按[共用样例](roadmap.md#共用验收样例)分别记录新增与收回放行的首次确认，保持未知区域和现有报告顺序。两个任务均按本地交付，结束时各仓亲自补验收或交接说明、`agent.md` 与开发日志。保留已有未提交改动，未安排 GitHub 议题或发布操作。

**2027-01-01（UTC） · [M19 主仓 Wasm 候选预演](../development-log.md#2027-01-01utc--codex--m19-主仓-wasm-候选预演)已通过。** [构建脚本](../../scripts/build_release.py)用同一源码归档的检查和样例直接复验暂存的 `main.wasm`。仓外 `0.3.8` 模拟提交 `4c54a5011308b01af9527b974d32177151e52d43`，Wasm SHA-256 为 `7ed8ae6031f42b73960568ce818612b3402754a7c5f600c709e8e0d3bc795d0c`。本机可运行 `python -I "$env:TEMP\fw-m19-aa9fd05f\verify.py"`，临时目录可能被清理。联合验收请按该摘要核对候选，保留 `examples/compare/` 正斜杠相对路径。主仓仍为 `edc4929` 加未提交改动，真实 [v0.3.7](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.7) 不支持此查询。配套包已联合复验，正式升版及发布待后续处理，#19、#25 仍开放。获授权后以正式源码提交重新构建，按[月赛提交验收](#月赛提交验收)核对同一 SHA。

**2027-01-01（UTC） · [原子谓词与切分顺序试验](../development-log.md#2027-01-01utc--codex--原子谓词与切分顺序试验)。** 建议先给 M21 增加小域逐包对照，再评估 M26 的顺序选择。[32 包样例](../../examples/range-demo/README.md#同一个首差两个变化方向)的现有 `local` 为 12 格、41 步，先切目的端口的离线模拟为 8 格、25 步，首次发现的变化方向也不同。[M16.5](../../benchmarks/m165/README.md) 的 24 种轴序模拟则均为 16 格。保留现有[覆盖顺序检查](../../internal/verify/comparison.mbt#L517-L556)和[整格复核](../../internal/verify/comparison_uniform.mbt#L81-L111)。这是研究建议，未修改生产分区、排期或 M19 两仓分工。

**2027-01-01（UTC） · [M19 两仓分工](../development-log.md#2027-01-01utc--codex--m19-两仓分工)完成本地验收。** 主仓候选 `main.wasm` 与 Playgrounds 离线包[联合复算通过](../development-log.md#2027-01-01utc--codex--两仓交叉审查与首轮目标)。现有下载、标签和议题状态保持不变。

**2027-01-01（UTC） · [四仓交接与 M19 复算](../development-log.md#2027-01-01utc--codex--四仓交接与-m19-复算)。** 主仓本地与远端 `main` 均为 [`edc4929`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/edc4929a51e2c5f88b28d604b37c9fb2abff3743)，[Actions #103](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52945083431) 三平台及 Pages 全绿。用该提交重建的 Wasm CLI 逐字节复现 Playgrounds v0.12.0 的四份 M19 报告，预发布版 v0.3.7 拒绝同一查询。建议下一次预发布提供支持 M19 的 CLI、保留相对路径的 UFW 原件和复验命令，稳定版 0.3.0 保持不变。主仓 #19、#25 已有验收记录，议题仍开放。发版和关单待授权。

**2026-12-31（UTC） · [工作台演示入口](../../web/README.md#评委-3-分钟验收捷径)已更新。** 顶栏「3 分钟演示」在 460 像素及以下显示为「演示」，窄屏可直接进入第 4 包。普通双版对比首次打开和重置仍从第 1 包开始。「使用说明」提供可选的主仓、扩展与生态链接。见[按钮评估](../development-log.md#2026-12-31utc--codex--在线工作台按钮评估)及[实现与复验](../development-log.md#2026-12-31utc--codex--工作台演示入口与在线资料)。[`4ccaab4`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/4ccaab49d4545a8c6ee843d503893f1feb95a98d) 的 [Actions #102](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52940834342) 仅对应上一基线。推送后按[月赛提交验收](#月赛提交验收)核对新提交和线上按钮，结果随交付回复提供。

**2026-12-31（UTC） · 评审动图已更新。** [中英文首页共用的 GIF](../images/ssh-replay.gif) 保留网页段，VS Code 段已用 Playgrounds `v0.12.0` 正式扩展和同版试用包[重新录制](../development-log.md#2026-12-31utc--codex--重录-vs-code-回放)。点「打开回放报告」加载 `moon-fwcheck-replay/replay.json`，展开第 4 条。两栏首次分歧均为第 6 行，停止位置为第 6、8 行。后续更新演示时同步检查画面、扩展、下载和安装入口。最终提交按[月赛提交验收](#月赛提交验收)核对三平台和 Pages。

**2026-12-31（UTC） · Playgrounds 扩展兼容性。** [中文](../../README.md#评委-3-分钟验收捷径)和[英文](../../README.en.md#three-minute-review)的可选复核均使用 `v0.12.0`，已将安装入口固定到[下载链接已同步的指南](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/0d9341fd2029d4b822ca149dc87d8d41e8e94869/docs/replay.md#在-vs-code-中复核)。与 `v0.8.0` 的三套示例[交叉复验通过](../development-log.md#2026-12-31utc--codex--playgrounds-新旧试用包交叉复验)。两版扩展都内置 `moon_fwcheck@0.3.0`。后续更新试用包时核对安装指南中的 ZIP 链接和实际演示。按[月赛提交验收](#月赛提交验收)核对最终提交。

**2026-12-31（UTC） · 双语 README 评审入口与配套生态。** [中文](../../README.md#评委-3-分钟验收捷径)和[英文](../../README.en.md#three-minute-review)均在表格前提供跳转，验收从主仓的浏览器演示开始。只有 Moon-Fwcheck 参赛，四仓六包表格仅作生态展示。[生态边界](../ecosystem.md)列明下游职责。Playgrounds `v0.12.0` 可查看和筛选 M19 报告，复算仍需同版 CLI。下方 `0.11.1` 的限制仅适用于旧版。见[版本核对](../development-log.md#2026-12-31utc--codex--双语-readme-配套生态)与[评审入口复验](../development-log.md#2026-12-31utc--codex--评审入口与推送验收)。推送后按[月赛提交验收](#月赛提交验收)核对同一提交的三平台及 Pages，结果随交付回复提供。

**2026-12-31（UTC） · [M19 固定连接状态 #19](../m19.md)交付。** 已完成[外审修正](../development-log.md#2026-12-31utc--codex--m19-选择器修复与回归)和[四项本地验收](../VERIFICATION.md#m19-固定连接状态复验)。四后端调试与发布通过，Wasm 行覆盖率 95.77%。按[月赛提交验收](#月赛提交验收)核对同一提交的三平台和 Pages，结果随交付回复提供。本次不关单、不发版。

**审查版本。** 维护者转交的 Gemini 与 DeepSeek 报告针对修正前的 43 个文件。见[独立复审](../development-log.md#2026-12-31utc--codex--m19-独立复审与外审复现)和[修正后验证](../VERIFICATION.md#m19-固定连接状态复验)。本机 `_build/audit19/` 保留原材料，后续以当前工作区为准。

**2026-12-31（UTC） · M19 配套兼容性。** [UFW 样例](../m19.md)的默认报告带 `ctstate` 时，本地 Playgrounds 0.11.1 的 VS Code 报告读取器拒绝打开。省略状态的对照可打开，但结论变为未知。建议在配套仓分别处理校验、显示和复算，不能删掉状态来兼容旧版。见[复现记录](../development-log.md#2026-12-31utc--codex--m19-报告兼容性与下一步建议)。配套仓适配另行处理。

**2026-12-30 · [M19 固定连接状态 #19](../m19.md)完成本地实现和[四项验收](../VERIFICATION.md#m19-固定连接状态复验)。** `compare-range` 可给出一个 `ctstate`，用相同的 `--ctstate` 在两侧 `trace` 回放。UFW 样例仅 `RELATED` 从放行改为丢弃。四后端调试及发布通过，仓外 Wasm 行覆盖率 95.76%。当时仅完成本地验证。`v0.3.7` 不含此改动。

**2026-12-30 · 预发布验收。** 远端 `main` 与 `v0.3.7` 标签均指向 [`9a8fff8`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/9a8fff8329e2f4e156ed7740cd0e89a836b35e8b)。[Actions #99](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52649634297) 三平台和 Pages 均通过。[#25](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/25) 四项已有[验证记录](../VERIFICATION.md#可选步骤去重复验)，议题仍开放。该运行仅覆盖预发布基线。

**2026-12-30 · [v0.3.7 GitHub 预发布](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.7)。** 本次发布范围从 `v0.3.5` 扩展到双栈与三链比较、局部切分、[演示](../../examples/range-demo/README.md)及[可选紧凑报告](../../benchmarks/compact/README.md)。保留 Latest 和 Mooncakes `v0.3.0`。按[月赛提交验收](#月赛提交验收)核对标签指向的 `main` 提交。构建 SHA、三平台和 Pages 运行链接及四个附件以预发布记录为准。见[复现方法](#历史版本与恢复点)。

**2026-12-30 · [#25 可选步骤去重](../../benchmarks/compact/README.md)完成本地原型、独立复审及外审修正。** `compare-range --format compact-json` 以 `fwcheck-range-steps-v1` 表示，默认仍为内联步骤。七组基准中四组缩小、三组变大。两种格式各自限制为 16 MiB，均保留完整证据。见[复验与审查](../VERIFICATION.md#可选步骤去重复验)。2026-12-30（UTC）已按 [DeepSeek 外审复核](../VERIFICATION.md#步骤去重外审复核)收紧独立展开并补齐回归。在本机 Git 有基线时，可用 `python benchmarks/compact/run.py --check-baseline` 从 `28f81c4` 独立重建七组对照。

**2026-12-29 · [范围变化演示 #26](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/26)已推送。** [`28f81c4`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/28f81c4b883130370c299ee9fdaa522ceb105361) 的 [Actions #98](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52556945695) 已通过 Windows、macOS、Linux 和 Pages，仅覆盖 #26 及此前改动。对照旧版未发现 CLI、公开接口或 Playgrounds P15 读取回归。已修复演示脚本的导出时序、M9 证据核对及归档标识检查。见[样例](../../examples/range-demo/README.md)和[回归记录](../VERIFICATION.md#演示对既有功能的影响)。保留默认报告作为 #25 的对照。CLI 基线为 [M16.5 `b52bb1b`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/b52bb1b7144af975547a2060c005b03c9b79d917)，[Actions #97](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52548705396) 三平台与 Pages 的成功只对应该基线，#24 已关闭。已于 2026-12-29（UTC）勾选全部四项验收并按完成关闭 #26。

**2026-12-29 · [M16.5 源地址取反](../../benchmarks/m165/README.md)已实现。** [四项本地验收](roadmap.md#m165-源地址取反)、[独立复审](../VERIFICATION.md#m165-独立复审)和[提交前复核](../development-log.md#2026-12-29utc--codex--m165-提交前复核与交付)均通过。相对 M18 基线 `386e411`，取反样例在 `--partition local` 下用 16 格、90 步判完 4,096 包，首差索引 11。默认全局保留原结果。交付 SHA 与三平台、Pages 验收见 [#24](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/24)。本轮不发版。

**2026-12-29 · M18 已交付。** [`386e411`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/386e411c9cdebaacb054f087d2387673b885abc1) 的 [Actions #96](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52540072613) 三平台和 Pages 全部通过，#18 已按完成关闭。已给 Playgrounds 准备[只读导入建议与本地样例](../development-log.md#2026-12-29utc--codex--playgrounds-范围报告接入建议)。后续的 [P15 源码](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/ec404a616b41fc8088d7f7bca958220bfe47c1c5/README.md#打开范围比较报告)已支持打开外部范围报告。

**2026-12-29 · [M18 内置链入口选择](../m18.md)已实现，四项本地验收与[定向复审](../development-log.md#2026-12-29utc--codex--m18-定向复审)通过。** `compare-range` 的 JSON 查询可设 `chain` 为 `INPUT`（默认）、`OUTPUT`、`FORWARD`，按方向提供 `inIface` 和 `outIface`。见[四后端与进程对照](../VERIFICATION.md#m18-入口选择复验)和[自审发现和修复](../VERIFICATION.md#自审中的两个反例)。保留 `Standalone` 对独立测试轨迹的 `INPUT` 约束，正常比较和写出均按查询入口复核。交付提交及三平台、Pages 的运行链接见 [#18](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/18)。本轮不发版。

**[M22–M26 研究计划](roadmap.md#独立验证与算法优化)。** M23 的首批样本随 M21.1 验收，M22 已有三链属性和同因缩减。独立检查器、形式化证明和切分策略搜索仍待研究。M 编号与 GitHub 议题号独立。

**2026-12-29 · [数学工具调研复核](../development-log.md#2026-12-29utc--codex--数学工具调研复核)。** 本机 RC3 的 `moonbitlang/core/quickcheck` 已能按种子测试并缩减反例。M18 已有手算预期，后续可沿用 [M13 的逐包记录](../m13.md#复现与导出)，分开保存独立答案与每种预算、分区的运行结果。保留[前序规则整格失配检查](../../internal/verify/comparison_uniform.mbt#L81-L111)。本次仅临时试验，项目未新增依赖。

**2026-12-29 · [优化评估与复现样例](../development-log.md#2026-12-29utc--codex--范围比较优化评估)。** 基线 `126fcbd` 的三链样例在分区前即停止，M18 已解除这个限制。M16.5 已用两种域内等效的来源条件复测 `local` 的取反回退。主仓已用三档预算核对双向变化和未判定组合。追踪步骤去重只做了离线体积试验，未改变命令、格式或排期。

**2026-12-29 · `main` 已交付 M16.3 至 M16.4.4。** 本地与远端核对到同一提交 [`126fcbdc0c501ceeee273eef8a10acb490670681`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/126fcbdc0c501ceeee273eef8a10acb490670681)。[Actions #95](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52483036090) 的 Windows、macOS、Linux 和 Pages 部署均通过。见[提交前复验](../development-log.md#2026-12-29utc--codex--m163-至-m1644-推送验收)与[交接实测](../development-log.md#2026-12-29utc--codex--m18-入口选择交接)。当时的预发布版为 `v0.3.5`，正式版为 `v0.3.0`。

**分区选择已完成。** `compare-range` 默认 `global`，可显式选 `--partition local`。在 [15 组同机对照](../../benchmarks/m164/selection.md)中，局部切分有 12 组增加已判覆盖、3 组持平。密集样例同为 768 步时，局部已判 13,824 包，全局已判 1,024 包。长路径的局部报告可能先超过 16 MiB。根包、旧库调用、单表 `verify` 和报告格式不变。复现时参照[范围证据复核](../m16-evidence.md)、[独立差分](../../benchmarks/m164/differential.md)及[四后端复验](../VERIFICATION.md#m1644-分区选择复验)。

**2026-12-30 · [议题顺序](roadmap.md#赛前与赛后安排)**　[#25 追踪步骤去重](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/25)已实现。[M19](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/19) 已通过本地验收，M17、M20、M21 留到赛后。接手时核对[开放议题](https://github.com/Dieci-Faust/Moon-Fwcheck/issues?q=is%3Aissue%20is%3Aopen)和当前源码。

### 历史基线

**M16.2 基线**　[IPv6 范围比较](../m16-ipv6.md)四项验收均已完成，[#23](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/23) 已关闭并取消置顶。[Actions #94](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52435135921) 的三平台与 Pages 成功仅对应 `cba9cff`。默认仍为 IPv4，预发布版 `v0.3.5` 的附件保持不变。

**2026-12-28 · [GitHub 预发布版 v0.3.5](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.5) 作为 M16.2 开发前的[回滚点](#历史版本与恢复点)。** 收录 M15.1、M15.2 和 [M16.1 UDP 范围比较](../m16.md)。[本地复验](../VERIFICATION.md#m161-udp-范围比较复验)和 [IPv6 评估](../m16-ipv6.md)已完成。Latest 和 Mooncakes 保留 `v0.3.0`。提交、Actions 链接和四件附件以预发布记录为准。[Actions #92](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52316049975) 仅覆盖 M14。Windows 本机使用 `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`。

M11.6 的 `6be47c2fe4200f7732b5aff27cf4f9a529868a26`，[Actions #84](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52265728643) 三平台及 Pages 全绿，[#17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17) 已关闭。该运行仅覆盖 M11.6。正式版 [`v0.3.0`](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0) 仍对应 `00229a37fce219b64696ff517eae9aab92919b41`，见 [Actions #68](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51589664420)。

| 接手时先确认 | 当前结论 |
|---|---|
| 评委验收 | 中英文首页共用[一张演示 GIF](../images/ssh-replay.gif)。Actions #92 部署后已从线上 README 打开[工作台演示](https://dieci-faust.github.io/Moon-Fwcheck/#demo)，默认选中管理网 SSH 第 4 包。第 6 行首次分歧，旧版第 6 行、新版第 8 行均放行。此前已通过离线与静态子路径测试、快速切换、草稿保护、320 像素布局和 10 项网页变异检查。后续推送按[验收捷径](../../web/README.md#评委-3-分钟验收捷径)复核 |
| VS Code 扩展 | 已在 Windows 隔离安装 [Playgrounds v0.12.0](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.12.0) 试用包的 VSIX。盾牌打开 `moon-fwcheck-replay/replay.json`，第 4 条首次分歧为两侧第 6 行，停止位置为旧版第 6 行、新版第 8 行。更换试用包或规则示例时同步核对两份 README、链接和录屏 |
| 停止点 | 阶段一止于 M10.1。已补充 [M10.2 双栈回环试评](../m10-pilot.md)、CI 实时覆盖率及[真实内核示例外部基线](../baseline.md)。已收紧读表与计数校验，保留原始记录。外部留出集由独立保管方在仓外管理，封存与评测状态以保管方记录为准。M9 三例内核试验尚未执行 |
| 当前主线 | [M12](../m12.md) 的 `compare-range` 比较指定 IPv4 或 [IPv6](../m16-ipv6.md) 范围内两版规则的最终动作，每次选择 TCP 或 [UDP](../m16.md)。[外审整改](../VERIFICATION.md#m124-外审整改)已补齐子网切分、诊断转义、证据与预算校验。`v0.3.0` 不含新命令。[M14](../m14.md) 复用了单表 `verify` 的用户链切分。[M15.1](../m15.md) 让两侧共用给定的 `inIface`。[M15.2](../m15.md#m152-地址与端口排除)支持源和目的地址、端口各自取反。[M19](../m19.md) 在当前源码增加固定状态和单包回放参数，网页查询保持原样。[M13.3](../m13.md#整份报告) 复算 637 次调用，54,626 个已判包次符合独立预期。含预算变化和重复输入，另有 81,213 个未知包次 |
| 已完成 | [M8b 策略验证 #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) 与 [M8c 入站追踪 #16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) 各 4/4，均已按完成关闭。复审修正、中英文 README 和工作台双版诊断均已上线 |
| 版本选择 | [v0.3.0](../release.md) 包含[分词修复](../m8c-review.md#分词对照)、`trace-path` 和工作台双版诊断。旧版 `v0.2.0` 对应 `876c25f772bc0362fc7ca1a6282ee8e65fef3080`。历史开发构建与旧正式版可能显示同一版本号，复现请固定完整 SHA |
| 验收入口 | [中文 README](../../README.md) · [English](../../README.en.md) · [验证与审计总览](../VERIFICATION.md) · [外部基线](../baseline.md) · [学习笔记](../security-learning-notes.md) · [架构](../ARCHITECTURE.md) · [技术贡献](../CONTRIBUTIONS.md) · [最新开发日志](../development-log.md) |

## 下一位 AI 从这里开始

### M19 提交前审查

1. **确认版本。** 先读 [AGENTS.md](../../AGENTS.md) 和[最新日志](../development-log.md)。基线为 `9a8fff8329e2f4e156ed7740cd0e89a836b35e8b`（`v0.3.7`）。复验本次提交时应包含 [M19 说明](../m19.md)、两份 UFW 规则、[查询](../../examples/compare/ufw-related.json)和下表两份测试。
2. **复核修正。** [包外测试](../../report_test.mbt#L98-L125)验证修改选择器结果不会改变原追踪。[兼容说明](../m19.md#兼容性)列出直接写入旧 AST 数组的风险、完整解构旧 `Packet` 的警告和 Playgrounds 读取限制。核对[根包接口增量](../../scripts/check_interfaces.py#L26-L44)，确保未额外改变公开签名。
3. **提交范围。** 两份新 UFW 规则需要和 `benchmarks/m10/seen.json` 一起交付。[紧凑报告说明](../../benchmarks/compact/README.md)与展开器和测试一并更新。推送后按[月赛提交验收](#月赛提交验收)核对新提交的三平台及 Pages。配套仓适配另行处理。

| 审查重点 | 回归检查 |
|---|---|
| [状态准入与证据替换](../../internal/verify/m19_admission_wbtest.mbt) | 检查重复或倒序模块、取反、混入其他扩展。让两个状态产生相同路径，再替换单侧或双侧代表包，检查默认及紧凑报告能否拒绝错配 |
| [分区与回放](../../internal/verify/m19_oracle_wbtest.mbt) | 在仅匹配 `NEW` 的 `goto` 后放一条只影响 TCP 81 的规则。查 `RELATED` 的 80–81，比较两种分区和一格、两格预算，再把 `goto` 换为 `jump`，核对返回路径与跳过步数 |
| [接口与旧报告](../../scripts/check_interfaces.py) | 对照 `a91052c` 检查公开接口增量，再以 `v0.3.7` 对照省略状态的旧查询。单列上文 Playgrounds 读取限制，避免删除状态后复算出不同结论 |

**快速复验。** 在隔离副本运行以下命令，避免工具链改写原工作区生成文件。[UFW 样例](../m19.md#复现-ufw-样例)指定 `RELATED` 时预期退出 4，共 6 步，旧版放行、新版丢弃。共享预算减到 5 步应退出 3。两条单包命令见[回放差异](../m19.md#回放差异)。

```sh
moon test --filter 'M19*' --deny-warn
moon run cmd/main -- compare-range examples/compare/ufw-before.v4 examples/compare/ufw-after.v4 examples/compare/ufw-related.json
```

**本机材料。** `_build/audit19/` 未纳入 Git，清理构建目录前请保留。`SHA256SUMS.txt` 列出五份文件。`issue19.patch` 只适合在干净的基线副本重建修正前版本，不包含本轮修复。

### 常规接手步骤

1. 读 [AGENTS.md](../../AGENTS.md)、[本页开发原则](#开发原则--以-moonbit-为核心)与[最新一条开发日志](../development-log.md)。在仓库根目录执行下方命令，区分本地改动、当前提交与远端分支。需要回到旧版本时再看[历史版本与恢复点](#历史版本与恢复点)。
2. 按[第一次运行](#第一次运行)做严格检查和默认测试。接手 M16.5 先读[取反样例](../../benchmarks/m165/README.md)与[四项验收](roadmap.md#m165-源地址取反)，再按[下一步建议](#下一步建议)定位代码。逐包复核见 [M13.3 接手清单](#m133-接手清单)和[用户链接手建议](#用户链接手建议)。其他任务按需查[专项检查](#按改动选检查)和[代码入口](#从哪里继续查代码)。
3. 交付前[更新两处记录](#每位接手者都要亲自写交接和开发日志)。推送、关单和发版按当次授权处理。推送后按[月赛提交验收](#月赛提交验收)核对同一 SHA 的三平台和 Pages。

```sh
git status --short --branch
git log -1 --oneline
git rev-parse HEAD
git ls-remote origin refs/heads/main
```

### 下一步建议

**按[四仓验收条件](roadmap.md#四仓本地验收)分仓推进。** 主仓先执行 `python -B benchmarks/m213/experiment.py --review _build/m213-zsz7lb6_/results --history` 与 `moon test internal/verify --filter 'M22.2*' --deny-warn`。本轮原始目录与单轮 `_build/m213-zsz7lb6_/replay` 分开。若已清理，按[构建和复跑](../../benchmarks/m213/README.md#复跑)在新目录做确定性核对。下一步建议先异机复测小输入、共享长报告和峰值工作集，另审根包与内部包之间的边界和 token 所有权。不要把试验桥接或计数器直接并入生产。用户链扩展可加随机可达拓扑，继续保留固定前缀与同因重放。M26 仍暂缓。各仓交付时由负责人亲自更新本仓路线图、专项交接、`agent.md` 和开发日志。

**先复核[第二轮](roadmap.md#2027-年第二轮目标)材料。** 本机执行 `python -B benchmarks/m212/profile_cli.py --review _build/m212-mychy9f3/results --check`，再用 `moon test internal/verify --filter 'M22*' --deny-warn` 重放隔离与缩减。若缓存已清理，按[新目录复跑](../../benchmarks/m212/README.md#复跑)重建。保留 [M21.1 原始参考](../../benchmarks/m21/reference.json)，单独核对[两端阶段表](../../benchmarks/m212/medians.csv)。`render` 已含快照复核和 Recorded 遍历，勿重复计时。后续建议在另一台机器复测解析、再次词法扫描和长报告写出，扩展 M22 到合法用户链图时继续固定可达行号和来源、按分区对照自身基线。M26 仍暂缓，公开接口、默认分区、预算上限和报告顺序保持原样。P17 由配套仓独立验收。

**接手 M19。** 保留[查询和预算测试](../../internal/verify/m19_oracle_wbtest.mbt)与[负例和替换证据](../../internal/verify/m19_admission_wbtest.mbt)。`has_unmodeled_match` 仍用于无状态调用和静态分析。只有 `Rule::ctstate_selector` 确认整个扩展条件受支持时，才可用显式状态解出匹配。先在分区时排除状态不匹配的切点，追踪仍逐条计步。检查 `model.ctstate` 与两侧 `packet.ctstate`，省略时均不写。根包相对 `a91052c` 的接口增量由 [check_interfaces.py](../../scripts/check_interfaces.py) 逐项核对。复验应同时核对两份 UFW 规则、查询和 [M10 清单](../../benchmarks/m10/seen.json)。

**接手 #25。** [写出器](../../internal/verify/comparison_compact.mbt)仅处理快照复核后的完整步骤。改根包的轨迹字段或顺序时，复测默认与紧凑两种写法，切勿只刷新基准摘要。对照 [#26 固定报告](../../examples/range-demo/README.md)、[两端边界与耗时](../../benchmarks/compact/README.md)和旧版 CLI。展开工具复用 `scripts/check_m12.py`，运行时保留仓内脚本。`--expect` 要求可信原文，单独展开无法核实规则语义。

**接手 #26。** [原始报告](../../examples/range-demo/reports/ssh.json)的规则名固定为 `before.v4` 和 `after.v4`，直接用仓库路径运行时 URI 不同。保留 [M18 原件摘要](../../examples/range-demo/expected.json)、导出文件名、两种分区和按变化方向回放的检查。四包的首差表示步骤，范围的首差是从零开始的格索引。不要把格 3 已证实的变化当作完整覆盖。复测时使用全新导出目录。

**接手 M16.5 之后的工作。** 先核对[议题与优先级](roadmap.md#赛前与赛后安排)。修改分区时保留[取反样例和预算边界](../../internal/verify/m165_oracle_wbtest.mbt)，并复测 M18 的入口隔离。提交、推送、关单与发版按当次授权处理。

**[M16.5 维护要点](../VERIFICATION.md#m165-取反来源复验)**　`on_cut` 使用两侧共用数组的实际下标。平面侧可先写入切点，同一用户链可能在不同的来源范围内被多次访问。计算补集必须用原规则和该次调用的 `domain.src`。当排除段与子链范围不相交时，裁剪后的 `MatchSpace` 可能用整个范围占位。不能把占位值当排除段。保留[左右换边、第三个调用者和损坏证据](../../internal/verify/m165_edges_wbtest.mbt)测试。

**[M18 三条内置链](roadmap.md#m18-内置链入口选择)**

1. **预检与网卡。** [适配器](../../internal/verify/iptables_adapter.mbt)逐侧核对所选链的原始声明及默认动作，整表检查语法、名称、动作、协议、取反、循环等。`comparison_callers` 从三个内置链沿 `Jump/Goto` 计算静态调用关系。只对所选入口能静态调用的链要求查询提供对应名称，含 `+` 和在终止规则之后的调用。未选链独占或完全断开的用户链不要求本包网卡。保留[方向和负例](../../internal/verify/m18_admission_wbtest.mbt)。
2. **入口隔离。** [平面切点](../../internal/verify/comparison_regions.mbt)只来自所选入口。仅含精确正向五元组和终止动作时，跳过最近保留的规则完全包含的切点。不要删除追踪指令。仅声明用户链或改变未选入口的调用图不能影响预算。见[遮蔽、端口空隙与移除最后一个调用者](../../internal/verify/m18_isolation_wbtest.mbt)。改 `comparison_cuts` 时同步核对 [M11](../../scripts/check_m11_mutations.py) 和 [M16.3](../../scripts/check_m163_mutations.py) 两处变异。
3. **回放与证据。** [准入](../../internal/verify/ordered_input.mbt)、[归纳](../../internal/verify/comparison.mbt)、[快照](../../internal/verify/comparison_snapshot.mbt)均需绑定入口及两张网卡，零预算也要拒绝替换。完整证据使用原始 `Selection::trace`，独立核对每步与[整格条件](../../internal/verify/comparison_uniform.mbt)。[共享用户链手算](../../internal/verify/m18_oracle_wbtest.mbt)含 1,544 次比较。两次 `trace` 都要传 `model.chain`，不要把用户链的 `stopChain` 当入口。见[转发回放](../m18.md#回放转发差异)。

### M16 与 M15 维护要点

**[M16.4.4 维护要点](../../benchmarks/m164/selection.md)**　保留原网格断言和[局部损坏测试](../../internal/verify/m1644_integrity_wbtest.mbt)。两模式共用查询和报告格式，格号、费用及有限预算结论可变。归档另存 `--partition` 和构建摘要。默认 CLI、`compare_bytes` 和 `trace_regions` 仍走全局。内部包新增 `compare_local_bytes`。勿按规则数量静默切换，长轨迹例中局部超过 16 MiB 时全局仍能交付差异报告。

**M16.4.3 复现**　[A](../../benchmarks/m164/reference.json) 是 M16.3，单独检出 `cba9cff` 只有 M16.2。本版 [stage.py](../../benchmarks/m164/stage.py) 只在副本中把 CLI 默认值改成局部。新旧版本在 24 组归档上一致，但当前二进制不同于冻结 A 和 [B2](../../benchmarks/m164/local.json)。只有冻结 Wasm 使用 `--frozen`。本机 `_build/m1643-verify/M16.4.3-local.zip` 保存外审原件、固定版本、严格复验器和结果。清理构建目录前先保存此包。按包内 README 运行，避免直接运行带历史路径的外审原件。

**分区约束**　[局部扫描](../../internal/verify/comparison_local.mbt)只排除外轴确定不相交的条件。只为切点排序，保持规则执行顺序。多端口按条件计入索引并核对真实集合的空隙。来源取反后只剩一个连续段时仅替换候选数组中的来源。保留原始来源边界和回退内轴。贡献切点的规则若使来源分裂、对目的地址或源端口取反，整对回退全局。累计筛选上限 65,536，放不下下一批时沿用完整全局内轴。两版共用 [partition_prefix](../../internal/verify/partition.mbt) 生成前缀及尾块，用原规则复核每步。改 `on_cut` 时注意 M11 和 M16.3 定向变异锚点。保留 257 个交替端口、重复规则跨 256 个切点来源、中途回退、IPv6 最高端点及 `port-holes` 对照。

**M16.3 维护要点**　保留[整格判断](../../internal/verify/comparison_uniform.mbt)与切点收集的独立性，端点和网卡条件不要改为复用分区器的相交或前缀判断。跨轴相关条件需要另证。中断只检查已执行前缀与下一位置。不要把零共享步数等同于零分区名额。改入口时同步检查 `ComparisonTable`、`DefaultComparisonEntry`、显式声明、准入快照与[写出快照](../../internal/verify/comparison_snapshot.mbt)。内部选表只核对可见序号。改代码锚点时复跑 [M11](../../scripts/check_m11_mutations.py) 和 [M16.3](../../scripts/check_m163_mutations.py) 变异，保留指定错误与前后对照。

**M16.2.4 维护要点**　[有序求值](../../internal/verify/ordered_input.mbt)共用 `walk_packet`，平面与用户链均逐步核对原规则，检查侧别与网卡。不能只比较步骤列表，两个空链的动作可以相反。[归纳](../../internal/verify/comparison.mbt)允许已准入的四轴子范围，拒绝域外和预算错配的证据。保留[五项反例](../../internal/verify/m162_evidence_wbtest.mbt)。M11 的 `short-trace` 现要求在丢弃中断路径前明确报步数不足。

**M16.2.3 维护要点**　[四轴逐包测试](../../internal/verify/m162_grid_wbtest.mbt)用两个低位相同的 `/126`，分别核对平面规则和 `Goto` 子链。保留手写格号及完整路径，勿用生产报告反推预期或预算。UDP 从 `eth1` 进入时，第 591 步才能确认格号 85 的差异，格号 89 不能覆盖首差。未分配的矩形按实际成员核对。[进程检查](../../scripts/check_m12.py)已纳入 IPv6，另保留原 71 份 IPv4 报告。

**M16.2.2 维护要点**　[查询](../../internal/verify/comparison_query.mbt)通过 `ipv6` 固定两轴和两份规则的地址族，JSON 不接受 `family`。[适配器](../../internal/verify/iptables_adapter.mbt)在每侧保存解析得到的地址族。零预算时也核对两侧和域，保留 [M11 负例](../../internal/verify/m11_regions_wbtest.mbt)。证据复核允许同族子范围，不能要求整个域与预检域完全相同。按 [`model.family`、`model.proto` 和原预算](../m12.md#回放报告中的差异包)回放，注意 `v0.3.5` 的附件仍限 IPv4。

**M16.2.1 维护要点**　[`comparison_axis`](../../internal/verify/comparison.mbt) 依次检查目的端口、源端口、目的地址和源地址。IPv6 用完整 `Ipv6Addr` 比较，与[分区器](../../internal/verify/partition.mbt)共用 `next_ipv6`。只有未到上界时才求后继。保留[手写的跨界和最大地址样例](../../internal/verify/m162_coverage_wbtest.mbt)，避免分区器与校验器在同一进位错误上同时通过。

**回放上限。** 即使 `compare-range` 能写出 JSON，单侧 `trace` 的静态诊断仍可能让该次输出超过 16 MiB。见[原包复核](../m12.md#回放报告中的差异包)。

**M16.1 维护要点**　JSON `proto` 必填，字符串 `"6"` 和 `"17"` 在[查询](../../internal/verify/comparison_query.mbt)中规范为 `Tcp` 和 `Udp`。内部两个入口默认 TCP，传枚举时使用规范值。两类规则可混写，异协议的已建模规则跳过仍计步，不参与切点和提前终结。[预检](../../internal/verify/iptables_adapter.mbt)仍检查未访问的条件。平面切点与链切点共用 `domain.proto`，单包和链内复核使用 `packet.proto`。[报告](../../internal/verify/comparison_report.mbt)即使没有成对证据也保留 `model.proto`。给两次 `trace` 传相同的 `--proto`。见[DNS 示例](../m16.md)、[四轴网格](../../internal/verify/m16_grid_wbtest.mbt)及[混合协议用户链](../../internal/verify/m16_chains_wbtest.mbt)。

**M15.2 维护要点**　带地址或端口取反的规则即使只在 `INPUT` 中，也必须保留原始 `Rule`。[预检](../../internal/verify/iptables_adapter.mbt)通过后走[链切分](../../internal/verify/partition.mbt)，[路径复核](../../internal/verify/comparison_chains.mbt)用 `Rule::matches_v4`。平面 `MatchSpace` 不保留取反标志，可能把排除范围误当成终结范围。取反地址向子链传递父域上界，端口取补后求交，超过 32 段时保留父域。见[四轴与端点](../../internal/verify/m152_exclusions_wbtest.mbt)、[子链返回与预算](../../internal/verify/m152_chains_wbtest.mbt)和[可回放示例](../m15.md#m152-地址与端口排除)。协议取反、网卡取反和未建模的重复条件仍整域未知。

**M15.1 维护要点**　[查询](../../internal/verify/comparison_query.mbt)的 `inIface` 固定整个范围。所选入口含 `-i` 时，即使没有用户链，也用链索引保留网卡选择和未命中的检查步数。不能让网卡不匹配的全域规则截断后续切点。所选入口或它静态调用的链需要 `-i` 但缺名称时，含 `-i +` 也保守未知。仅指定时输出 `model.inIface`，回放要同时传给两次 `trace`。内部 `verify` 接口的两个入口和三个结构新增 `in_iface`，其余包接口正文不变。见[九个名称的逐包对照](../../internal/verify/m15_oracle_wbtest.mbt)。

**展示分工。** 主仓维护 MoonBit 分析、准确性、性能和可回放的报告，保留现有网页。Playgrounds 维护 VS Code 的筛选、展示与规则跳转。[v0.9.0 的范围报告](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/v0.9.0/bridges/policy/README.md)按给定要求固定目的地址和端口，只改变源地址。[P15 源码 0.10.0](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/ec404a616b41fc8088d7f7bca958220bfe47c1c5/README.md#打开范围比较报告)支持读取 M18 的 `compare-range` 报告，v0.9.0 试用包尚无此入口。保留每格的四轴组合、未知原因和两侧规则位置。不要把某个端口的变化说成整个地址的权限变化。

### M13.3 接手清单

**M13 已完成本批 [D4](../m11.md#后续验收表) 核对。** 读[分组结果](../m13.md#m133-结果与扩展评估)与[复审记录](../VERIFICATION.md#m133-结果复验)。改动测试时保留以下约束。

1. **复现。** `moon test internal/verify --filter 'M13*'` 应通过 13 项。M13.1 的 4 项固定 40 组输入，种子 `0x4d313331`。M13.2 的 6 项检查 637 次比较，设置 `FWCHECK_M13_RESULTS=1` 可[导出 10 组统计](../m13.md#如何重算)。M13.3 的 3 项另测输入错误、未支持和用户链，不计入 637 次。
2. **统计。** [完整格号](../../internal/verify/m13_grid_wbtest.mbt)来自手写规则的相邻真值变化。禁止从生产报告选点、生成预期或推算初始预算。只有 `Both` 的格子及其成员计入已判定。未知后缀可以合并，格数不能用报告矩形数代替。`Different` 可能仍有未知。只对充足预算要求交换对称。
3. **排错。** 按样本名、方向和三项上限重放。[两包注入例](../m13.md#两包最小反例)可复验漏切。`sparse` 的包号 12 对应格号 4。另三个[专项输入](../../internal/verify/m13_limits_wbtest.mbt)独立于原 40 组。M10 仓外留出集继续由保管方管理。

### 用户链接手建议

- 先看 [480 包输入](../m13.md#用户链与切分成本)与[修正复验](../VERIFICATION.md#用户链切分与选表复验)。旧代码将不可达的子链条件用于整域切分，270 格只查完 256 格，余 56 包未知。当前 480 包和 432 包两档均两格、六步完成。串行与并行进程结果一致。选表已去掉临时换位，底层规则仍共享，追踪期间保持输入不变。
- 维护[切分器](../../internal/verify/partition.mbt)时，分别复验[手写递归参考](../../internal/verify/chain_oracle_wbtest.mbt)和[切分边界](../../internal/verify/chain_cuts_wbtest.mbt)。独立预期由手写条件生成。切点按可达上界收集，同链仅记最近一条可精确表示的终止规则。第三个未覆盖入口按整条要求重扫，单轴超过 32 段时沿用父域。仍可能有多余切点。
- [M14](../m14.md#支持范围) 允许两侧分别使用无环用户链。检查所有用户链，含未访问的链。`FW004` 和循环截断提示映射为 `chain`，未支持的动作或目标映射为 `action`，原有输入错误优先。已声明的同名扩展目标按链处理。
- 所选入口含用户链调用、`RETURN`、网卡条件或地址及端口取反时使用 `PreparedInput.multi` 和[调用栈复核](../../internal/verify/comparison_chains.mbt)，平面一侧保留 M11 的 `rules`，按完整匹配空间剔除完全遮蔽的切点。两侧合并边界后只分区一次。`Goto` 返回后可能直接采用所选入口的默认动作，此时停止位置与最后一步不同。成对证据只按最终动作判等，未知后缀和首个已证实差异可同时存在。

### 季度赛与配套项目

**2027-01-01（UTC） · [第三轮配套分工](roadmap.md#四仓本地验收)。** Moon-Netpol 与 Moon-Nftcheck 分别维护 Pod 许可和 nftables 路径，两个模型的结论均限于各自的输入与观察点。[第二轮验收](roadmap.md#netpol-与-nftcheck-并行任务)与下方记录保留为历史基线。

**2026-12-28 · 四仓现状。** [生态方案](../ecosystem.md)里的建仓计划是早期设想。当时的录屏使用 v0.8.0，当前版本见[接手状态](#接手状态)。区分以下已发布功能与源码示例。

- [Playgrounds v0.9.0](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.9.0) 已能按给定要求展示源网段放行变化。后续的 [nft 联合回放](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/ca9caaf5afef7ec256546105ffaa258821a9c38a/bridges/nftcheck)仅在源码中，未随该版 VSIX 分发。
- [Moon-Nftcheck 0.1.0](https://github.com/Dieci-Faust/Moon-Nftcheck/tree/93f2d96a88e1390951c3a6df82bae71cd0a964b3) 已支持 IPv4 TCP 多基础链追踪。按维护者安排，2027 年 1 月再推进，保留现有发布作为基线，按届时[赛事章程](https://bxup9uklfcb.feishu.cn/wiki/Dx4Bwd6D1i3GfHkajQCcF7SznEd)区分新增贡献和历史成果。
- [Moon-Netpol 0.1.0 联合示例](https://github.com/Dieci-Faust/Moon-Netpol/tree/b72324e62385e6b8d0c1933415916b33a41f3dcd/examples/playgrounds)并列说明 Pod 出入站许可与 INPUT 裁决。两者观察点不同，不据此推断真实可达性。

### M11 双策略范围比较

从原始字节进入[双侧适配](../../internal/verify/iptables_adapter.mbt)的 `prepare_comparison`。只有 `Ready` 能调用 [evaluate_packet](../../internal/verify/ordered_input.mbt) 或 [trace_regions](../../internal/verify/comparison_regions.mbt)。前者用有序规则单独求值供转换对照。后者从两侧完整预检后的平面规则或用户链分别选切点，合并分区后直接用原始 `Selection::trace` 追踪。保留域外规则的检查步数。覆盖整个域的终结规则只截断本侧后续切点。

维护[逐包对照](../../internal/verify/m11_consistency_wbtest.mbt)和[IPv4 补测](../../internal/verify/m11_ipv4_wbtest.mbt)时，分别维护原文、手写条件或预期表与[独立整数模型](../../internal/verify/m11_reference_wbtest.mbt)。禁止从生产解析结果生成期望。直接追踪与 `Selection` 回放共享原引擎。每轮 137,269 次单侧对照包含相同报文的不同上限与左右交换，属于已见回归。

参照[逐格回归](../../internal/verify/m11_regions_wbtest.mbt)。先分配分区名额，再按每侧单包上限和剩余总步数的较小值追踪。只有 `Both` 提供完整证据。原始规则、预算消耗与代表包顺序是后续判定的依据。

#### M11.6 接手清单

**基线。** [M11.6 的 `6be47c2`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52265728643) 已通过三平台及 Pages。[当时的验收](../VERIFICATION.md#m116-复验)包含 38 项 M11 测试，仓外 Wasm 覆盖率 5,831/6,116（95.34%）。七份生成接口正文不变，根接口与 `a91052c` 一致。

1. **变异回归**　按下表维护 [11 项注入](../../scripts/check_m11_mutations.py)与[判定器单测](../../scripts/test_m11_mutations.py)。改动测试名、断言或工具链输出时先核对失败现场。IPv4 两个用例共用[一致性测试](../../internal/verify/m11_consistency_wbtest.mbt)中的断言，须保留报文或规则位置、失败值和单项失败汇总。编译错误、超时、其他失败均不能算检出。
2. **输入诊断**　[双侧适配](../../internal/verify/iptables_adapter.mbt)保留原解析诊断。后续修改 [CLI 名称检查](../../cmd/main/main.mbt)时同步核对 [check_name](../../internal/terminal/input.mbt) 与[左右交换用例](../../internal/verify/m11_adapter_wbtest.mbt)。紧接取反符的词元报输入错误。M15.2 支持有分隔的地址和端口取反，未支持的协议取反仍报 `negation`。闭引号后的选项沿用单表行为，见[分词差异](../m11.md#名称与分词)。不得把路径入口的保守停止套到旧命令上。
3. **兼容性**　按[专项检查](#按改动选检查)复测旧命令、工作台与接口。`python3 scripts/check_source.py` 验证当前检出，`python3 scripts/check_package.py --version 0.3.0` 和[下载附件回放](../release.md#一分钟验收)只验证历史版本。预发布版单独核对标签、附件及版本号。

| 变异分组 | 应由哪些断言检出 |
|---|---|
| 切点 3 项 | [逐格测试](../../internal/verify/m11_regions_wbtest.mbt)检出域外规则仍贡献切点、覆盖全域的终结规则之后仍收集切点、遗漏右侧边界。保留真实 257 格的对照 |
| 步数与分配 4 项 | 同一文件检出单包与总量相等时归因错误、右侧未扣左侧开销、零步数未先分配名额、追踪上限被错误缩短 |
| 独立参考与转换 4 项 | [IPv4 测试](../../internal/verify/m11_ipv4_wbtest.mbt)检出源地址下界、目的地址上界、参考停止条件和适配器动作错误 |

#### M12 与 M13 接手顺序

[M12.1 内部入口](../../internal/verify/comparison.mbt)与 M11 共用预检。输入错误单列，未支持时整域未知。对可执行的两侧只调用一次 `trace_regions()`，检查覆盖、代表包与完整追踪，按最终动作归纳。`Different(i)` 指向从 0 起的首个已证实差异格，前后的未知区域都要保留。只有完整覆盖且每格动作相同才能判等价。复测见[判定与覆盖](../m12.md#复验与评审)。

**M12.2 已纳入回归。** [判定测试](../../internal/verify/m12_comparison_wbtest.mbt)在预期有差异时传入手写报文，按 `Different(i)` 取格。[回放测试](../../internal/verify/m12_replay_wbtest.mbt)重新解码两份字节，直接调用根包 `trace_packet`，核对完整步骤、停止位置和左右实耗。A/C 四格逐格核对。回放共享根解析器与追踪引擎，只在测试中执行。注意 `cells` 只有外层只读，`TraceResult.steps` 仍可变。

**M12.3 已接入源码命令行。** 从 [`compare-range`](../m12.md#m123-命令行与-json) 进入[请求解析](../../internal/verify/comparison_query.mbt)，校验一个对象后读取两份原始字节。`ComparisonQuery::compare_bytes` 和内部入口共用预检与归纳。[报告生成](../../internal/verify/comparison_report.mbt)保留全部已完成的双侧追踪、未知区域及原因。`firstDifference` 从 0 起。错误、差异、未知、等价依次退出 2、4、3、0。现有 `compare` 的动作变化仍可退出 0。默认 256 格、共享 50,000 步、每侧每包 10,000 步。

**M12.4 外审整改。** [复现记录](../VERIFICATION.md#m124-外审复核)保留 Gemini 与 DeepSeek 意见的验证范围。[整改复验](../VERIFICATION.md#m124-外审整改)中的两轮 8/8 故障注入在仓外执行，仓内[进程检查](../../scripts/check_m12.py)另有 33 次报告改写。源、目的各用一个 `/24` 内部的 `/26` 单测。解析消息在报告中使用[可见转义](../../internal/terminal/control.mbt)，原诊断和位置不变。预算与地址族先于策略检查，渲染前拒绝步骤副本与格数不符。

**M12.4 内部复审。** 三路复核未在正常输入中复现误判等价。[九项回归](../../internal/verify/m12_review_wbtest.mbt)覆盖子网、交叉端口范围的内部差异、左右次序、预算末步、双方未支持、追踪改写与诊断显示。归纳检查终结步骤，渲染前核对只读副本。两侧来源可能同名，[回放](../m12.md#回放报告中的差异包)须按左右原始字节并使用 `budget.maxSteps`。受限预算交换左右可能改变已证实差异。

**复验与限制。** [Windows RC3 四后端调试与发布](../VERIFICATION.md#m124-外审整改)均通过，仓外 Wasm 覆盖率 6,109/6,410（95.30%）。[进程对照](../../scripts/check_m12.py)比较 33 份 JSON 和退出码，每端回放 30 条单侧证据。WSL2 RC2 已复验 Wasm，缺少系统 C 编译器，未测该环境 Native。保持 JSON 测试断言分段，避免 MSVC C1061。M8b、M8c 变异副本不复制示例目录，依赖示例的检查放在进程脚本。内部 `terminal` 新增转义函数，`verify` 报告多一行私有字段标记，根包与 `a91052c` 一致。

M13.2 已在有限合成样本上逐点核对 D4，M13.3 已完成[分组统计与最小注入例](../m13.md#m133-结果与扩展评估)。跨后端一致性和独立验证分别记录。单表多链已完成[有限样本核对](../VERIFICATION.md#用户链切分与选表复验)。双版多链已通过 [M14 复验](../VERIFICATION.md#m14-双版用户链复验)，[M15](../m15.md)已支持固定入站网卡和地址、端口取反。[M16.1](../m16.md)已支持 UDP。公共 IR 留待有第二种语义接入时评审。

### M10 独立评测

**2026-12-26 · 采集与离线复核修补**　[计数表检查](../../benchmarks/probe_evidence.py)要求新记录保留三次读表的退出码和标准错误，拒绝缺计数、表结构错误和异常策略计数。示例基线只在全部采集和离线复核成功后替换。原 `c4e0812` 的两轮 496 条记录与 13 个示例查询按固定摘要复核，读表退出码未知，禁止回填。已通过 [6 项离线回归](../../benchmarks/test_probe_evidence.py)、M10 和示例对照，未运行真实探针。下次获准重采时按 [M10.2](../m10-pilot.md#离线复核) 和[示例基线](../baseline.md#原始记录与离线复核)分别验收。

**2026-12-26 · [M10.2 双栈回环试评](../m10-pilot.md)**　固定 `21974c6`，经授权在无外网的一次性 WSL2 用户和网络命名空间内实测。120 项主样本、120 项配对查询的裁决、终止行及命中行集合均与两轮观测一致。仅覆盖合成 INPUT，不推断生产正确率。`python3 scripts/check_m10.py` 可在完整仓库离线复跑 15 项脚本测试、9 次原演练和 240 个试评裁决及终止行。Windows RC1 与 WSL RC2 均通过。常规回归不发包、不加载规则。

已使用的[试评集](../../benchmarks/m10/pilot.json)固定为 10 个家族和 20 个地址族版本，18 份不同的规则文本。初筛自动排除这些家族及改名副本。[观测摘要](../../benchmarks/m10/observations.json)由两轮原始记录导出，两份文件按 LF 固定摘要，不随模型改动而刷新。探针和两轮原始记录已入库 `benchmarks/m10/probe/`：`probe.py`、`round1.jsonl`、`round2.jsonl`、`environment.json` 和离线复核脚本 `verify_probe.py`（2026-12-26 在相同 WSL2 环境以非特权用户重新采集，240 个终止行与观测摘要逐项一致），`scripts/check_m10.py` 会运行该复核。

**覆盖率与外部基线（2026-12-26）**　Linux CI 新增 `python3 scripts/check_coverage.py`，每次重测 MoonBit 覆盖率并要求不低于 95.0%（干净副本 `c33e4ce` 为 5,600/5,873 = 95.35%）。`benchmarks/baseline/check_baseline.py` 由 Linux CI 运行：真实内核与 `trace` 对 4 份示例的 13 个查询在裁决、outcome kind 和终止行上 13/13 一致，7 份示例文件的 `iptables-restore --test`（v6 用 `ip6tables-restore --test`）接受性与 `analyze` 解析诊断 7/7 一致；`ufw.v4`、双网桥与入站路径只查接受性；该内核基线未与第三方静态分析器做 13 个查询的全量对照（11 个 IPv4 查询的 Batfish 抽测见下一段）。见[外部基线](../baseline.md)。

**工具横向定位对照（2026-12-26）**　[docs/baseline.md](../baseline.md) 第 4 节新增非基准定位表：Moon-Fwcheck、Batfish/PyBatfish、iptables-translate/iptables-restore-translate、nft、iptables-restore --test/真实内核。本环境安装 Temurin JRE 21.0.13.1、社区 allinone 构建的 Batfish 0.36.0（README 声称基于官方 commit `bd675b56…`，SHA-256 `c72669…`，未独立验证构建；PyBatfish 2026.9.17.3748）并抽测：ai-order/after/dual-v4 文件解析 PASSED，11 个 IPv4 查询按动作 8 一致、按外部基线 §1 的裁决+停止行口径 7/11（ai-order 第 6 行 `-m multiport` 未建模，3 个动作不同；管理网 SSH 命中第 8 行而非第 6 行），dual-stack.v6 仅解析通过但查询异常、无可比结果；`filterLineReachability` 在 3 份示例返回 0 行（合成简单遮蔽样例 1 行）。iptables-translate/nft 实测 7/7 翻译（LF 归一，原样 6/7）与 7/7 nft 语法检查通过，原始 iptables-save 被 nft 拒。raw 输出未入库，非性能/准确率基准。

[已见清单](../../benchmarks/m10/seen.json)现有 20 份规则文件和 1 份词法模板，分属 10 个家族。[SSH 收窄版](../../examples/range-demo/candidate.v4)归入 `rule-order`，与清单一起提交。M15 的两份 `eth*.v4` 和 `exclusions.v4` 均归入 `admin-ssh`，M16.2 的 `ssh-limited.v6` 也归入 `admin-ssh`。M16.1 的 `dns-*.v4` 与 M18 的 `forward-*.v6` 归入 `dns-transports`，提交时与清单一起保留。基线后新增的路径从首次登记开始检查。按[历史登记步骤](../m10.md#同一路径更新时如何保留旧版)保留来源提交与旧摘要。检查使用 `510dd4b..HEAD` 的完整历史，覆盖已合并分支中登记后又撤回的版本。遇到 `lost version` 或 `lost history`，按报错中的提交和路径核对原清单。临时 Git 回归验证删除清单并恢复后仍能检出漏项。

**M10 留出集交接**　开发侧未接收样本，封存情况未经核实。由保管方核实新来源、许可、脱敏与历史接触记录。同项目另开会话不能证明独立性。初筛不能识别改名并改写的同源样例，`needsReview` 须复核。原件、映射、候选清单和含标识的初筛输出均留在仓外，开发侧只收汇总与待决事项。后续内核试验仍须单独授权。本轮没有开展自动 PR 防护、WASI 权限审计或 M9 路由及改写试验。

### M9 先做什么

**2026-12-24 · [外审修正后托管复验通过](../m9.md#托管验收记录)。** 我在私有演示仓库可信提交 `9fbb8a4a546da5db4702db7ee8bd6c653b83d779` 复验了[四包教学模板](../../examples/github-actions/firewall-check.yml)与[候选规则门禁](../../examples/github-actions/firewall-gate.yml)。两者均手动触发，按原路径保留[固定 RC3 的安装脚本](../../examples/github-actions/setup-moonbit.sh)。主仓 [`stable_check.yml`](../../.github/workflows/stable_check.yml) 的 Linux 任务在临时 Git 仓库内离线复测门禁，不会触发这两个模板。

- **教学输入**　脚本、规则、包和要求取自触发版本，只在可信版本运行。已下载 `firewall-reports`，核对 `fwcheck-commit.txt` 中的工具 SHA 与 `.fwcheck` 固定的 `9731a8636c3e66c76e550934977cbfff4c2704dd` 一致。`provenance.txt` 记录输入提交、工具链与摘要，`exits.tsv` 记录实测退出码。
- **报告与退出码**　核对[四包预期](../m9.md#先验证使用者能否读对报告)，确认退出 1 和 4 时仍保留报告。另查空行导致的主位置及关联位置移动，以及双网桥的两条 `FW008`。

| 报告 | 预期退出码 | 报告应包含的内容 |
|---|---|---|
| `firewall.sarif` | 1 | `examples/ai-order.v4` 的第 6、7、8 行分别为 `FW007`、`FW001`、`FW002` |
| `compare.json` | 0 | 2 项裁决变化、1 项仅路径变化、1 项相同 |
| `verify-before.json` | 4 | 第 1、3 项违反要求，报告保留反例 |
| `verify.json` | 0 | 修改版 4 项全部满足 |

**候选规则门禁**　按[接入说明](../m9.md#接入候选规则门禁)固定默认分支的工作流与要求，候选提交仅提供规则。已实测候选同时改写自身要求仍被阻断，`0/4` 的失败作业上传了完整报告，[反例回放](../m9.md#四个包都通过时还会漏掉什么)在第 3 行默认 DROP。恢复后 `0/0`，两次的工具链、Wasm 及要求摘要一致。手动运行归属于可信提交，需从 `gate.json` 核对候选 SHA。尚未配置 PR 自动保护。

**M9 本地回归**　运行 [`moon test cmd/main/m9_wbtest.mbt`](../../cmd/main/m9_wbtest.mbt)，再加 `--target native` 复跑。四项覆盖 SARIF 主位置与关联位置、双网桥、四包对比和范围反例全程回放。用 [`python3 scripts/check_m9.py`](../../scripts/check_m9.py) 在临时 Git 仓库实测十组门禁、27 项报告及退出码负例、两项构建失败。`gate.json` 区分脚本退出和两批结果，上传成败另查 Actions。`POLICY` 与 `FAIL_ON` 由受审工作流配置，默认 `error` 会放行单独的 `FW007` 警告。

**M9 范围边界**　[`moon test cmd/main/m9_bounds_wbtest.mbt`](../../cmd/main/m9_bounds_wbtest.mbt) 核对前 256 个分区均有追踪，第 257 个仅保留 `regionLimit`，另查地址与端口的完整覆盖、反例归属和 `FW007` 在两档阈值下的退出码。

**发布与后续工作**　[v0.3.0 发布说明](../release.md)列明分词修复的行为变化和旧版本复现方式。[三例内核试验](../m9.md#内核试验先选三例)可选，尚未执行。只改地址的离线样例需要 `maxSteps = 3` 才能看到默认 DROP。真实内核试验需另获授权，在隔离环境中进行。M10 的独立评测见[路线图](roadmap.md#集成与独立验证)。[跳转回归](../../scripts/check_m8c.py#L248-L258)含 NAT 子链规则级 DROP，即使测试包不命中，也不能推断整份配置可加载。

**开发分工**　规则分析、验证与关键回归继续放在 MoonBit。维护[门禁脚本](../../examples/github-actions/run_gate.py)时同步复核[退出码优先级](../../cmd/main/verify_wbtest.mbt#L331)和报告字段。按[开发日志](../development-log.md)中的原 Git 文件字节口径，M16.1 本地工作区的 MoonBit 约 65.37%（1,247,426 / 1,908,369），M15.2 约 65.22%（1,230,338 / 1,886,332），M14 的 MoonBit 约 64.97%（1,202,747 / 1,851,112），用户链切分修正后约 64.60%（1,175,262 / 1,819,239），M13.3 的 MoonBit 约 64.16%（1,152,927 / 1,796,904），M13.2 的 MoonBit 约 63.93%（1,141,142 / 1,785,119），M13.1 的 MoonBit 约 63.49%（1,119,764 / 1,763,741），M12.4 整改后的 MoonBit 约 63.13%（1,102,553 / 1,746,530），整改前约 63.49%（1,094,109 / 1,723,312），M12.3 约 63.60%（1,083,953 / 1,704,265），M12.2 约 63.48%（1,057,165 / 1,665,281），M12.1 约 63.31%（1,049,127 / 1,657,243），M11.6 P2 约 62.88%（1,029,940 / 1,638,056），`1ea1f55` 约 63.20%（1,022,248 / 1,617,490），M11.5 约 62.62%（997,302 / 1,592,544），`v0.3.0` 约 65.80%。该口径未计入三个独立 MoonBit `.mbtx` 脚本的 23,612 字节。后续功能提交前用同一口径比较增量。

## 开发原则 · 以 MoonBit 为核心

**维护者明确要求以 MoonBit 作为项目的核心开发语言。** 规则解析、匹配、分析、追踪、策略验证、报告语义和关键回归测试优先使用 MoonBit。命令行和工作台共用同一套核心逻辑。Python 保留独立对照、基准和构建职责，JavaScript 负责浏览器交互及其测试。

新增功能优先完善可独立验证的 MoonBit 核心，再按实际需要扩展界面与外围工具。语言占比仅作开发方向参考，保留有效测试和独立验证，不通过修改统计配置或堆砌代码提高占比。

[生态边界与外部参考](../ecosystem.md)已整理到仓库中，接手无需本地简报。主仓维护 iptables 语义、稳定网络类型与唯一浏览器工作台。配套仓通过已发布的公共接口复用主仓，各自负责语法、语义、测试和外部对照。联合示例单独组织，避免主仓反向依赖、配套核心库互相依赖或为转发少数函数拆包。升级依赖时按[发布验收](roadmap.md#v030-发布验收)核对独立项目中的安装和调用结果。

## 每位接手者都要亲自写交接和开发日志

**除非用户明确说明本次只读，每位接手任务的人或 AI 都要在交付前亲自更新本文件，并在[开发日志](../development-log.md)中写下自己这一轮的记录。** 只改文档、测试或 CI 也一样。只读任务保持仓库不变，直接在对话中报告结论。

接手时先看本页的[接手状态](#接手状态)和最新一条开发日志，再核对工作区和提交。收尾时分别处理两处记录。

- **`agent.md` 写给下一位。** 更新当前状态、验证依据、未解决项和下一步。已完成事项移出待办，保留仍适用的约定与前人的有效结论。
- **开发日志写本轮经过。** 在顶部新增一条，写明日期、接手者、任务、关键改动及理由、实际验证结果、未验证范围和后续工作。有提交或运行链接时附上。保留旧条目，不把前人的验证写成本轮实测，也不留给下一位代写。

若因阻塞需要交接，照实记录进度与阻塞原因。写交接和日志不代表已获推送、关单或发布授权。

## 月赛提交验收

> **MoonBit 月赛提交要求（项目维护者指定）**
>
> 每次最终提交必须全绿。推送后核对远端 `main` 的提交 SHA，确认[该提交的 Actions 运行](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain)中 Windows、macOS、Linux 三项检查和 Pages 部署全部为 `success`。交付时附上 SHA 和运行链接。仅改文档也要复核新提交。
>
> 若有任务排队、运行中、失败、取消或跳过，先等结果或排查原因。修复后按新的 SHA 重新验收。把失败原因、修复提交和验证结果记入 [CI 失败日志](../ci-failures.md)。已删除的运行只保留编号，移除失效链接。

## 第一次运行

从仓库根目录执行。需要 MoonBit、Git、Python 3.10+。跨目标测试另需 Node.js 和本机 C 工具链。下文的 `python3` 在 Windows 可替换为 `python` 或 `py -3`。本机新开 PowerShell 后，运行 `& "$env:LOCALAPPDATA\Programs\MoonBit-MSVC\Enable-MoonBitMSVC.ps1"` 启用已安装的 MSVC x64，仅影响当前进程。

```sh
moon version --all
moon check --target all --deny-warn
moon test
```

- **工作台**　执行 `python3 scripts/build_web.py`，打开 `_build/web/index.html`。按[双版诊断样例](../../web/README.md#验收双版诊断)核对「相同 4」、左版 `PARSE006` 定位第 3 行及修正后提示消失。
- **跨入口回归**　[共享词法样例](../../examples/tokenization-cases.json)覆盖 LF、CRLF、规则命中第 2 列和默认策略第 3 列。复审时 Native 与 Wasm 对照了双版 36 份、策略验证 28 份及 14 个词法用例、入站路径 92 份，JS 与 Wasm 对照了单版 62 份、双版 36 份。具体命令见[按改动选检查](#按改动选检查)。
- **发布复核**　按[发布说明](../release.md#从标签构建)在干净副本重建。标签和源码 SHA 分目录，[校验脚本](../../scripts/check_release_provenance.py)的 `--commit` 必须填写从可信记录取得的完整提交号。此机旧目录 `_build/release/v0.2.0/build.json` 记录的是 `7df3647`，与正式标签不同，保留原文件。仅重建 `v0.1.0` 原提交且编译器支持时，脚本在临时根包关闭 `pub_struct_all_private` 并写入 `build.json`。

## 从哪里继续查代码

| 任务 | 先看哪里 | 回归时盯住什么 |
|---|---|---|
| 策略验证与双版对比 | [验证器](../../internal/verify/verify.mbt)、[范围划分](../../internal/verify/partition.mbt)、[比较器](../../internal/compare/compare.mbt)、[双版视图](../../web/compare.js) | [M8b 回归参考](#m8b-回归参考)检查反例优先级与预算。[M8a.1 基线验收](#m8a1-基线验收)检查首次差异与双侧定位 |
| 入站首包 | [DNAT 证据](../../internal/path/evidence.mbt)、[路径执行](../../internal/path/path.mbt)、[命令行](../../cmd/main/args.mbt) | [M8c.4 复核与交付](#m8c4-复核与交付)核对改写证据、过滤入口和共享步数 |
| [#10 基线](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/10) | [架构决策](../adr-001-architecture-split.md)、[报告对照](../../benchmarks/m7/check_equivalence.py)、[负例](../../benchmarks/m7/test_equivalence.py) | `--baseline v0.1.0` 选发布版，`--extended` 只扩大用例集。探针在独立临时副本构建，索引和预算保持私有 |
| [#11 索引](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/11) | [选轴](../../candidate_axes.mbt)、[写入](../../candidate_index.mbt)、[查询](../../candidate_query.mbt)、[最终判断](../../rule_conflicts.mbt)、[回归](../../rule_conflicts_wbtest.mbt) | 第 4 行头插后先命中，第 5 行的 `FW001` 关联第 4 行。70 列用例中第 4,096 对为 132/39，首个省略对为 132/40 |
| [#12 跨链](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/12) | [规则匹配](../../flow_match.mbt)、[共享预算](../../flow_budget.mbt)、[状态](../../flow_state.mbt)、[单步](../../flow_step.mbt)、[子链返回](../../flow_calls.mbt)、[放行证据](../../flow_accept.mbt)、[入口审计](../../entry_audit.mbt)、[回归](../../flow_wbtest.mbt) | 子链返回必须保留接口条件、来源和原因。只有兜底的 `FW008` 打印候选计数，切换过索引且需要此提示时才用旧轴重算 |
| [#13 解析器](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/13) | [策略数据](../../policy.mbt)、[表和恢复](../../parser.mbt)、[规则草稿](../../parser_rule.mbt)、[选项](../../parser_options.mbt)、[匹配](../../parser_match.mbt)、[扩展与动作](../../parser_extensions.mbt)、[回归](../../parser_test.mbt) | 首个错误保留原始行列，坏行不写入链。后续合法规则保留，出错表返回 `IncompletePolicy`，其他表可追踪 |
| [#14 工作台](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/14) | [results.js](../../web/results.js) 的 `groupFindings` / `renderFindings`、[app.js](../../web/app.js)、[style.css](../../web/style.css) 与 [浏览器测试](../../scripts/test_web.cjs) | 已完成。用 `d.code === "FW008"`、表名唯一、非不完整表、同表同链同 `cidr` 同服务集合和 `gated by unmodeled condition(s)` 控制折叠。[双网桥第 14、17 行](../../examples/docker-bridges.v4#L14-L17)各能定位，原始计数、复制和下载内容不变 |

[审计记录](../audit-86319e1.md)包含复现结果和验收条件。后续修改若改变报告，分别检查 CLI 样本和预算探针，记录具体策略、预算及字段差异。

## 按改动选检查

| 范围 | 从仓库根目录执行 |
|---|---|
| M25.1–3 小域证据 | `python -IB scripts/test_m25.py -v`、`python -IB scripts/replay_m25.py --rebuild`、`moon test internal/verify --filter 'M25*' --target all --deny-warn`。只复核固定报告可省略 `--rebuild`。单份四文件命令默认全局，局部须[明确传参](../m25.md#从一份报告开始)，不能把未知补成已判 |
| M19 固定连接状态 | `moon test --target all --filter 'M19*'`、`python scripts/check_m12.py --target native --release` 和[接口、回放与旧输出复验](../VERIFICATION.md#m19-固定连接状态复验)。`scripts/check_m10.py` 依赖 Git 已跟踪全部规则样例 |
| 可选步骤去重 #25 | `moon test --target all --filter 'Compact #25*'`，`python -m unittest discover -s benchmarks/compact`、`python benchmarks/compact/run.py --check`、`python benchmarks/compact/boundary.py`。性能复测单独保存新文件。该阶段仅内部 `render_comparison` 增加可选参数，后续 M19 的根包增量见上行 |
| 范围变化演示 #26 | `moon test internal/verify --filter 'Range demo #26*'` 共 2 项。`python scripts/check_range_demo.py` 重放两种分区、Native 和 Wasm 的原始报告，另测 M9 要求与 IPv6 大数。按[导出说明](../../examples/range-demo/README.md#复验与导出)核对示例包。运行 `python scripts/check_m10.py` 前确认 Git 已登记候选规则路径 |
| M16.5 来源取反 | `moon test internal/verify --filter 'M16.5*'` 共 7 项。用 `python benchmarks/m165/run.py --warmups 0 --rounds 1` 核对 Native、Wasm 及双侧回放。[同机测量](../../benchmarks/m165/README.md#同机结果)保留默认 2 次预热、7 轮采样。另按下方 M16.4.4 复测历史网格与输出上限 |
| M18 内置链 | `moon test internal/verify --filter 'M18*'` 共 12 项。按[入口选择复验](../VERIFICATION.md#m18-入口选择复验)检查 102 份进程报告、188 次单侧回放及两组定向变异。新示例需要和 `benchmarks/m10/seen.json` 一同复测 `python scripts/check_m10.py`，脚本使用 Git 跟踪清单 |
| M16.4.4 分区选择 | `moon test --filter 'M16.4.4*'` 共 7 项。按[复验步骤](../../benchmarks/m164/selection.md#复验)在 Wasm 和 Native 运行 `python3 benchmarks/m164/selection.py --target wasm --check`（Native 换目标），逐字节重放 15 组双模式报告并检查 8 次 16 MiB 边界。仅重新计时时指定 `--explicit`、构建路径和新输出文件 |
| M16.4.3 独立差分 | `moon test internal/verify/m164_differential_wbtest.mbt`、`python3 -m unittest discover -s benchmarks/m164`。按[仓内复验](../../benchmarks/m164/differential.md#仓内复验)将两份 CLI 和新的证据目录传给 `differential.py`。保留正反序、单包及共享预算和未知包次 |
| M16.4.2 局部切分 | `moon test internal/verify --filter 'M16.4.2*'` 共 8 项。按[复验步骤](../../benchmarks/m164/local.md#如何复验)生成当前局部副本，分别执行 `--check` 和 `--check-local`，再用 `check_prefix.py` 核对两份 Wasm。候选的 M12 检查加 `--local-grid`，主仓维持原门槛 |
| M16.4.1 分区基准 | `moon test internal/verify --filter 'M16.4.1*'` 共 2 项。运行 `python3 -m unittest discover -s benchmarks/m164` 及 `python3 benchmarks/m164/run.py --warmups 0 --rounds 1 --check`。完整测量和输入导出见[复测步骤](../../benchmarks/m164/README.md#如何复测)。`--check` 只对照 M16.3 原输出，不作为未来算法的正确性判据 |
| M16.3 范围证据 | `moon test internal/verify --filter 'M16.3*'` 核对 20 项。执行 `python3 scripts/check_m163.py --release` 和 `python3 scripts/check_m163.py --target native --release`，每端 192 份逐包对照，另查 6,000 条规则的两种零预算。再跑 `python3 scripts/check_m163_mutations.py` 和下方 M12 进程对照。见[本地复验](../VERIFICATION.md#m163-范围证据复验) |
| M16.2.4 交付复验 | `moon test internal/verify/m162_evidence_wbtest.mbt` 核对 5 项，`moon test internal/verify cmd/main --filter 'M16.2*'` 共 20 项。运行下方 M12 进程检查与 [SSH 回放](../m16-ipv6.md#回放-ipv6-ssh-变化) |
| M16.2.3 独立复核 | `moon test internal/verify/m162_grid_wbtest.mbt` 核对 2 项。运行下方 M12 进程检查。见[逐包样例](../m16-ipv6.md#m1623-独立复核)和[本地复验](../VERIFICATION.md#m1623-ipv6-独立复核) |
| M16.2.2 双版接入 | `moon test internal/verify cmd/main --filter 'M16.2.2*'` 核对 9 项。见[三组手算例](../m16-ipv6.md#单表基线与双版结果)和[复验记录](../VERIFICATION.md#m1622-ipv6-双版接入复验) |
| M16.2.1 IPv6 覆盖校验 | `moon test internal/verify/m162_coverage_wbtest.mbt` 核对 4 项，另跑 `moon test internal/verify/m12_coverage_wbtest.mbt` 保留 IPv4 覆盖回归。见[本地复验](../VERIFICATION.md#m1621-ipv6-覆盖校验复验) |
| M16.1 UDP 范围比较 | `moon test internal/verify --filter 'M16.1*'` 核对 6 项，`python3 scripts/check_m12.py --target native --release` 新增 12 份报告。见[本地复验](../VERIFICATION.md#m161-udp-范围比较复验)和 [IPv6 评估](../m16-ipv6.md) |
| M15.2 排除条件 | `moon test internal/verify --filter 'M15.2*'` 核对 9 项，`python3 scripts/check_m12.py --target native --release` 新增 11 份报告，含 6 次双侧回放。见[复验](../VERIFICATION.md#m152-排除条件复验) |
| M15.1 入站网卡 | `moon test internal/verify --filter 'M15.1*'` 核对 6 项。`python3 scripts/check_m12.py --target native --release` 含 7 份网卡报告、双侧回放及无效请求。`python3 scripts/check_m10.py` 核对 21 份开发文件和历史版本。见[复验](../VERIFICATION.md#m151-入站网卡复验) |
| M14 双版用户链 | `moon test internal/verify --filter 'M14*'` 核对 13 项。运行 `python3 scripts/check_m12.py --target native --release` 覆盖原平面报告和新增 8 份用户链报告。见[手写参考和反例](../VERIFICATION.md#m14-双版用户链复验) |
| 用户链切分与选表 | `moon test internal/verify/chain_oracle_wbtest.mbt`、`moon test internal/verify/chain_cuts_wbtest.mbt`、`moon test internal/compare` 分别核对 2、7、11 项。按[复验记录](../VERIFICATION.md#用户链切分与选表复验)检查多入口、预算、端口取反和选表原序号 |
| M13.3 扩展评估 | `moon test internal/verify --filter 'M13.3*'` 复跑 3 项。另按[分组统计](../m13.md#如何重算)导出 M13.2 的 10 行 JSON。两包切点注入只在仓外副本复现 |
| M13.2 范围对照 | `moon test internal/verify --filter 'M13.2*'` 复跑 6 项。核对[各包唯一归属](../../internal/verify/m13_coverage_wbtest.mbt)、[双侧证据](../../internal/verify/m13_evidence_wbtest.mbt)和[首个反例](../../internal/verify/m13_compare_wbtest.mbt)。原文或预算变更同步检查 3 个专项输入 |
| M13 独立模型 | `moon test internal/verify --filter 'M13.1*'` 复跑 4 项。`moon bench internal/verify/m13_bench_wbtest.mbt --release --target wasm` 比较两条求值路径，也可改 `native`。更改校验值前先按[复现与导出](../m13.md#复现与导出)复核两侧原文、范围和逐包预期 |
| M12 交叉复审 | `moon test internal/verify/m12_review_wbtest.mbt` 核对 9 项，`moon test internal/verify --filter 'M12.4*'` 核对 14 项。复跑下行进程检查，留意子网切分、121/122 步边界、同名来源、10,001 步回放和含 LF 的 16 MiB 上限。见[整改复验](../VERIFICATION.md#m124-外审整改) |
| M12 范围比较命令 | `moon test internal/verify/m12_query_wbtest.mbt`、`moon test internal/verify/m12_report_wbtest.mbt`、`moon test cmd/main/compare_range_wbtest.mbt` 分别核对 4、6、5 项。运行 `python3 scripts/check_m12.py --target native --release`，核对[原 33 份报告、双侧回放和输出边界](../VERIFICATION.md#m124-外审整改)、[M14 的 8 份补测](../VERIFICATION.md#m14-双版用户链复验)、[M15 的 18 份补测](../VERIFICATION.md#m152-排除条件复验)、[M16.1 的 12 份补测](../VERIFICATION.md#m161-udp-范围比较复验)、[M16.2.3 的 17 份补测](../VERIFICATION.md#m1623-ipv6-独立复核)及 [M16.2.4 的 SSH 示例](../VERIFICATION.md#m1624-交付复验)，共 89 份。M18 新增 13 份，合计 102 份。每端回放 188 条单侧追踪，等价或未知报告另查首尾完整格 |
| M12 整域判定 | `moon test internal/verify/m12_comparison_wbtest.mbt` 核对 11 项判定与证据，`moon test internal/verify/m12_coverage_wbtest.mbt` 核对 2 项覆盖，`moon test internal/verify/m12_replay_wbtest.mbt` 核对 5 项回放。保留 20/21 步分界、未知与差异共存、缺格及重叠被拒绝、左右步数及停止位置不同的用例 |
| M11 内部策略比较 | 执行 `moon test internal/verify`，或逐个执行 `moon test internal/verify/m11_regions_wbtest.mbt`，将文件名中的 `regions` 依次换成 `baseline`、`adapter`、`consistency`、`ipv4`。核对 9、4、16、7、2 项 |
| M11 定向变异 | `python3 scripts/test_m11_mutations.py` 复测判定器，`python3 scripts/check_m11_mutations.py` 在临时副本运行 Wasm 发布版。11 项逐一命中指定断言，前后各 9 + 2 项正常对照通过 |
| M10 离线回归 | [`python3 scripts/check_m10.py`](../../scripts/check_m10.py) 拒绝浅克隆，要求 `510dd4b` 是 `HEAD` 的祖先。见[复现说明](../m10.md#一次复现)。核对已见家族、历史摘要、无可比证据时的空值及双栈试评回放，根目录 `moon test` 不包含脚本测试 |
| M9 接入 | `moon test cmd/main/m9_wbtest.mbt`、`moon test cmd/main/m9_bounds_wbtest.mbt` 和 `python3 scripts/check_m9.py`。改接入模板时在独立仓库验收教学报告、阻断和修复。核对来源及两批报告，重放下载的反例 |
| 发布构建与溯源 | 在含完整历史和标签的干净副本执行 `python3 scripts/test_release_provenance.py`，再依次用 `python3 scripts/build_release.py` 构建 `v0.1.0`、`v0.2.0` 和 `HEAD`。旧版验收 `analyze` 和 `trace`，其余两次还检查 `compare`、`verify` 及违反要求时的退出码 4。`v0.3.0` 起另查三条范围证明与两条 `trace-path` 路径 |
| 入站首包 | `moon test internal/path cmd/main`，`python3 scripts/check_m8c.py --target native --release`，`python3 scripts/check_m8c.py --release` 和 `python3 scripts/check_m8c_mutations.py`。核对 92 份报告与 18 项指定断言 |
| 单表策略验证 | `python3 scripts/check_m8b.py --release` 检查具体包、范围及反例回放，`python3 scripts/check_m8b.py --target native --release` 同时对照两端的 JSON 和退出码 |
| M8b 反向检验 | `python3 scripts/test_m8b_mutations.py` 单测判定逻辑和错误输出。另按需运行 `python3 scripts/check_m8b_mutations.py`，在临时副本逐项注入 14 个错误，核对变异前与还原后的正常结果。若 MoonBit 变更失败格式，先确认指定用例、断言和汇总信息，再更新判定逻辑 |
| 双版本对比样例 | `python3 scripts/check_m8a.py --release`，再用 `--target native --release` 复跑。`python3 scripts/check_examples.py --release` 另查 A/B/C 的单次报告和诊断 |
| 分析与追踪 | `python3 scripts/crosscheck.py`，再用 `--target native --release` 复跑 |
| 索引和长链 | `python3 benchmarks/m7/check_dense.py`，再加 `--target native` 复跑。需要比较性能时运行 `python3 benchmarks/m7/preflight.py --current` |
| 解析与历史边界 | `python3 benchmarks/m7/check_boundaries.py` 和 `python3 benchmarks/m7/check_equivalence.py --extended`，再加 `--baseline v0.1.0` 复跑报告对照 |
| 工作台 | 依次执行 `python3 scripts/build_web.py`、`node --test web/graph.test.cjs`、`python3 scripts/check_web.py`、`node scripts/test_web.cjs`。按[验证说明](../../web/README.md#验证)配置 Playwright 和 Chrome，再跑 `python3 benchmarks/m7/test_web_mutations.py` 和 `python3 benchmarks/m7/check_web_mutations.py`。改动 `test_web.cjs` 的分组断言时同步更新变异清单里的见证 |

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

改动完成后按 [AGENTS.md](../../AGENTS.md) 收尾，查看所有生成接口的差异。`git diff --check` 只检查格式，仍要看实际变更。

```sh
moon check --target all --deny-warn
moon test
moon test --target all
moon test --target all --release
python3 scripts/check_coverage.py  # 需要全新检出或仓库外干净副本
moon info
moon fmt
python3 scripts/check_interfaces.py
python3 scripts/check_interfaces.py --root-baseline a91052c93dd3eb0881a28e608c5b683d1f0d1899
git diff HEAD -- '*.mbti'
git diff --check
git status --short
```

[主仓 CI](../../.github/workflows/stable_check.yml) 在 PR、推送到 `main` 或手动触发时运行。三平台均执行四后端调试与发布测试、M8b 和 M11 变异判定单测、Native 与 Wasm 的 M8b、M8c、M12 进程对照、M16.5 取反样例回放及 #26 范围报告复验与导出。Linux 还执行 `scripts/check_coverage.py`（每次清理并重测覆盖率，要求 ≥95.0%）、`benchmarks/baseline/check_baseline.py`（核对 `kernel.json` 并对照 CLI）、M16.4 双网格归档、15 组显式分区及 16 MiB 上限的 Wasm 重放（无耗时门槛）、#25 展开与双端边界复验、M16.3 逐包差分、M8c 的 18 项、M11 和 M16.3 各 11 项定向变异、历史版本对照、发布重建、JS 与浏览器验收等。M7、M8b 及工作台的实际变异注入、扩展报告对照和完整基准计时仍需另跑。只有 `main` 的非 PR 检查全部通过后才会[部署工作台](../../.github/workflows/pages.yml)。

## 提交与复测注意事项

每步保留可独立回退的改动，写清触发场景、对照提交、实际跑过的检查和未验证项。原始大日志放在 `_build/`。**测覆盖率时，把不同版本的源码副本放到仓库外**，否则嵌套的 `.trace.source` 可能导致 `conflicting trace metadata`；`scripts/check_coverage.py` 在全新检出（CI）中先清理覆盖率数据再测量，本地请在仓库外干净副本运行。若旧构建目录不可读，可在仓库外的干净副本测同一 SHA，避免改动原目录权限。推送、关单和发布分别按当次授权执行。

## M8 回归参考

### M8c.4 复核与交付

1. 按[专项检查表](#按改动选检查)和 [M8c 验收](../m8c.md#m8c4-独立验收)复跑。Windows RC1 与 WSL RC3 的全目标严格检查、调试及发布均已通过，Wasm 398、Wasm GC 357、JS 368、Native 387 项。两系统各检出 18 项定向变异，前后各 65 项路径和 CLI 正常对照通过。修改序列化或追踪事件时保留原事件和改写证据两者。
2. 根接口与 `a91052c` 一致。新增的 [`internal/path` 接口](../../internal/path/pkg.generated.mbti)已随源码提交。历史版本导出和 Native 探针共用 [`CLI_HELPERS`](../../benchmarks/m7/check_equivalence.py)，增加依赖根包的 CLI 内部包时继续同步更新。
3. [运行 #53](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777) 已核实 `518ee12acb0f5450b0ba99b2dfac22da41009463` 的三平台 Native 与 Wasm 入站路径对照、Linux 的 Wasm 定向变异及 Pages 部署。后续每次推送按[月赛提交验收](#月赛提交验收)核对最新 SHA。
4. [外审六项处置](../m8c-review.md#外审复测)已记录。原差分脚本仍按旧语义判断 NAT 规则级 DROP。复测时区分它与默认策略 DROP，按记录单独核对差异。P3-1 和 P3-3 保留保守语义，共享子链的出接口行为待 [M10](roadmap.md#集成与独立验证) 核实。

### M8b 回归参考

1. 按[检查清单](#按改动选检查)复跑。[原版 A](../../examples/ai-order.v4) 与[修改版 C](../../examples/compare/after.v4) 使用相同输入。A 的[四包要求](../../examples/verify/requirements.json)有 2 个违反，C 全部符合。A 的[范围要求](../../examples/verify/ranges.json)中，第三条的 `counterexample` 为 0，`203.0.113.8:42000 → 198.51.100.20:22` 仍由第 6 行放行。C 三条均为 `PROVEN`。逐点用[独立模型](../../scripts/check_m8b_ranges.py)核对，范围判定不依赖静态诊断或比较报告。
2. 保留[反例优先级](../../internal/verify/range.mbt)。分区与整批步数若耗尽，记录未覆盖区域。仅在完整覆盖且全部符合时给出证明。具体包模式累计超过 50,000 步则整批拒绝。验证根包接口与 `a91052c` 一致，按[体积复测](../m8b.md#本地验收)核对构建产物。若修改单包报告布局，同时检查[双版与验证共用的追踪片段](../../internal/compare/report.mbt)。
3. 保留[复测样本和证据范围](../m8b-retest.md)。范围按输入顺序共享 50,000 步，重要要求可独立执行。检查报告可选的 `assumptions`，以及等号写法 `--in-iface=-eth0`。涉及分区或追踪的改动复跑双栈逐点、跨链与历史对照。改动工作流时从干净副本检查 `moon check` 产生的接口首行变化。
4. 检查 [CI](../../.github/workflows/stable_check.yml) 上远端 `main` 的准确 SHA、三平台和 Pages。按上方月赛要求附运行链接。按照[发布验收](roadmap.md#v020-发布验收)核对独立调用方，配套项目另行评估。

**工具链与兼容**　[三平台工作流](../../.github/workflows/stable_check.yml)按独立步骤运行判定器与进程对照。`moon check` 在 RC3 已可能改写接口首行，[接口检查](../../scripts/check_interfaces.py)以已提交的 HEAD 为对照。在干净检出中执行 `moon info` 和 `moon fmt` 后，运行 `python3 scripts/check_interfaces.py` 检查七份接口（含新增的 `internal/path`）。未提交的新接口可先在独立临时 Git 树中核对。保留与 `a91052c` 的根包逐字节门禁。RC1 无法指定警告 102，三处结构体声明只启用 1–99 号警告。升级最低 SDK 后复核该例外。帮助换行已修复，保留[受信用法与普通错误分开处理](../../cmd/main/main.mbt)。

### v0.3.0 使用说明与示例

[发布说明](../release.md)按附件、库与源码分别列出复核步骤。用 [README 库调用](../../scripts/check_source.py)核对 SARIF 输出，再用 [Wasm 构建脚本](../../scripts/build_release.py)核对两条入站路径与三条范围要求。用[学习笔记](../security-learning-notes.md)复现四个包通过、范围退出 4 的差异。复验正式版时，下载同一标签下的四个附件核对摘要，并在独立调用方检查 [Mooncakes 的精确版本](../../scripts/check_package.py)。

### M8 技术验收与回归细节

**M8b 技术验收 4/4。** `97853e7` 包含 [`verify`](../m8b.md) 与审计修复，`45f82845b78d6ac81c69c96db09b8a02b53f85fc` 补齐 README、M8c 设计与示例。[运行 #51](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51297995833) 的三平台检查及 Pages 均通过，三个平台都执行了 28 份 Native 与 Wasm 报告及退出码对照。详见[修复复测](../m8b-retest.md)与[路线图](roadmap.md#m8b-开发进度)。[Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) 已按完成关闭，四项清单均已勾选。

**M8c 技术验收 4/4。** 开发版 [`518ee12`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/518ee12acb0f5450b0ba99b2dfac22da41009463) 已在 `main` 通过 Windows、macOS、Linux 和 Pages 验收，见[运行 #53](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777)。[`trace-path FILE QUERY`](../m8c.md) 追踪 IPv4 入站首包。先用[本机](../../examples/path/local.json)与[转发](../../examples/path/forward.json)查询重放[十行双表规则](../../examples/path/ingress.v4)。已完成[外审复测与修正](../m8c-review.md#外审复测)。[Issue #16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) 已按完成关闭，四项清单均已勾选。验收范围限于离线模型。`v0.3.0` 的 Wasm 附件已包含此命令。

#### 入站路径与词法

**M8c.1 目标证据**　[内部包](../../internal/path/evidence.mbt)依据原表序号、链名和指令位置核对停止事件。仅接受规则末尾无引号的 `-j DNAT --to-destination A[:P]`，端口沿用规则的十进制写法，范围 1–65535。后续改词法器或追踪原因时复跑[十三项回归](../../internal/path/evidence_wbtest.mbt)，保留四例单表追踪相同、插入及计数器、链名冲突、相邻词元缺空格和额外未知条件的检查。Windows 四后端调试及发布均已通过。 [共享词法器](../../lexer.mbt)按空格与水平制表符分隔字段，垂直制表符和换页符作为参数内容。双引号内反斜线转义紧随的非换行字符。复跑[词法回归](../../lexer_topology_audit_wbtest.mbt)时保留列宽、连续特殊字符和 LF/CRLF 恢复检查。

**M8c.2 跨表执行**　[路径执行](../../internal/path/path.mbt)先确认新连接首包。仅在目标证据充分时解释原单表的未裁决事件，并在改写后核对路由。NAT 的 ACCEPT 只允许继续。默认 DROP 是最终裁决，规则级 DROP 或 REJECT 停在 `unsupportedNatAction`。`ignoredTables` 列出两表模型以外的表及原序号。两阶段共用步数，最后一步发生改写时仍需核对路由。过滤入口有效但剩余为零时，报告含空步骤和下一位置。实际走到闭引号或独立 `!` 后缺分隔的规则时，在该行前报 `missingSeparator`，只保留此前的步骤。保留[路径回归](../../internal/path/path_wbtest.mbt)中的子链终止、返回、表反序、预算耗尽、未知条件和省略字段回放。

**M8c.3 命令与输入**　[`trace-path FILE QUERY`](../../cmd/main/args.mbt) 支持 `--format json`，两个输入至多一个用 `-`。续改[查询解析](../../internal/path/input.mbt)时保留顶层 `maxSteps`、仅转发路由可带 `outIface` 和省略字段回放。Windows Wasm、Native 的 [CLI 回归](../../cmd/main/path_wbtest.mbt)已通过。核对输出时保留含末尾 LF 的 UTF-8 字节限制，规则有解析诊断时退出 2 并保留报告，优先于未裁决的 3。改动 `parse_policy` 时复跑[空表回归](../../cmd/main/path_wbtest.mbt#L112)，仅含 `*nat` 和 `COMMIT` 两行的规则应退出 3，报告 `missingEntryChain` 且不消耗步数。

**M8c.4 独立进程对照**　运行 `python3 scripts/check_m8c.py --target native --release` 可复核[八组独立预期与边界](../../scripts/check_m8c.py)。M8c 验收时 Windows 上 Native 与 Wasm 的 92 份报告逐字节一致，退出码相同。两端各用报告中的查询重放 91 组，另 1 份用于核对 16 MiB 限额。每端 52 次过滤段回放，覆盖显式表缺入口、缺 COMMIT 与解析错误。隐式表、重复表、`missingSeparator` 或剩余零步只重放全程。后续若调整序列化，请复核 25,460 步样例中 28 字节的文件名，确保计入末尾 LF 后恰好达标，多 1 字节则无部分输出。

**多厂商审计后的修复**　[原候选审计](../m8b-cross-audit.md)只描述旧 ZIP。修复、独立复审和复审问题处置均已完成。拒绝孤立 CR 和单行超过 10,238 个 UTF-8 字节的规则。Windows 和 WSL 分别检出 14 项定向变异与 44 项额外变异，已还原并通过正常对照。M8b 验收时两系统调试与发布均通过 Wasm 357、Wasm GC 321、JS 332、Native 346 项。

#### 双版对比

- **M8a 比较核心**　[双侧追踪](../../internal/compare/compare.mbt)按零基序号记录首次不同。序号等于某侧步骤数时，取该侧停止位置，缺少位置时只展示原因。[回归](../../internal/compare/compare_wbtest.mbt)覆盖未裁决优先和未知原因。未建模的参数值可能不在追踪中，`firstDifference: null` 不能证明两版规则等价。

- **M8a 命令行**　[`compare LEFT RIGHT PACKETS`](../../cmd/main/args.mbt) 默认输出 JSON，可选 SARIF。两侧表序号分别从零开始。退出码按解析错误、未裁决、静态阈值的顺序判定，单纯改变裁决返回 0。[命令行测试](../../cmd/main/compare_wbtest.mbt)含标准输入、来源、选表和退出码。

- **M8a 双侧回放**　[工作台](../../web/compare.js)首次打开「双版对比」会回放 A → C。选第 4 包，点右侧「首次不同」和「最终裁决」应分别定位第 6、8 行。[浏览器验收](../../scripts/test_web.cjs)已通过，复测时保留两侧不同表序号、渲染失败后原报告可导出和窄屏长路径定位。

- **M8a.1 双版验收**　[验收脚本](../../scripts/check_m8a.py)对两侧分别运行 `analyze`，即便显式选表也要保留完整文件的诊断和顺序。18 组样例包含 7 组词法对照和先停止侧在左、在右两种情况，首次差异分别验证第 3 行停止和第 5 行继续执行。[JS 对照](../../scripts/check_web.py)沿用同一检查。

- **M8a.1 工作台**　[双侧回放](../../web/compare.js)首步与停止位置共用同一个进度，点击「首次不同」要同时核对两侧高亮。双版报告使用紧凑 JSON。[浏览器回归](../../scripts/test_web.cjs)覆盖带 BOM 的查询、协议别名、异常回包和表控件渲染失败后的恢复。

- **M8a.1 命令行**　[路径转换](../../cmd/main/main.mbt)按主机分隔符处理文件名。POSIX 的反斜线编码为 `%5C`，Windows 扩展长度路径保留盘符和 UNC 主机名。双版报告的 16 MiB 限额包含末尾换行。[路径测试](../../cmd/main/main_wbtest.mbt)和[字节边界测试](../../cmd/main/compare_wbtest.mbt)可用 `moon test cmd/main` 复核。

#### 策略验证

- **M8b.1 判定与 M8b.2 输入**　[验证器](../../internal/verify/verify.mbt)只从规则裁决和默认策略读取结果，区分单包 `StepLimit` 和整批超限。[最小回归](../../internal/verify/minimal_wbtest.mbt)固定了禁止放行与必须丢弃的差别，五项反向变异均已检出。[要求解析](../../internal/verify/input.mbt)先取出 `expect`，再复用 [M8a 单包校验](../../internal/compare/input.mbt)。后续改动时保留 `compare` 对额外字段的拒绝。

- **M8b.3 范围划分**　[分区器](../../internal/verify/partition.mbt)已修复 F3、P2-05。按整条要求排除确定不匹配的协议、接口、地址和端口，保留可能未裁决的切点。跳转只有在可能进入目标时才收集子链切点，确定结束当前链时停止扫描。实际追踪仍执行原表。[路径和预算回归](../../internal/verify/range_wbtest.mbt)保留接口未知、取反、跳过规则的步数及共享预算的两种顺序。[几何](../../internal/verify/partition_wbtest.mbt)与[报告](../../internal/verify/report_wbtest.mbt)核对四轴覆盖、IPv6 端点、顶层键和两类预算原因。Windows Wasm 与 Native 的 24,960 点对照一致。扩展追踪器时同步核对字段歧义、返回和跳转语义。现已沿跳转收紧子链范围，按[保守回退规则](../m8b.md#用户链切分的边界)处理多入口、取反和碎片化端口集合。

- **M8b 独立验收**　[进程验收](../../scripts/check_m8b.py)对照 13 份具体包、15 份范围报告和 34 次范围回放。Windows Native 与 Wasm 发布版的 28 份报告和退出码一致，WSL RC3 Wasm 亦通过。保留显式选表的全文件诊断、第二张同名表的序号和停止原因、`assumptions` 的触发条件与顺序。[范围对照](../../scripts/check_m8b_ranges.py)逐点检查小范围互斥与覆盖，对 IPv6 `/63` 断言两段 `/64` 的完整区间和四个端点，回放所有违反分区并抽查其余路径。若修改序列化格式，一并调整 16 MiB 见证的填充长度，确认含末尾 LF 恰好达标和多一字节拒绝。

- **M8b 命令与范围输入**　[`verify FILE REQUIREMENTS`](../../cmd/main/args.mbt) 默认核对至多 256 个具体包，显式 `--mode ranges` 时接受至多 16 项[范围要求](../../internal/verify/range_input.mbt)。[入口测试](../../cmd/main/verify_wbtest.mbt)保留退出码顺序 `2 → 4 → 3 → 1 → 0` 与输出字节边界。后续如增加依赖根包的 CLI 内部包，同步更新[探针导出清单](../../benchmarks/m7/check_equivalence.py)中的 `CLI_HELPERS`，复跑 [Native 库探针](../../benchmarks/m7/native.py)。

- **M8b 命令回归**　[入口测试](../../cmd/main/verify_wbtest.mbt)已覆盖 `FORWARD`、误选 `nat`、未选表的解析错误、符合分区的追踪步骤、256/257 项和具体包 50,000/50,001 步边界。[命令行输出](../../cmd/main/main_wbtest.mbt)保留单个末尾 LF、用法换行和不可信文本转义。Windows Wasm 与 Native 调试和发布各通过 25 项。

- **M8b 输入复核**　[共用检查](../../internal/terminal/input.mbt)按原始字节拒绝孤立 CR 和单行超过 10,238 个 UTF-8 字节的规则，首行计入 BOM，行尾 LF 或 CRLF 不计。[工作台](../../web/app.js)在文本框归一化换行前检查导入文件和浏览器提供的粘贴、拖放文本。根包直接解析保持原行为。Windows 双后端已复核 20 组规则的两种验证模式，离线 Chrome 已通过[浏览器回归](../../scripts/test_web.cjs)。后续跨平台复测保留[长注释和临界字节样本](../../benchmarks/m7/check_boundaries.py)。

- **M8b 工作台样例**　[正式构建](../../scripts/build_web.py)和 [M7 变异](../../benchmarks/m7/check_web_mutations.py)共用样例读取函数，按原始字节校验，保留 BOM、行尾空格和制表符。Windows 已通过[样例与判定器测试](../../benchmarks/m7/test_web_mutations.py) 9 项及离线 Chrome 回归，10 项浏览器变异均在指定断言检出。后续调整输入限额时同步核对 [MoonBit 桥](../../cmd/web/bridge.mbt)和样例读取函数，保留拒绝无效 UTF-8、NUL 或孤立 CR 后仍能导出原报告的检查。

- **M8b 审计修复**　[定向变异](../../scripts/check_m8b_mutations.py)由 8/14 提升至 14/14，Windows 和 WSL 上均使用 Wasm。两组双栈样本共 236,160 个组合，裁剪前后逐点结果一致。只含无关 UDP 规则或未引用链的两条专项回归，各用一个分区证明符合。保留真正需要 257 个分区时的 `regionLimit`。

- **M8b 变异判定复核**　[预算对照](../../scripts/check_m8b.py)逐项核对表、链、代表包、停止位置和全部步骤，包括奇数端口对应的 LOG 命中。[变异脚本](../../scripts/check_m8b_mutations.py)只接受指定模块、文件和完整用例名下已核实的断言内容及差异。Windows RC1 与 WSL RC3 分别通过 [11 项判定单测](../../scripts/test_m8b_mutations.py)和 14/14 项 Wasm 变异。改用例名或升级 SDK 时，先在独立副本核实真实失败输出，再调整预期。

- **M8b F4 追踪性能**　[追踪器](../../trace.mbt)在一次追踪内复用已找到的目标链。前 32 个不同目标按名称逆序查找，再遇到新目标才建整表索引。入口仍取首个同名项，跳转仍取最后一项。[回归](../../trace_entry_test.mbt)覆盖调用间修改链数组、深层跳转与停止位置。Windows 上 19,000 条未引用链、4,096 个双跳分区已复测。超过 32 个不同目标的路径仍可能逐包建索引，后续评估时保留阈值两侧样本。

- **v0.3.0 版本核对**　[模块清单](../../moon.mod)、[库与命令行版本](../../moon_fwcheck.mbt)和[版本测试](../../moon_fwcheck_test.mbt)已同步。后续升版同时更新三处和 README 版本指引。仅在 Mooncakes 发布后才更新库安装命令。[本地发布构建](../../scripts/build_release.py)检查附件 `main.wasm --version`，[独立调用方](../../scripts/check_package.py)对照实际导入包的 `version()` 与该包清单。历史对照保留 `v0.1.0`。

## 历史版本与恢复点

**v0.3.7 预发布版**　获取带注释标签 `git fetch origin tag v0.3.7`，核对 `git rev-parse 'v0.3.7^{commit}'` 与[发布记录](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.7)。在完整仓库中用 `python scripts/build_release.py v0.3.7` 重建。下载的四个附件另存至独立目录，用 `python scripts/check_release_provenance.py DIR --commit SHA --version 0.3.7` 校验。用附件 `moonrun main.wasm --` 替换源码命令前缀 `moon run cmd/main --`，复验 [IPv6 SSH](../m16-ipv6.md#回放-ipv6-ssh-变化) 和[双向变化的两种报告](../../benchmarks/compact/README.md#生成与展开)。

**M16.1 回滚点**　用 `git fetch origin tag v0.3.5` 获取带注释标签。核对 `git rev-parse 'v0.3.5^{commit}'` 与[预发布页](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.5)和 `build.json` 的提交号。用 `git worktree add --detach ../Moon-Fwcheck-v035 v0.3.5` 在新目录中检出，保留当前分支。按[DNS 示例](../m16.md)验证 UDP 不同、TCP 等价。只在 GitHub 预发布，库安装仍用 Mooncakes 0.3.0。

**M8b 回滚点**　带注释的标签 [`m8b-checkpoint`](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/m8b-checkpoint) 固定审计修复提交 `97853e7806535ab8d9fe853970de5bb687677b58`。可用 `git rev-parse 'm8b-checkpoint^{commit}'` 核对提交，或用 `git worktree add --detach ../Moon-Fwcheck-m8b m8b-checkpoint` 在独立目录恢复这版源码。若要回到开发前的稳定版本，仍使用 `m8a.1-stable`。

仅在复现 M8b 开发前的状态时，按需获取下方历史标签并在独立工作树中检出。浅克隆进行历史对照时，先确认 `v0.1.0` 和 `d73a0ac` 等对象已存在。

```sh
git fetch origin tag m8a.1-stable
git rev-parse --verify 'm8a.1-stable^{commit}'
git show --no-patch m8a.1-stable
git worktree add --detach ../Moon-Fwcheck-m8a1 m8a.1-stable
```

| 用途 | 固定版本与证据 |
|---|---|
| M8b 规划起点 | `b33452504ff2d54be5dbbafe51b6a1a0c0d54b3d` 仅在稳定标签之后更新四份文档。[该次检查与部署](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51233412251)通过。恢复代码时仍使用下方标签 |
| M8b 开发前的恢复点 | [M8a.1 稳定标签](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/m8a.1-stable)指向 `e2381b9be8bb52c74738c6bdb2b8ec1825eda749`。[该提交的三平台检查及 Pages 部署](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51230903731)均成功。见[比较与验收说明](../m8a.md) |
| 增量修复与 M8a 方案 | `1ec35391cd29c556bc2f1fcd0c9ae3a84bce02fd` 的 [Windows、macOS、Linux 和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51215698802) 均为 `success`。新增的两个 Linux 验收步骤均通过。后续提交另按上方清单核验 |
| 增量审查 | [`c09b818` 的检查和部署](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51113829659)在本轮修复之前。工作台恢复、Native 比较器和 CI 变更的复现见[修复记录](../audit-c09b818.md) |
| M7 修复与基准归档的交付提交 | `38538ef122fbe85147f19aea68c6045bd8268401` 的 [Windows、macOS、Linux 和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51109650997) 全部为 `success`。[在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/) 已核对 10 个新增协议选项 |
| 三版本复测 | [原始数据与结论](../../benchmarks/m7/review.md#三版本复测)比较优化前 `d73a0ac`、发布版 `a91052c`、修复后 `399d389`。`7a70cea` 归档数据，后续文档提交未改分析器 |
| 跨厂商评审 | Opus 和 Neon 评审的是 `4fc09b0`。[反馈、验证依据和行为差异](../../benchmarks/m7/review.md#跨厂商复核与修复)已归档 |
| 下载版与库 | [v0.3.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0) 的四个附件与 [Mooncakes 0.3.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0) 共用版本号。早期 [v0.1.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0) 附件保持原样 |

[M6.5 拆分与验证](../adr-001-architecture-split.md)、工作台 [#14](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/14) 分组和 [M7 #7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7) 已完成，对应的历史 Issue 均已关闭。

## M8a.1 基线验收

用 [M8a 样例](../m8a.md#第一组验收)从源码复跑。管理网 SSH 的首次差异在第 6 行，右侧最终命中第 8 行。若第 6 行只改了行号或仍匹配所测 HTTPS 包，路径应相同。Docker 连接状态未知仍未裁决，不得默认成 `NEW`。

```sh
moon run cmd/main -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json
python3 scripts/check_m8a.py --target native --release
python3 scripts/build_web.py
python3 scripts/check_web.py
```

- M8a.1 固定前的本地调试和发布版各通过 Wasm 305、Wasm GC 281、JS 292、Native 294 项。Windows 上测试前三个后端及离线 Chrome，Native 在 WSL Ubuntu 24.04 使用 MoonBit 与 Zig CC。覆盖率在仓库外的独立源码副本测得 4695/4957。三平台和部署结果见上方稳定标签记录。
- [双侧对照](../../scripts/check_m8a.py)含 11 组输入。Native 和 JS 各有 22 份报告与 Wasm 一致，保留 URI 和表序号。单版桥接 34 份报告通过。原有 136 项变异和本次另外注入的 4 项双版错误均检出。根包及两命令入口接口不变，新包见 [internal/compare](../../internal/compare/pkg.generated.mbti)。
- [查询校验](../../internal/compare/input.mbt)依赖 `preserve_number_repr=true` 检查原始十进制数字。工作台支持原始查询文本开头的一个 BOM。[双版来源](../../cmd/web/compare.mbt)要求已编码的 ASCII URI 引用，错误转义在追踪前拒绝。
- [报告组装](../../internal/compare/report.mbt)分段写入，校验完整输出大小后才交付。复用单版紧凑报告的数组边界，调整 [report.mbt](../../report.mbt) 时复查[转义、步骤顺序与大小边界](../../internal/compare/report_wbtest.mbt)。仍需在内存中保留整批追踪及最终字符串。满步数 SARIF 的 Windows 进程峰值工作集中位数为 Wasm CLI 97.6 MiB、Node 运行 JS 桥 148.4 MiB，输入与对照方法见[本轮日志](../development-log.md)。

## M7 本轮结论

| 已处理 | 下次改动时保留的行为 |
|---|---|
| `7ad8c75` 接口通配 | `-i +` 和 `-o +` 匹配空前缀，取反恒假。具体接口约束参与缓存匹配。覆盖[跨入口复用](../../flow_entry_audit_wbtest.mbt)和[自定义链](../../trace_entry_test.mbt) |
| `9036638` 输入兼容 | [十种协议名称](../../match_space_test.mbt)与数字等价。仅 TCP/UDP 建模端口。未支持的扩展仍可能未裁决。[点分 IPv4 尾部](../../ipv6_test.mbt)仍属于 IPv6 |
| `399d389` 混合端口证据 | 同一入口和通道内，已知和未知端口的来源各自不足半空间，合并去重才达到阈值时，只给通用 `FW008`。[回归](../../entry_scope_wbtest.mbt)检查证据行与服务名 |
| 性能复测 | 保留当前选轴策略。混合链预算回退会重扫未切换的链。若单独优化，核对旧计数、预算和诊断顺序。复测时区分输入行数、遮蔽索引实际写入数和端口段引用数 |

[本地回归](../../benchmarks/m7/review.md#本轮本地回归)的调试和发布版均通过 Wasm 285、Wasm GC 271、JS 278、Native 278 项。两条历史对照各 1,528 份报告一致，跨链对照 246 份策略、2,950 组预算通过，变异检出 136/136，工作台与 Wasm 对照 34 份报告。新增行为差异由[边界检查](../../benchmarks/m7/check_boundaries.py)单独验证。一致性结论仅覆盖已测样本。

复现 [JS 和 Native 计时](../../benchmarks/m7/README.md#三版本退化复测)时固定被测提交。测新版本再把参数改为相应 SHA，保留历史数据。

```sh
python3 benchmarks/m7/degradation.py --review --current-ref 399d389
python3 benchmarks/m7/native.py --current-ref 399d389
```

**证据边界**　接口通配已核对 legacy 与 Linux 源码和双栈 nft 离线翻译。未向真实内核加载规则。维护者提供的 `Moon-Fwcheck-独立评审报告-最终版.md`（Opus）和 `moon-fwcheck-acceptance-review-gemini-neon-r2.md`（Neon）未入库。Opus 可能参与过早期修复，两方都看过部分历史结论。缺少 Opus 工具包和 Neon 逐轮数据，未独立复跑原 50 套样例或复现原报告比值。CLI 前导零约定、工作台按文案折叠和进一步拆分分析器可单独评估。

## 对照和复核提交

| 版本 | 用在哪里 |
|---|---|
| `d73a0ac` | M7 优化前的对照。[preflight.py](../../benchmarks/m7/preflight.py) 和 [check_equivalence.py](../../benchmarks/m7/check_equivalence.py) 共用这个默认值 |
| `a91052c` | `v0.1.0` 标签所指提交，已含索引优化与工作台修复。M6.5 检查重构是否改变了这个版本的公开行为 |
| `d9ff87f` | M6.5 开始前的 `main`，[当时的三平台检查及部署通过](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/50633546784)。相比发布版，补了验收脚本、部署与文档，`.mbt`、`.mbti` 没有变化 |
| `2109fbe` | M6.5 拆分后的原测试基线。历史复现需要这个提交的源码和测试，以及下一行的清单 |
| `3809f26` | 历史变异清单。在当前检出运行 `python3 benchmarks/m7/check_mutations.py --original`。确认 194 项测试、32 检出、38 幸存、0 错误，仅退出码 1 不足以证明复现 |
| `755f6fd`、`31724a9`、`3c48934` | 工作台分组、[退化基准](../../benchmarks/m7/degradation.py)以及扩展变异测试 |
| `7d79462`、`d2262b1`、`86319e1` | [五项遗留问题修复](../../flow_bugfix_wbtest.mbt)、[第一轮](../../round1_redteam_wbtest.mbt)及[第二轮](../../round2_redteam_wbtest.mbt)加固。跨链诊断和计数已出现经审查的差异，详见 [M7 记录](../../benchmarks/m7/review.md) |

## 历史验收记录

<details>
<summary>展开查看重构与审计时的测试规模、环境和已知差异</summary>

### 重构记录 · 合并重复判断（`4fc09b0`）

重构前的全绿基线为 [`d0dab53`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51062740082)。以下是当时的实现和验收记录。

- [匹配逻辑](../../flow_match.mbt)统一处理入口接口、地址和端口求交。`ACCEPT`、`JUMP` 和 `GOTO` 共用条件，源地址的资格判断仍由调用方负责。改动时跑 [分区与独立区间回归](../../flow_wbtest.mbt) 和 [跨入口缓存回归](../../flow_entry_audit_wbtest.mbt)。
- [链尾返回](../../flow_state.mbt)和[子链放行](../../flow_accept.mbt)按确定、可能的顺序处理。保留证据合并顺序，尤其是同一行有多个来源或解释被截断时。
- CLI 和工作台共用[输入校验](../../internal/terminal/input.mbt)。只有 [internal/terminal 的生成接口](../../internal/terminal/pkg.generated.mbti) 新增了内部校验函数和错误类型。根包和两个命令入口的接口与发布版一致。[工作台](../../web/app.js)按当前请求恢复控件，忽略已取消任务的迟到结果。

### 重构时的本地验收（Windows）

- 调试和发布版均为 Wasm 274、Wasm GC 260、JS 267 项通过，默认覆盖率 4251/4496。Native 由三平台 CI 验收。
- 定向变异 70/70、56/56、工作台 10/10，零幸存、零错误。发布版对照 205/205 通过。离线 Chromium、项目子路径、源码调用方、工作台与 Wasm 的 28 份报告均通过。
- Wasm 扩展对照与 `d0dab53`、`d73a0ac`、`a91052c` 各 1,528 份报告逐字节一致。`check_flow.py` 默认的 246 份策略、2,950 组预算通过。另用临时探针补充 144 份双栈、接口通配、否定网段和跳转组合，合计 390 份策略、4,678 组预算与 `d0dab53` 的诊断和计数完全一致。补充用例未加入常规 CI。

### 上轮审计修复记录（`d0dab53`）

**[原审计的八项发现](../audit-86319e1.md)及复核发现的同名表追踪问题均已修复。** `86319e1` 是[修复前的全绿基线](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/50805000358)。交接时用 `git rev-parse HEAD` 获取当前 SHA，在顶部的 Actions 列表按 SHA 核对，避免引用旧结果。

### 上轮提交前复核（Windows）

- MoonBit `0.1.20261126`、Python 3.12.14、Node.js 26.13.0。`moon check --target all --deny-warn` 通过。调试和发布版均为 Wasm 272、Wasm GC 258、JS 265 项通过，默认覆盖率 4296/4572。此机缺少 MSVC，Native 由三平台 CI 验收。
- [桥接回归](../../cmd/web/bridge_wbtest.mbt)覆盖按名称兼容、索引越界、名称不符和静态报告顺序。[离线浏览器](../../scripts/test_web.cjs)验证第 6 行表缺少 COMMIT、第 8 行表存在解析错误，页面、JSON 和 SARIF 定位一致。补测 Worker 构造失败、空回包、真实 Worker 重试，以及导出失败与追踪失败相互独立。
- [跨链探针](../../benchmarks/m7/check_flow.py)的 246 份策略和 2,950 组预算与 `86319e1` 完整一致。JS 桥与 Wasm 的 28 份报告、图布局 7 项、源码调用方、示例、52 条参考追踪、108 条长链追踪和边界检查通过。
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

- [词法与拓扑回归](../../lexer_topology_audit_wbtest.mbt) 8 项。换回 `86319e1` 的拓扑代码有 4 项失败，换回旧词法器会耗尽内存。
- [check_web_mutations.py](../../benchmarks/m7/check_web_mutations.py) 先跑未变异对照，每项变异只认指定小节里的指定断言。缺依赖、启动失败、其他断言和超时均计为错误。判定负例在 [test_web_mutations.py](../../benchmarks/m7/test_web_mutations.py)。

### 86319e1 历史验收结果（修复前）

- **变异测试**　根包 Wasm 244 项。现行清单检出 70/70 和 56/56，均无编译错误或超时。工作台正常对照通过，另跑 10 个 JS 变异，逐条确认均出现断言失败。`--release-control` 只将最初 27 项补测放到发布版上，205/205 通过。
- **报告和退出码**　CI 的两条默认 Wasm 对照各 142 份，另在本地加 `--extended` 后各 1,528 份一致。负例 `test_equivalence.py` 应打印预期的 `changed-driver` 差异并以 `OK` 结束。
- **库调用和接口**　CI [源码调用方](../../scripts/check_source.py)核对实际依赖路径并执行 README 示例，得到 SARIF 2.1.0 的 `TRACE001`，TCP 443 在 `filter/INPUT` 第 3 行 `ACCEPT`。所有 `.mbti` 与 `a91052c` 一致。
- **跨链**　[JS 对照](../../benchmarks/m7/check_flow.py)覆盖 246 份策略、2,950 组预算。默认模式通过，计数为 `staleDefaultDropped=116`、`staleReasonDropped=20`、`earlierRelatedLine=53`、`addedReasons=229`、`extraExpansion=1`。`--strict` 实测在预算 185 首次报差，关联行从 10 变为 9。不要将默认通过解读为逐字节相同。
- **测试环境**　Linux CI 调试和发布版均为 Wasm 256、Wasm GC 244、JS 249、Native 251 项通过。Windows 本地复跑默认与三个非 Native 发布目标，默认覆盖率 4236/4521，工具链为 MoonBit `0.1.20261126`、Python `3.12.14`、Node.js `26.13.0`。
- **示例和浏览器**　Wasm、Native 分别通过 12 条 A/B/C 追踪、52 条参考追踪和 108 条长链追踪。JS 桥与 Wasm 的 28 份报告一致。图布局 7 项、Chromium 离线 10 个场景及本机项目子路径通过。

</details>
