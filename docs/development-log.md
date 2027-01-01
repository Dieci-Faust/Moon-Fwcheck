# Moon-Fwcheck 开发日志

每位接手者在交付前亲自写一条新记录，最新的放在最上面。用户明确要求只读时，保持仓库不变。当前进度与下一步同步写入 [agent.md](../agent.md#接手状态)。CI 失败的详细排查另记在 [CI 失败日志](ci-failures.md)。

记录日期、接手者、任务、改动理由、实际检查及结果、未验证项与下一步。提交和 Actions 只引用已核实的版本。最终提交自己的 SHA 和运行链接随交付回复提供，避免为回填自身 SHA 反复产生新提交。

## 2027-01-01（UTC） · Codex 总负责人 · 第六轮授权推送

收到维护者授权。推送前复核 977 份源文件、138 项产物与日志摘要、75 对四文件的两轮重建及各仓远端第五轮基线，确认暂存区为空且无同名标签。按[本地验收](#2027-01-01utc--codex-总负责人--第六轮四仓验收)清单提交配套仓并核对 GitHub main，分别为 [P21 aa4850b](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/commit/aa4850bcea958437f514283c31a3a8bb49e029d9)、[M2.6.5 af6d038](https://github.com/Dieci-Faust/Moon-Netpol/commit/af6d038f5a1d9b4b1aaea85da60ded3cd1984ed0)、[M4.5 6e34759](https://github.com/Dieci-Faust/Moon-Nftcheck/commit/6e34759c3dbc5c927687cf5ffa5328fb02954384)。主仓在已验收候选上仅补本条、总路线图与交接说明。四仓共 67 处文件改动，包含 7 个新增文件。

先验证精确 SHA 的主线 CI 及主仓 Pages，再建四仓同名注释标签 `checkpoint-2027-01-01-r6`，核对解引用与标签触发的作业。最终提交与运行链接记录在本机 `_build/r6-checkpoint-20270101/handoff.md` 和交付回复。保留本地及托管包各自的摘要。未授权发版或新一轮指派。

## 2027-01-01（UTC） · Codex 总负责人 · 第六轮四仓验收

**范围与结论。** 从 Codex App 确认四个第六轮会话完成后，按[总路线图](../ROADMAP.md#2027-年第六轮目标)核对实际工作树。四仓 `main` 均停在 `checkpoint-2027-01-01-r5` 对应的提交。每仓另安排三位独立审查者，共十二位。以下为 Windows 新副本本地验收，已通过。保留初次失败记录及全部先前候选。

| 仓库 | 总负责人复跑与整改 | 独立复审抽查 |
|---|---|---|
| Fwcheck M25.2 | Wasm、Wasm GC、JS、Native 的调试和发布模式各通过 654、598、609、643 项。19 组黑盒与 8 份接口正文通过。为 21 个旧边界增加 Native 与 Wasm 直接逐字节比较。两次重建各 75 对四文件一致 | 1,164 组输入的两种模式共 2,328 份。823 组网格不同，错选 1,646 次全部拒绝。另核对 1,764 份换序及预算报告，23,705 次费用、中断与边界改写均拒绝 |
| Playgrounds P21 | 修复接收与代表包复制、定位并发时的取消竞态，拒绝同组跳过或 TODO 测试。重建 ZIP 与 VSIX，七模块双端各 158 项，Node 24 和 26 各 152 项。净副本接收、120 次预期拒绝、3 项正控通过 | 单换回旧宿主时新增四项均失败，新宿主均通过。重编字节相同，定向 42 项与额外 11 项通过。重建前的图形记录单列 |
| Netpol M2.6.5 | 修订复跑手册，全程在同一新副本完成。新增 448 Pod 叠加非法定位的错误优先级回归。RC1 三端调试与发布各 109 项，每端 163 次 CLI，Wasm、JS 各检出 72 个变异。68 项归档与双版本消费者通过 | 386 份定位与完整报告和指定查询一致。另验 182 项参数、21 项叠加预算和 8 项双向大证据，六行恰 4 MiB 通过，多 1 字节整批拒绝 |
| Nftcheck M4.5 | 公开接口仅增 `Chain::dport_cuts`。Wasm、JS 调试与发布各通过根包 125 项、消费端 13 项。5 段和 7 段均只在 8001 改判。100 项归档解包复跑通过 | 满限两链各 65,494 个切点。另抽查 96 对规则的 6,291,456 对逐点结果，8,192 个代表恰满，8,193 个拒绝。两端 36 项变异均检出 |

**跨仓对照。** 用独立检查器直接读取 P21 验收包的 07–09 规则、模板与报告。两种分区各复核 96 次，46 已判、50 未知。查询模板和报告与主仓逐字节相同，规则文本仅换行有别。绑定摘要按各自原始字节核对。09 格 5 所选为 `.3:22`，代表为 `.2:22`。八包例 4 格 20 步时全局有 4 包未知，局部明确收回 4 包。保留三档回退例和确有网格差异的例子。

**交接。** 本机 `_build/r6-accept-20270101/handoff.md` 记录 12 人分工、各仓基线、7 个新增文件、复跑命令、候选摘要及证据位置。P21 用其仓内 `_build/p21-e1e2c6d/accepted/`，保留 `final/` 旧件。未复验真人剪贴板与跨机交接，未新增内核、集群或独立留出集实测。未暂存、提交、推送、打标签或发布。第六轮精确 SHA 的远端验收与主仓 Pages 均待授权推送后进行。

## 2027-01-01（UTC） · Codex · M25.2 单链双分区独立复核

我接手时核对了 `git status`、`main`、HEAD 和 `checkpoint-2027-01-01-r5^{}`。三者指向 `55510efafe9d42432522c46db1a07a188a99b106`，工作树已有总负责人的三份启动记录，原文均保留。[已通过的 Actions](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53112551313) 属第五轮。先核对单链的切点、整对回退、格名额与步数合同，再把[六档手算和反例](../ROADMAP.md#主仓第六轮验收细则)写进本仓路线图。没有用启动对照或旧报告推导预期。

**改动。** 我扩展了[独立检查器](../scripts/check_m25.py)、[黑盒](../scripts/test_m25.py)和[双端复跑](../scripts/replay_m25.py)，更新三平台工作流说明、[使用手册](m25.md)、[专项验收](VERIFICATION.md#m252-双分区复验)和接手状态。单文件脚本默认全局，局部按来源段重新筛端口切点。任一有效来源取反在域内留下两段时，整对采用全局切点。拒绝未知、重复、冲突参数和报告内的分区提示。协作完成[MoonBit 手写轨迹回归](../internal/verify/m25_partition_wbtest.mbt)，按九档预算逐格检查两种分区。

**实测。** 八包例全局累计 2、6、10、14、17、20 步，局部 2、6、10、13 步。4 格 20 步时前者 4 包未知，后者 4 包收回。6 格 17 步时前者已确认 2 包收回，仍有 2 包未知。首次重建暴露补充例 `other-side-hole` 的手算停止行错误。新版排除 .1，故 .2:80 显式命中第 3 行 DROP。我把预期从默认第 2 行改为第 3 行，保留 `_build/r6-m25-dev/first.log` 后重跑。19 组黑盒共 21 次通过、113 次按预期拒绝。07–09 的 96 次归属仍为已判 46、未知 50。Native、Wasm 每端 75 份报告逐对一致，18 组有别的网格均能拒绝交叉错选。M12、导出和 27 项摘要通过。

**独立复审与交接。** 未参与实现的复审者另取工作树副本，种子 252 的 240 份 Native 报告通过，错模式 82 次及篡改 120 次均被拒绝。另测六组边界双端两模式。我的副本在 `_build/r6-m25-20270101/`，保留报告、发布构建、摘要与日志。严格检查、默认 654 项和四端调试、发布各 Wasm 654、Wasm GC 598、JS 609、Native 643 项通过。`moon info` 和 `moon fmt` 后 8 份接口正文一致，4 处横幅差异仅在副本。未改生产接口、默认分区、预算、格式、版本或合入词法实验。未暂存、提交、操作远端、发布或接触测试机、宿主防火墙、集群和留出集。第六轮远端 CI、Pages 与跨仓复审尚待后续安排。

## 2027-01-01（UTC） · Codex · 第六轮四仓启动

我核对第五轮四个会话均已结束，四仓工作树干净，本地提交与各自 `checkpoint-2027-01-01-r5` 的目标一致。上轮 34 个主线作业和 7 个标签复测全部通过。主仓 [55510efafe9d42432522c46db1a07a188a99b106](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53112551313) 对应的 Pages 部署 9002071945 成功。先在[总路线图](../ROADMAP.md#2027-年第六轮目标)写明四仓验收目标，分仓推进 M25.2、P21、M2.6.5 和 M4.5。

**启动对照。** 我用第五轮净副本的 Native、Wasm 分别运行八包查询，两种分区各六档预算，24 份报告按相同参数逐字节一致。格数上限为 4、总步数为 20 时，全局耗 14 步，4 个包未知。局部耗 13 步，4 个包收回放行，其他 4 个不变。总步数降到 13、格数上限改为 6 时，全局格 3 右侧未启动，剩余 5 个包未知。两位审查者分别核对了八包手算和三空间端口定位。原始启动材料保存在 `_build/r6-kickoff-20270101/grid`，不作独立真值来源。尚未验收第六轮实现。本次未操作远端或测试机。

## 2027-01-01（UTC） · Codex · 第五轮四仓提交前验收

维护者授权第五轮四仓验收和推送。我核对远端 main 仍为各仓第四轮基线，统一新标签尚未使用。针对十二人复审发现的缺口，主仓三平台工作流分别执行 [M25.1 黑盒测试和双端重建](VERIFICATION.md#m251-小域证据复验)。两条命令分步运行，任一步失败都会阻断后续部署。生产求值器、默认分区、接口和预算均保持原样。

我在新克隆中用 Windows、MSVC x64 和 Python 3.12.6 复跑。12 组黑盒通过，三档 96 次归属仍为已判 46、未知 50。双端两种分区的 12 份报告与原件逐字节相符，每端另验 21 组边界。范围示例导出通过。全端严格检查、默认 653 项、调试及发布各 Wasm 653、Wasm GC 597、JS 608、Native 642 全过。执行 `moon info`、`moon fmt` 后 8 份接口正文均一致，四处生成横幅只在副本中变化。

配套仓负责人分别另建副本复验。我逐仓核对提交范围和推送后的主线。Playgrounds 重建的 ZIP 和 VSIX 与 P20 候选一致。Netpol 使用 RC1，Wasm 和 JS 各验 91 次 CLI 及候选消费。Nftcheck 增加独立模块三平台检查和手算报告，根包 97 项不含独立模块，报告损坏与模块误入均可检出。见[配套仓提交](../ROADMAP.md#2027-年第五轮目标)。精确 SHA、最终作业和标签按推送后的结果单独交付。未发版、操作议题或新增实机试验。

## 2027-01-01（UTC） · Codex · 第五轮四仓接手与十二人复审

我从 Codex App 核对四个会话和上一轮交付，四位负责人均已完成[第五轮任务](../ROADMAP.md#2027-年第五轮目标)。四仓本地 HEAD、远端跟踪引用和第四轮注释标签解引用相同。接手时共 52 个改动文件，其中 14 个未跟踪，暂存区均为空。对照各仓验收副本，主仓、Netpol、Nftcheck 共 36 份逐字节相同，Playgrounds 最终补丁副本 16 份统一换行后一致。十二位未参与本次开发的审查者每仓三人，分别检查语义和交互、反例与限制、交付与工作流，静态复审未见本地交付阻塞。

我直接用[单文件检查器](m25.md#从一份报告开始)复算三份原件。12、13、41 步分别有 26、24、0 个未知，累计已判 46、未知 50。P20 的 ZIP、VSIX 摘要与清单相符，81 个文件与目录一致，80 项内部摘要通过。Netpol 和 Nftcheck 的候选根包各 66、97 个文件与当前源码一致。M4.4 双端报告字节相同，两组各 65,536 个端口连续无重叠，只有 8001 改判。完整测试和构建结果沿用各仓记录，本次未重建。

**待验。** 主仓工作流尚未运行 M25.1 专项测试及重建，Nftcheck 工作流尚未运行独立模块或检查它是否误入根包。P20 的真人确认与粘贴尚待验证。Netpol 仅摘要仍执行完整计算。Nftcheck 当前只作离线推导。建议主仓优先验证局部与全局分区确实不同的样例。未改实现、路线图或 CI，未连接测试机、访问集群或留出集，未提交、推送、打标签或发布。

## 2027-01-01（UTC） · Codex · M25.1 独立小域证据检查器

**接手。** 我先核对工作树干净，`main`、HEAD 与注释标签 `checkpoint-2027-01-01-r4` 解引用同为 `bedaaf376e31b25938e2f1f6be2b49e9dc437f0a`。按交接记录，[第四轮主线](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53106575454) 的 Windows、macOS、Linux 和 Pages 通过。本轮未访问远端。我保留总目标原文，先写[主仓验收细则](../ROADMAP.md#主仓第五轮验收细则)，再实施本地候选。三位协作者分别核对分区与中断规格、编写首批黑盒测试、独立复审。我实现独立检查器、手算对照和 CLI 重建，补反例，亲自完成净副本验证、使用说明与交接。

**方法。** 原有进程检查可以证明标准输出与归档一致，单独携带四份输入时仍需从原文检查每一格。[单文件检查器](../scripts/check_m25.py)只用 Python 标准库，以两侧规则的条件真假变化重建全局格子。按原序和查询全集逐点核对四轴区间、代表包、失配前缀、首条命中、默认动作和两侧停止位置。每包从同一格初始余额复核，只扣一次代表费用。中断即停，未执行部分不产生裁决。拒绝超出[明确语法](m25.md#可接受的输入)的规则、查询和报告。检查器不加载 CLI、生产代码、基准或预期文件。

**结果。** [三组固定报告](m25.md#三档结果怎么读)各 32 包，12、13、41 步时未知分别 26、24、0，累计已判 46、未知 50。格 3 的 `.0:24` 在第 13 步首次新增放行，格 5 的 `.2:22` 在第 20 步首次收回，`.3:22` 同格单独核对。[重建](../scripts/replay_m25.py)用两端 CLI、两种分区生成 12 份报告，各自进独立进程验证后才逐字节对照，全部一致。每端再验 21 组手算边界，包括路线图里的 80–81 和 81–82。原导出流程通过，27 项文件摘要相符。我把三档各自的四份输入和脚本复制到独立目录，逐一实跑 `python -IB check_m25.py before.v4 after.v4 query.json report.json`。

**复审。** 独立复审者以种子 25 生成 128 组输入，另验 27 组预算组合。155 份 Native 报告通过，11 份篡改均拒绝。我把复审中的平手、停止位置、负零、转义重复键加入[常驻测试](../scripts/test_m25.py)，补零格收费和代表包正确但整格假等价的反例。12 组共 91 个不同四文件输入，12 个通过，79 个拒绝，拒绝时 stdout 全空且 stderr 说明原因。

**净副本。** 基线 Git 归档解至 `_build/r5-41ee2c45/clean`，叠加本轮脚本，运行[专项命令](VERIFICATION.md#m251-小域证据复验)。Windows 的四端检查、默认 653 项、调试与发布各 Wasm 653、Wasm GC 597、JS 608、Native 642 全过。`moon info` 和 `moon fmt` 通过，8 份接口正文不变，4 处 RC3 横幅只在副本里变化，根接口仍为 `a91052c` 加 M19。主目录三个脚本与受测副本字节相同。对照基线归档，35 份 M21、M22、M23 相关文件与本次两份规则、三份查询和三份原始报告统一换行后均一致。

**范围及下一步。** 本次仅验单链 IPv4 TCP INPUT 小域。URI 只绑定有序标签，验原件身份仍需可信摘要。优先补局部分区与全局确实不同的例子，再考虑用户链和返回。没有改生产 API、格式、默认分区、预算或合入词法优化。未触及其他仓、宿主防火墙、用户数据、SSH、真实集群和留出集，未在其他操作系统运行。未暂存、提交、打标签、推送、操作议题或 PR、发版或发布包。

## 2027-01-01（UTC） · Codex · 第四轮四仓复审与第五轮目标

我核对四个会话的最终回复、四仓实际文件和上轮标签。十二位新审查者每仓三人，分别检查固定来源、M10、M22.3，页面交互、状态和打包，三空间语义、预算和净检出，M4.3 模型、模拟证据与归档。先写[第五轮总目标](../ROADMAP.md#2027-年第五轮目标)，再按各仓完整源码准备 `checkpoint-2027-01-01-r4`。保留原版本与发布附件，不操作议题。精确 SHA 和托管验收由交付回复记录。

**主仓复测。** 补强进度日志、回复长度、容器版本、硬链接和便携包复取检查。运行 `python -B -m unittest discover -s scripts/linux_lab`，31 项通过。本人用 `python -IB scripts/linux_lab/client.py review all` 重验 8 份原件，六轮有序摘要仍为 `bc64c8f8a11e2ebf09fd11bab13f34038380f58bce558acca739a679087ce849`。WSL2 的 1,488 次读表状态仍未知。M22.3 对入口、实际编辑文本、回放输入与预算去重补独立断言，原来漏检的八个变异都能检出。未改生产算法或公开接口。

**配套仓。** P19 在首次选点和过滤焦点上的反例通过，核对 81 个候选成员。收起仍可见的详情后焦点丢失，列入 P20。Netpol 两端各独立核对 16 份报告及 20,971,200 点，另验 4 MiB 恰好与超过 1 字节。Nftcheck 补拒绝重复和缩写模拟参数，并接入离线工作流。模拟计数无法独立确认实际五元组，不计作实测。此轮没有操作测试机或真实集群。

## 2027-01-01（UTC） · Codex · 主仓第四轮离线复验

**接手与范围。** 我核对工作树初始干净，`main`、HEAD、注释标签 `checkpoint-2027-01-01-r3` 解引用均为 `a58669292459fe0774f3916fcc6ab2c805fa4b87`。先在[路线图](../ROADMAP.md#主仓第四轮验收细则)写入本仓验收条件。三位协作者分别实现拓扑白盒、M10 逐项复核和独立审查。我负责客户端、固定版本、归档边界、补充反例、集成和净副本复跑，亲自更新两处使用说明、README、专项验收和交接。仅主仓本地改动。

**固定来源与历史证据。** 旧客户端为单项取回生成了三仓全清单，Playgrounds 和 Nftcheck 还从当前工作树加载核验脚本。现在 [review 和 fetch](../scripts/linux_lab/client.py) 共用[归档校验](../scripts/linux_lab/evidence.py)。在 [pinned.py](../scripts/linux_lab/pinned.py) 固定两份安装清单、八个 ID 和原始压缩包 SHA-256。两批清单差异仅为服务端运行器。本地 Git 只导出该任务对应的 `edc4929`、`0d9341f` 或 `93f2d96` 文件。还核对 Playgrounds 消费端和 Mooncakes 0.3.0 编译输入。完整安装清单离线重建和第二版相同，未部署。失败包可保留日志及部分数据，复核始终非零。

**实测。** 在原目录及只复制每份压缩包与校验文件的目录复核[八份原件](VERIFICATION.md#本机原始归档)。每批 Playgrounds 的 28 个可比查询和 5 个对照在 Wasm、JS 一致，8 个排除。Nftcheck 的 28 个工具输入接受 20、拒绝 8。Docker 自检和清理记录相符。另只提供单项 Git 来源，在临时工作树放入运行即报错的 Python 脚本，三项均提示差异并通过固定源码复核。Docker 在没有源码仓库时通过日志检查。

两批四轮原生与 [WSL2 两轮](m10-pilot.md#六轮离线对照) 的裁决、终止行和命中行集合按顺序逐 ID 相同。每轮仍为 120 个主样本和 120 个配对查询（98 ACCEPT、142 DROP）及 8 个校准（4/4）。有序结论 SHA-256 为 `bc64c8f8a11e2ebf09fd11bab13f34038380f58bce558acca739a679087ce849`。三组固定核验器各通过 12 项拒绝自检。原生 2,976 次读表退出 0。旧环境与两份轮记录核对 `c4e0812` 一致，只按固定摘要放行，1,488 次退出状态未知。没有新增独立样本。

**反例与复审。** 审查者独立复算八份归档和六轮结果，指出 ID 与排队时间可能跨秒，并复现改成 1 字节的异常计数器在重算轮摘要后仍通过。已允许合法的时间先后，对输出放行包按协议检查长度，另约束丢弃包长度，复审确认两例被拒。补充混批、跨校准重排、读表缺失、脚本或依赖被改、重复成员、越界、失败保留、复取冲突等拒绝项。新副本运行 `python -B -m unittest discover -s scripts/linux_lab` 26 项、`python -B benchmarks/test_probe_evidence.py` 6 项均通过。Linux 工作流只扩充离线测试发现。

**M22.3。** [图生成与缩减](../benchmarks/m22/README.md#m223-共享后缀)固定种子 22，三种可达图分别在 B、S、T 合流。固定前 26 行和来源，在 U、V 做插入、删除与边改接。三入口、两分区、两可达基线、八档预算，每基线对照 16 对变体，合计 4,608 次。足额 global 分别 200、190、166 步，local 分别 156、146、122 步。两分区的四条合成编辑都缩至第 1、3 条。只留第 1 条仍同首差同费用，52 步的右侧中断和 60 步的返回轨迹均变。逐一删除确认局部最小。Wasm 变异副本检出仅比首差和 goto 被换成普通跳转。

**本机验收与下一步。** 在 `_build/r4-xcc6mn72/Moon-Fwcheck` 用基线 Git 归档加本轮文件复跑[完整命令](VERIFICATION.md#第四轮离线复验)。初次运行 Native 未启用编译器，在当前进程启用本机 MSVC x64 后，四端全量调试和发布各为 Wasm 653、Wasm GC 597、JS 608、Native 642。M22 各 15 项，另独跑 M22.3 两项合成回归。全端检查、默认测试、`moon info` 与 `moon fmt` 通过。8 份接口正文不变，4 个生成横幅变化仅在副本。根接口符合 `a91052c` 加 M19。未改生产 API、格式、预算或默认分区，未引入词法复用或 M26。原生归档与 WSL2 探针目录 55 个文件前后摘要一致。后续建议另存新的 WSL2 完整读表证据，并扩展拓扑与种子。未运行 SSH、主机网络探针、M9 三例、真实集群或留出集。没有暂存、提交、打标签、推送、发布或操作 GitHub。其他平台和远端 CI 未验。

## 2027-01-01（UTC） · Codex · 第三轮四仓复审与第四轮目标

我核对四个已结束的会话、实际文件和远端主线，再由十位新审查者独立检查。主仓三位分别复核性能与归档、链隔离、工作流与测试机工具。Playgrounds 三位核对页面、引擎和交付包。Netpol 两位复核全端口语义与 CLI。Nftcheck 两位复核文法和资源限制。先更新[总路线图](../ROADMAP.md#2027-年第四轮目标)，再按各仓完整工作树提交和核对 CI。四仓共用回溯标签 `checkpoint-2027-01-01-r3`。没有升级注册表版本、创建 Release 或更新议题。

**主仓。** 在副本复核三份性能归档和 64 次独立抽跑。M21.3 的 `--finish` 现先核对已有汇总再补缺，缺失 CSV 的恢复结果与原件一致。离线归档检查和手写路径说明已补，三套测试分别为 20、11、15 项。M22 缩减器原来仅按首差保存故障，会把后续中断坐标或轨迹不同的候选误作同因。现在比对完整可见报告，补两项能使旧判据失败的回归和种子 22 的规则原文。四端调试、发布各 10 项通过。生产解析器、公开接口、预算与默认分区不变。加入 8 项 Linux 客户端离线 CI 检查，不调用 SSH。

**配套仓。** P18 三档 96 个点、M19 双侧追踪和离线包通过。补齐打包端 VSIX 身份和清单检查，81 个成员逐字节不变。Netpol 两端各 99 项，独立位集逐端核对 49,151,250 个查询。Nftcheck 修复同行第二条语句超出词数限制时的列号丢失，两端各 120 项，700 个集合查询含费用均符合预期。各仓已补充专项验收与交接。

**边界。** 首次选点前的筛选和焦点、五 Pod 规模和输出边界、M4 Linux 新样例以及测试机取回时的核验脚本版本留给第四轮。没有新测真实网络、集群或独立留出集。最终主线提交、标签指向及 Actions 运行由本轮交付回复记录。

## 2027-01-01（UTC） · Codex · 原生 Linux 测试机部署与复核

**部署。** 我先在[总路线图](../ROADMAP.md#集成与独立验证)记录配置范围，再通过已有 SSH 连接把[运行器和说明](../scripts/linux_lab/README.md)部署到用户私有的 `~/moon-lab`。Ubuntu 24.04.5 LTS、内核 `7.0.0-56-generic`、Python 3.12.3。复用系统 tmux、Docker 29.10.2 和 Compose 5.8.1。采用低优先级、单任务文件锁、独立目录和压缩回传。子智能体分别核对主仓和副仓脚本、编写一次性容器自检并复审归档路径。我负责部署、实测、客户端和任务管理。固定输入分别来自主仓 `edc4929`、Playgrounds `0d9341f`、Nftcheck `93f2d96`，只导出清单内文件。原 WSL2 记录和未提交的四仓候选保留。

**验收。** 我于 UTC 06:25:10 分别提交四项，断开再连接时后台仍在运行。补充一键提交、失败记录保留及取回检查后，连续两次部署都得到同一清单摘要 `a8dc628b9edeaaff3ec9b7bbc56300a9f29154126ffc5a94dca045e9dd0f115f`。06:27:28 通过 `start all` 再提交四项，06:28:48 完成。两批各用 80 秒，运行时间无重叠。8 份压缩包在远端及本地均核对摘要，后一批合计 56,227 字节。结果分别保留在远端 `~/moon-lab/runs/<ID>/` 和本地 `_build/linux-lab/<ID>/`，未上传。

| 第二批任务 ID | 实际检查 |
|---|---|
| `20270101T062728Z-fwcheck-b3908d28` | 每批重建两轮。每轮 8 个校准和 240 个合成查询，98 ACCEPT、142 DROP。两批四轮的裁决、终止行和规则命中集合相同。远端和本地核验器均通过 12 项拒绝自检。仍为同一组 240 个查询 |
| `20270101T062728Z-playgrounds-f287b57a` | 28/36 公开查询可比，另有 5 个对照。原生 Linux 采集与本地 0.3.0 库的 Wasm、JS 回放一致。8 个不可比项目保留排除原因 |
| `20270101T062728Z-nftcheck-6762b0cd` | 28 项输入中工具接受 20、拒绝 8。逐项重算输入摘要及诊断分类，无逐包裁决 |
| `20270101T062728Z-docker-d5ebc0a5` | 本机静态 BusyBox 构造的只读非特权容器只看到回环接口。临时镜像及容器均已清除，原有 3 个容器仍运行。未接入集群 |

**复核与限制。** 我验证了重复下载、未知任务拒绝、模拟失败后日志和部分记录保留，8 项客户端离线测试通过。在含未跟踪源码的独立副本运行 `moon info`、`moon fmt` 和 `moon test --target wasm --deny-warn`，646 项通过，生成接口正文无差异。未改宿主防火墙、安全设置或系统服务，未用 sudo。主机重启不会自动恢复中断的任务。没有执行 M9 三例、访问独立留出集、安装 KVM 客户机或 Kubernetes/CNI。未提交、推送或操作 GitHub 议题。

## 2027-01-01（UTC） · Codex · Docker 接入检查

我用普通 SSH 账户核对了测试机的 Docker 权限。账户属于 `docker` 组，可访问本机系统套接字，`docker info` 和 `docker version` 均成功，服务端为 29.10.2，未列出授权插件。常规容器管理预计无需免密 sudo。本次未使用 sudo、拉取镜像或创建容器，未验证容器内部的网络管理权限。

## 2027-01-01（UTC） · Codex · 原生 Linux 权限复测

用户调整后，我重新通过非交互 SSH 检查同一台 Ubuntu 24.04.5 LTS（内核 `7.0.0-56-generic`）。AppArmor 仍启用，`kernel.apparmor_restrict_unprivileged_userns` 当前为 0，影响全机的非特权用户命名空间限制。普通账户执行 `unshare -Urn` 成功，用户和网络命名空间均与父进程不同，只有回环接口。子环境内可打开并关闭 IPv4、IPv6 原始套接字，另通过 nftables 的独立 `inet` 表和匿名端口集合规则校验、加载、读回及删除。未测 nftables 逐包裁决。

我核对基线 `edc4929` 的 [M10.2 探针](../benchmarks/m10/probe/probe.py)与[读表检查](../benchmarks/probe_evidence.py)无本地差异，经 SSH 将两份脚本放在远端私有临时目录。按 `calibrations()` 逐例调用 `run_worker()`，每例新建隔离环境。IPv4、IPv6 各自覆盖 TCP、UDP 和 ACCEPT、DROP，8/8 的读表、出口计数、裁决和终止行均符合预期（ACCEPT 第 5 行，DROP 第 6 行）。确认临时目录已清除。没有修改宿主防火墙或安全配置。未跑 240 个正式样本及双轮复核，未更新 [WSL2 归档](m10-pilot.md)。

忽略缓存的 `sudo -n -k /usr/bin/true` 提示需要密码，不影响上述验证。登录账户当前通过设备 ACL 访问 KVM，API 版本 12，空虚拟机句柄可创建并关闭。未找到 QEMU 和 libvirt 命令行工具，未启动客户机或重启宿主。后续复测先确认隔离条件，无需为回环路径额外授予宿主权限。

## 2027-01-01（UTC） · Codex · 原生 Linux 接入预检

我从 PowerShell 用已有 SSH 配置完成三次非交互连接，含远程命令耗时 512、443、535 毫秒，未测传输带宽。远端为 Ubuntu 24.04.5 LTS，内核 `7.0.0-56-generic`，x86_64。Python 3.12.3、iproute2、iptables 和 ip6tables 1.8.10（nf_tables）、nftables 1.0.9 及 tmux 均可用。

我用普通用户验证 [M10.2](m10-pilot.md) 的隔离前提。`unshare -Urn` 写入 `/proc/self/uid_map` 时返回 `Operation not permitted`，未进入子进程。内核审计记录显示 AppArmor 对 `unshare` 的 `sys_admin` 能力请求返回 `DENIED`。未使用 sudo、改动宿主策略、上传测试包、加载规则或发送测试流量。该账户可读写 `/dev/kvm`，尚未验证虚拟机能否启动。建议后续在独立 Linux 测试虚拟机中先验证普通用户能建立只有回环接口的独立网络命名空间，再安排双栈复测。本次不计入内核裁决样本。

## 2027-01-01（UTC） · Codex · M21.3 词法复用与 M22.2 用户链

**范围。** 本轮我先补[主仓验收细则](../ROADMAP.md#主仓第三轮验收细则)，再实现隔离变换、计量与归档复核，集成并验收用户链性质。三位子智能体分别处理小样例、用户链白盒和独立审阅。主仓基线 `edc4929` 加已有未提交成果。保留上条四仓复审、M19、两轮原始数据、历史校验和同格异因回归。其他三仓各自交付。

**M21.3。** [副本生成](../benchmarks/m213/builds.py)仅在候选根包返回同一输入产生的 ParseResult 和 LexResult。准入层保留原来的显式表头、符号、链、取反分隔、词法错误归属与坐标检查。两端普通版各一对，插桩版另各一对，实际计数从每次共四扫减至两扫。复跑 14 组 M21.2 加 [12 组短输入](../benchmarks/m213/edges.py)，含 IPv4/v6、引号与 BOM、M19 三状态、5/6 步及缺状态、五组双侧错误。

正式目录 `_build/m213-zsz7lb6_/results`，`trial/measurements.json` 的 SHA-256 为 `7566a1648104e387e224ffbe0165ee03a147d291565ff755618d6ed7d232c464`。见[命令及限制](../benchmarks/m213/README.md)、[208 行中位数](../benchmarks/m213/medians.csv)与[构建摘要](../benchmarks/m213/archive.json)。26 组、Native/Wasm、两个分区、两个版本、两种模式均串行，预热 1 次再测 4 次，两版交替先行。独立复核 2,080 个进程、416 份原报、1,040 份探针、1,820 次逐包归属（132 次未知）和 26 条非法诊断。首次汇总误判了固定状态 UFW 的空切点标记。核对原始流和分区源码后，补四组 local 的 80 次空切点分支校验及负例，缺状态在分区前返回。原测量未改动，用 `--finish` 生成汇总。用相同八个二进制的独立副本在 `_build/m213-zsz7lb6_/replay` 完成零预热单轮 416 次功能调用与回放。

万条取反全局普通进程中位数 Native 从 258.64 到 197.60 ms、Wasm 从 293.38 到 257.85 ms。计时副本的原版再次扫描为 58.30 / 49.76 ms，与上轮有波动。48 个短例组合 25 个配对比未降，万条共享链 local 的 Wasm 峰值工作集中位数从 66.68 到 73.34 MiB。阶段时间仅从同一次运行的内部区间取得。轮前系统忙碌率为 0.15% 至 19.03%，不能排除轮内干扰。

**M22.2。** [无环图测试](../internal/verify/m222_graph_wbtest.mbt)固定前三条入口与用户链声明及第 1–23 行，仅在 U/V 追加到 W/S 的边，核对每侧生成数量、固定前缀及剩余链接。种子 22，三入口 × 两分区 × 两基线 × 九档预算 × 16 组，共 1,728 次。手算跳转与 goto 返回位置、默认动作和中断，给足预算分别为全局 10 格 142 步、局部 8 格 110 步。改共享 S 可使两个调用者同时变化。改选入口也能让 U 上的新规则生效。合成替身将格 0 真实右侧第 19 行前的共享预算中断改为右侧第 18 行单包上限，从四条缩至仅第 3 条，拒绝类型、侧别、位置变化。见[原例和重放](../benchmarks/m22/README.md#m222-用户链)。

**复验。** `python -B benchmarks/m213/experiment.py --review _build/m213-zsz7lb6_/results --history` 通过。旧目录 `_build/m21-work-mycg20io/results` 和 `_build/m212-mychy9f3/results` 均通过原脚本的 `--review` 与 `--check`，另按工作流新跑 M21.1 单轮与离线检查。三批 Python 回归各 20、11、12 项通过，本地 Linux 工作流配置只增加 M21.3 离线单测。Windows 隔离副本 `moon check --target all --deny-warn`、`moon test`、`moon test --target all` 和 `moon test --target all --release` 通过。调试和发布各为 Wasm 646、Wasm GC 590、JS 601、Native 635。M22 现有四项及新增四项通过，`moon test internal/verify --filter 'M22.2 synthetic*' --deny-warn` 单独通过。Wasm 覆盖 6,923/7,236（95.67%）。`python -B benchmarks/m213/crosscheck.py _build/m213-zsz7lb6_/results` 用四个普通版 CLI 跑现有范围回归，含错误写出和 16 MiB 边界。另验 M18 范围样例。副本 `moon info`、`moon fmt` 后八个接口正文与生产格式均相同，四份生成注释变化留在副本。根接口与 `a91052c` 加 M19 一致。

**后续。** 建议在另一台机器确认时间波动和工作集，单独评估跨包所有权。固定无环图不能代表任意用户链。未改变生产默认、接口、上限或报告，未启动 M26，未验证其他平台、其他仓库、远端 CI 或 Pages。没有暂存、提交、上传、推送、发布或操作远端议题。

## 2027-01-01（UTC） · Codex · 四仓十人复审与第三轮分工

**复审范围。** 我核对四个已完成的本地会话和未提交成果。十位子智能体分别审查主仓计量、成本与 M22，Playgrounds 引擎、宿主交互与打包，Netpol 语义、CLI 与外部验收，Nftcheck 文法、预算与发布兼容。先写[第三轮总路线图](../ROADMAP.md#2027-年第三轮目标)，再修复本轮发现和分仓指派。基线依次为 `edc4929`、`0d9341f`、`cda1000`、`93f2d96`，均保留既有改动。

**主仓。** 我用 `python -B benchmarks/m212/profile_cli.py --review _build/m212-mychy9f3/results --check` 复核 14 组输入、两端两分区及两种构建，核对归档、汇总和仓内表摘要。新增历史表单测并接入本地 Linux 工作流配置，临时副本接受 CRLF，拒绝将 47,390,000 ns 改为 1 ns。M22 曾把同格的右侧单包超限缩成左侧共享预算中断。复审者补齐两端原因、侧别和坐标，我复核[回归与交接](../benchmarks/m22/README.md#同因缩减和阳性对照)。该问题限于测试替身的故障归类，既有 5→6 步反例有效，未改生产代码。

在含全部未跟踪文件的临时副本，Python 两组 20、11 项通过。`moon check --target all --deny-warn` 与四端调试版通过，Wasm 642、Wasm GC 586、JS 597、Native 631 项。另跑发布版 Wasm 的 M22 四项，复审者另在四端调试及发布模式核对 M22 各四项。`moon info`、`moon fmt` 后八个接口正文和源码格式不变，四份生成注释差异只留在副本。

**Playgrounds。** 从 P17 ZIP `5531328c…` 重新解压，核对 VSIX `3eef91fa…` 和 80 项清单。实际候选的三档 96 项中 46 项可复算、50 项未知被拒。四地址回归和 M19 4/4/3/3、两侧 0/0 通过。独立打包时若同时换掉本地构建和包内同一文件，旧版控制器可能漏检。配套仓已补宿主与后台线程检查，我用更新后的接收脚本复验原包通过。页面重建丢失选点只在模拟中复现，交 P18 核对真实生命周期。

**Netpol。** 独立核对 17 份源码和配置，用隔离构建的 Wasm、JS、Native 各验 148 条正反向查询和 6 组批末失败。上轮我指定的 `cross-local.yaml` 保留 Pod 条件，和 [#3](https://github.com/Dieci-Faust/Moon-Netpol/issues/3) 仅将 east 改成 west 是两个不同变体。加入同属 west 的 green/p 后，三端均只在后者新增该 Pod 到 blue/q 的 443 许可。要求保留两种对照。我另用独立条件枚举 786,420 项，确认 [#4](https://github.com/Dieci-Faust/Moon-Netpol/issues/4) 的 458,746 项允许及一增一撤预期。此为下一轮先验，不计入产品结果。

**Nftcheck。** 核对 11 份源码和配置。隔离构建的 Wasm、JS 各验两份规则共 10 条裁决与坐标，只有 8001 改判。审查者另验同级链恰好 8,388,608 次可完成、再加一包整批停止。下一轮补齐精确上限和发布版拒绝区间的持久回归，再做匿名集合。

**交付边界。** 四个原会话分别负责 M21.3 与 M22.2、P18、M2.6.2、M4.2。各负责人先更新本仓路线图并亲自维护专项交接、`agent.md` 和开发日志。此次未重跑跨平台、真人交互、真实流量或远端 CI。只读核对既有议题，未暂存、提交、推送、上传或更改远端。

## 2027-01-01（UTC） · Codex · Netpol 与 Nftcheck 并行指派

我与两位审查者核对两个配套仓的当前实现和交接。派单前本地 Netpol 为 `cda1000`，Nftcheck 为 `93f2d96`，两仓工作树干净。先更新[总路线图](../ROADMAP.md#netpol-与-nftcheck-并行任务)，再将任务分别交给原项目会话。两边均已确认活动任务，须先写各自的验收预期，交付时由负责人更新本仓路线图、专项交接、README、`agent.md` 和开发日志。

- **Netpol M2.6.1**　沿用跨命名空间夹具，固定对象和有效标签。单独按手写条件枚举 12 个有向对，TCP 443 两版均允许 8 项，`red/p → blue/q` 收回，`blue/p → blue/q` 新增。要求核对单侧放宽、隔离、仅证据变化及批末失败。位集优化与全端口比较后置。
- **Nftcheck M3.4 与 M4.1**　原发布会话记录了单独安装 0.1.0、注册表传递依赖、双端多链测试及 61 份文件核对。[Playgrounds 独立桥接](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/7aa8bc95173bd6e963d9383a08d5141113ef16f1/bridges/nftcheck)另有联合回放。请本仓复核并区分两类记录。单独按首条命中枚举 7999–8003，先丢弃 8000–8002 再允许 8001，交换顺序后仅 8001 改为允许。

两组枚举只核对验收预期，尚未验收新功能。本次仅更新主仓协调文档和指派任务，未提交、推送、发布或更改 GitHub 议题。

## 2027-01-01（UTC） · Codex · M21.2 阶段成本与 M22 链隔离

**范围。** 按[第二轮目标](../ROADMAP.md#2027-年第二轮目标)在主仓 `edc4929` 加已有改动上实施。我负责插桩、串行实测、集成、验收与交接，四位子智能体分别处理输入和手算、属性测试、计时边界复审、独立复核。保留六人复审、P17 分工、M19 和首轮未跟踪的 13 份文件。M21.1 的 20 项回归、`python -B benchmarks/m21/run.py --review _build/m21-work-mycg20io/results --check` 通过，原始测量与参考 SHA-256 仍为 `c9a6f074…` 与 `986506f1…`。

**M21.2。** [规则与逐包核对](../benchmarks/m212/cases.py)涵盖每侧千、五千、万条密集、通配、取反、共享子链和两个中断。普通与[隔离插桩](../benchmarks/m212/stage.py)的 Native、Wasm 发布版在两分区分别预热 1 次、正式 5 次。672 次进程逐次比对报告字节和退出。按同一进程内区间记录解析、再次词法扫描、准入、分区、追踪、整格复核、冻结及写出。报告生成已含快照复核与 Recorded 再遍历。另测 512 对空探针，不从跨进程差值估算内部成本。[实测表与局限](../benchmarks/m212/README.md) · [确定性结果](../benchmarks/m212/reference.json) · [中位数](../benchmarks/m212/medians.csv)。

万条取反同给 8,020 步，全局判完 36/64，局部 64/64。全局给足预算在格 5 第 12,032 步确认收回，局部在格 3 第 8,020 步。少写 458,677 字节但两端进程中位数未降。密集和通配没有格数收益。万条共享链局部内轴回退，足额同为 40,064 步，全局报告生成 163.45 / 142.63 ms（Native / Wasm）。限 20,026 步时右侧在 X 第 3 行隐式返回前停止，48 包未知。独立复核直接按规则原文模拟 1,792 次归属，重算两方向、预算、轨迹、56 行汇总和 336 份探针记录，未见偏差。

**回放。** 正式目录 `_build/m212-mychy9f3/results`，原始 measurements.json SHA-256 为 `ad13add6b4377365c369b89faa293489301ba99a5512ffdabb843a5666a8d0b5`。第一次导出 CSV 时分区名与耗时列重名，保留原始记录和汇总，从同一汇总重新生成 `grid` 与 `partition` 两列，新增回归。再加逐次时长与不重叠阶段合计的校验。`python -B -m unittest discover -s benchmarks/m212` 通过 10 项，`python -B benchmarks/m212/profile_cli.py --review _build/m212-mychy9f3/results --check` 通过。新目录 `_build/m212-mychy9f3/replay` 以 `--output`、`--warmups 0 --rounds 1 --check` 重建，112 次调用及同目录离线检查通过，只用于功能复验。

**M22。** [白盒属性](../internal/verify/m22_isolation_wbtest.mbt)只在测试依赖中增加标准库 debug 和 quickcheck。种子 22，三个入口 × 两个端口域 × 两分区 × 两种可达基线 × 七档预算 × 16 组合法编辑。2,688 次均与各自基线一致。真实可达变化触发首差与路径差异。故意失真的测试替身模拟总费 5→6，按同因从四条缩至一条，拒绝改成裁决错误。固定重放独立于随机流，命令为 `moon test internal/verify --filter 'M22 synthetic*' --deny-warn`。见[原例与边界](../benchmarks/m22/README.md)。

**验收。** Windows 11 的隔离副本依次通过 `moon check --target all --deny-warn`、M22 三项与单项重放、`moon test`、`moon test --target all` 和 `moon test --target all --release`。调试、发布各为 Wasm 641、Wasm GC 585、JS 596、Native 630。`python -B scripts/check_coverage.py` 得 6,923/7,236（95.67%）。`python -B scripts/check_m12.py --target native --release` 和 `python -B scripts/check_range_demo.py --export _build/range-demo-check` 通过，含双端三裁决、用户链、16 MiB 边界和 M18 报告。最后在副本执行 `moon info`、`moon fmt`。八个接口正文一致，仅四个生成注释不同，格式无差异。根接口仍为 `a91052c` 加 M19。

**边界与后续。** 主仓生产源码、默认分区、上限、格式与接口保持原样。性能限本机，启动、GC 和分配未单独分解。建议先异机复验解析、词法和大报告成本，M22 后续扩充合法用户链图。未启动 M26，未验其他系统、远端 CI、Pages 或配套仓 P17。未暂存、提交、上传、推送、发布或操作远端议题。

## 2027-01-01（UTC） · Codex · 六人交叉复审与第二轮目标

**范围。** 六位子智能体分别检查 M21.1 的原始记录、M23 的逐包预期、阶段测量设计、P16 引擎、编辑器交互和候选打包。我核对两个已完成会话和本机交付，先更新[总路线图](../ROADMAP.md#2027-年第二轮目标)，再处理审查发现。主仓基线 `edc4929`，配套仓 `0d9341f`，均含本地改动。

**主仓。** 实跑 `python -B benchmarks/m21/run.py --review _build/m21-work-mycg20io/results --check`，原 360 次记录的 SHA-256 与下条记录相同，`summary.json` 和 [reference.json](../benchmarks/m21/reference.json) 字节一致。独立手算 4,384 个点和 8,896 次归属未见偏差。原复核允许同轮两个位置互换或缺失构建信息后重写汇总，真值装载也未直接拒绝乱序。现按连续轮号反推位置，要求双端构建与环境记录，按样本及四轴数值严格递增核对真值。Linux 工作流增加同目录离线复验。

**回归。** [20 项 Python 测试](../benchmarks/m21/README.md#复跑)通过。另在临时副本中同步改写汇总和摘要，交换正式轮位置 59 与 2 或逐个删除六项记录均被拒绝。互换真值行和打乱样本边界也被拒绝。包含未跟踪源码的隔离副本重建两个发布版，零预热、单轮共 60 次功能回放与离线复验通过，未更新性能参考。Windows 下 `moon check --target all --deny-warn` 通过，`moon test --target all` 调试与发布各通过 Wasm 638、Wasm GC 582、JS 593、Native 627 项。`moon info` 和 `moon fmt` 后八个接口正文一致，仅四份 RC3 生成注释变化，格式无差异。

**跨仓。** 我核对 P16 ZIP `ce688779…` 和 VSIX `954cdbb6…`，在临时目录解压后运行接收与四地址回归。三档报告与两仓原件逐字节一致，首次新增为格 3 第 13 步，收回为格 5 第 20 步。用上轮模拟构建 `7ed8ae60…` 复算 M19，四份原报退出 4、4、3、3，双侧追踪均为 0。引擎审查另核对 159 份报告的 11,386 个矩阵组合，以及 M21 的 56 份有效输出，拒绝 4 份超限空流。现有候选通过。复审还发现同版本旧扩展可能混入新包、接收端仅抽查矩阵、混用点击与方向键可能留下两个 Tab 入口。配套仓先补打包和接收检查，焦点问题纳入 P17。

**下一步。** 主仓 M21.2 分阶段测量与 M22 首批属性测试，Playgrounds P17 选中包与原格代表包分别复核。交付前各负责人亲自更新路线图、专项交接、`agent.md`、开发日志。未测真人操作、Linux、macOS 或远端 CI。未访问留出集或系统防火墙，未暂存、提交、推送、发版或改动 GitHub 议题。

## 2027-01-01（UTC） · Codex · M21.1 与 M23 首批样本

**范围。** 主仓基线 `edc4929a51e2c5f88b28d604b37c9fb2abff3743`，保留协调会话的路线图、交接、开发日志和已有 M19 发布检查改动。本轮负责主仓，四位子智能体分别协助生成负载、实现独立真值、计量和只读复核。我负责集成、运行双端基准、逐包核对、异常及方向回归和交接。更新[总路线图](../ROADMAP.md#2027-年第一轮目标)、[验收文档](../benchmarks/m21/README.md)与[验证总览](VERIFICATION.md#m211-完整进程与-m23-首批样本)，保留 P16 分工。未改生产语义、默认分区、API、输出格式或上限。

**完整进程。** Windows 11、Ryzen 9 8945HX、MSVC x64、MoonBit RC3。隔离副本中构建两个发布 CLI，按 [M16.4 计量](../benchmarks/m164/process_metrics.py)串行轮换。15 组输入 × 2 个后端 × 2 个分区，预热 1 轮、正式 5 轮。每次保存时长和峰值，核对同一后端每次的原始输出。超限诊断在 Windows Native 和 Wasm 末尾分别为 CRLF 和 LF，两份原文分别保留，只在跨端比较诊断时统一换行。报告严格按字节核对。

**结果。** 每侧 1,000、5,000、10,000 条均覆盖稀疏命中与长路径全失配。万条稀疏组共享 10,014 步，全局已判 6、未知 10，局部判完 16。给足 50,000 步后两者均判完，全局与局部各用 18,030、10,014 步，Native 中位耗时分别为 257.85、214.23 ms，Wasm 为 280.09、255.17 ms。每侧 10,000 条只允许 TCP 81，查 TCP 80，共享 50,000 步。每侧上限 10,000 时左侧停在第 2 行默认策略前，`stepLimit` 退出 3。改为 10,001 时共 20,002 步判等价，退出 0。保留源端口取反回退、无收益及 16 MiB 超限退出 2 且输出 0 字节的反例。

**M23。** [手写真值](../benchmarks/m21/oracle/main.mbt)与[原始报告及归属](../benchmarks/m21/samples.py)分开。32 包排除、SSH 256 个来源、取反 4,096 个组合的非空组数为 4、2、3。12/13/41 步分别未知 26、24、0 个组合。新增首次为格 3 第 13 步，收回首次为格 5 第 20 步。全局分区下取反例的唯一变化留在未知尾块，局部在格 11 第 66 步确认。独立复核未导入被测脚本，重算 4,384 个点的向量与动作、8,896 次归属、60 组统计和 360 次调用顺序，结果一致。

**本机复核。** 完整文件在 `_build/m21-work-mycg20io/results/`，可运行 `python -B benchmarks/m21/run.py --review _build/m21-work-mycg20io/results --check`。原始 `measurements.json` 的 SHA-256 为 `c9a6f0747fcd764f7e7c127418d66d19491415c6b96521dc9acc47acc35482a6`，[摘要](../benchmarks/m21/reference.json)与保存的 `summary.json` 逐字节一致。重建请用[复跑命令](../benchmarks/m21/README.md#复跑)并指定新目录，计时和内存不作回归阈值。

**测试与边界。** 在 Windows 隔离副本跑通新增 Linux 工作流中的 17 项脚本测试和一轮无预热的双端回归。对另一个临时副本分别改动原报告的 `stepLimit`、布尔向量、观测中的未知原因和轮内次序，离线复核均拒绝。`moon check --target all --deny-warn`、默认测试及四后端调试、发布测试均通过，两种构建各为 Wasm 638、Wasm GC 582、JS 593、Native 627 项。含新命令包的 Wasm 行覆盖率为 6,923 / 7,236（95.67%）。`moon info`、`moon fmt` 后对照源码和接口，七个既有包仅四份生成注释变化，新命令包没有公开声明。根包相对 `a91052c` 的增量检查与 `git diff --check` 通过。

本轮未测 Linux、macOS 或远端 CI。短命令计时有波动，结论限于固定样例。M21.2 的分阶段成本、M22 与 M26 尚未开展。未操作其他仓库、留出集或系统防火墙，未上传、暂存、提交、推送、发布或改动远端议题。

## 2027-01-01（UTC） · Codex · 两仓交叉审查与首轮目标

**审查。** 六位子智能体分别核对发布流程、离线脚本、打包与 CI、独立证据、交接和后续设计。我在 Windows 上核实两个已完成会话及未提交文件，先更新[总路线图](../ROADMAP.md#2027-年第一轮目标)，再处理审查发现，按共同验收目标分工。

**实际联验。** 核对[主仓模拟提交](#2027-01-01utc--codex--m19-主仓-wasm-候选预演)的四件附件。用 SHA-256 为 `7ed8ae6031f42b73960568ce818612b3402754a7c5f600c709e8e0d3bc795d0c` 的 Wasm，配合 Playgrounds 本机 `_build/m19-offline-0d9341f/M19-local-candidate.zip`，ZIP 的 SHA-256 为 `70852764d08d18b070e5458956563f5d3a58f94009c6d3fa0410965b87f63338`。在带空格的新目录解压，68 项内部摘要一致。三份输入与主仓 `22f268a`、四份报告与 Playgrounds `v0.12.0` 对应的 Git 原件相同。包内 `verify.py` 从目录外复算，四报告依次退出 4、4、3、3，左右完整轨迹各退出 0。错误 CLI 摘要及旧 `v0.3.7` 附件均被拒绝，验后原件未变。

**修正。** 主仓[发布回放](../scripts/build_release.py)原先将重复键静默覆盖，且普通相等比较会把行号 `5.0` 视为整数 `5`。现在复用严格解析和递归类型核对，比较完整回放对象。加入[七项异常输入](../scripts/test_release_provenance.py)，另在真实文件回放中逐一替换重复来源、浮点行号和空值诊断，均被拒绝。Playgrounds 的两条测试原在同一个 Windows 步骤执行，首组失败可能被第二组成功覆盖。已拆分为两个独立步骤，临时反例能使第一步失败，缺脚本也会失败。该仓补齐候选位置、摘要、恢复步骤及六份未跟踪文件清单。

**复验。** 用修正后的主仓脚本分别核对本机五个历史版本、`edc4929` 和 0.3.8 模拟构建的现有附件及对应归档。七组均通过，候选原件未重打。仓外副本通过 `python -B scripts/test_release_provenance.py`、`moon check --target all --deny-warn` 和默认测试 634/634。`moon info`、`moon fmt` 后七份接口正文不变，四份仅生成注释有差别。Playgrounds 的 4 项打包、5 项脚本测试及 `check_artifacts.py` 三套演示、M18、M19 均通过。本轮未重跑真实编辑器宿主、Linux、macOS 或远端 CI。未提交、推送、发版或操作 GitHub 议题。

**下一轮。** 主仓 M21.1 配 M23 首批逐包对照，Playgrounds P16 复用 07–09 三档报告。两仓的 `cells` 逐项一致，首次新增为格 3 第 13 步，首次收回为格 5 第 20 步。先在 `edc4929` Wasm 上试验每侧 10,000 条仅放行 TCP 81 的规则，两侧默认丢弃，查询 TCP 80，共享 50,000 步。每侧上限 10,000 时左侧停在第 2 行待执行的默认策略，退出 3。提高到 10,001 时双侧共 20,002 步，退出 0。两种分区一致。此处只核实预算边界，完整性能测量由下一轮完成。

## 2027-01-01（UTC） · Codex · M19 主仓 Wasm 候选预演

**范围。** 本地及远端 `main` 为 [`edc4929`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/edc4929a51e2c5f88b28d604b37c9fb2abff3743)。[Actions #103](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52945083431) 的三平台及 Pages 成功只覆盖这一基线。保留路线图、交接、日志里的未提交改动和新增分工。原仓版本仍为 `0.3.7`，下载入口、分析逻辑、四件附件及[来源校验](../scripts/check_release_provenance.py)不变。

**发布检查。** [构建脚本](../scripts/build_release.py)用隔离 Python 进程导入源码归档的 [`check_ctstate`](../scripts/check_m12.py#L723-L781)，让样例、默认目录和展开器都来自该归档。命令始终指向暂存的 `main.wasm`，不调用检查器的构建入口。带 M19 样例或说明的开发版及 `0.3.8` 起的候选必须通过。另按[文件回放](m19.md#回放差异)核对正斜杠相对 URI 及完整轨迹。独立审阅后增加默认与显式全局分区对照，移除测试中依赖断言执行的调用。见[发布说明](release.md#从标签构建)和[回归测试](../scripts/test_release_provenance.py)。

**正反例。** `python scripts/test_release_provenance.py` 通过，覆盖历史跳过、样例或检查器缺失、带空格的暂存路径、错误附件和非零退出传播。仓外用 `python scripts/build_release.py REV` 重建 `v0.1.0`、`v0.2.0`、`v0.3.0`、`v0.3.5`、`v0.3.7`、`edc4929` 及候选均通过。核对 [GitHub v0.3.7](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.7) 四份下载摘要，重建的 Wasm 与下载件相同。下载件和 `edc4929` 都报 `0.3.7`。用前者配 `edc4929` 归档，旧检查通过，遇到 `ctstate` 退出 2，被新增检查拒绝。同一位置换回 `edc4929` 的 Wasm 通过，单改临时归档查询为 `NEW` 又被拒绝。

**本地候选。** 在无远端的临时 Git 副本中仅同步 `moon.mod`、`moon_fwcheck.mbt` 和版本测试三处版号，连同两个脚本和发布说明生成模拟提交。Windows x64、MoonBit RC3、Python 3.12.6。以下 PowerShell 命令复查本机临时文件，`verify.py` 从对应归档取样并检查现成附件。目录和脚本未加入发布物。Wasm 747,601 字节，SHA-256 为 `7ed8ae6031f42b73960568ce818612b3402754a7c5f600c709e8e0d3bc795d0c`。

```powershell
$trial = Join-Path $env:TEMP 'fw-m19-aa9fd05f'
$mock = '4c54a5011308b01af9527b974d32177151e52d43'
$dir = Join-Path $trial "repo\_build\release\$mock"
python "$trial\repo\scripts\check_release_provenance.py" $dir --commit $mock --version 0.3.8
python -I "$trial\verify.py"
python -I "$trial\legacy.py"
python "$trial\compact.py"
```

**[#19](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/19)。** 对照[四项验收](VERIFICATION.md#m19-固定连接状态复验)。两种分区、两种编码及非法值、未建模条件检查通过。以下为默认分区结果，紧凑报告均能逐字节还原。以 `examples/compare/ufw-before.v4`、`examples/compare/ufw-after.v4` 的顺序比较，两侧 `trace --ctstate RELATED` 均退出 0。六组共 12 份报告与两份文件轨迹逐字节匹配 `edc4929`。另以七组旧查询、两种分区和两种编码对照 `v0.3.7`，28 次退出码、标准输出及标准错误均一致。

| UFW 查询 | 旧版 → 新版 | 总步数 | 结果及退出码 |
|---|---|---:|---|
| NEW | 默认丢弃 → 默认丢弃 | 8 | EQUIVALENT，0 |
| ESTABLISHED | 放行 → 放行 | 4 | EQUIVALENT，0 |
| RELATED，默认或限 6 步 | 第 5 行放行 → 第 2 行默认丢弃 | 6 | DIFFERENT，4，首差格 0 |
| RELATED，限 5 步 | 右侧还差第 2 行默认动作 | 5 | UNKNOWN，3 |
| 缺状态 | 两侧第 5 行需状态 | 0 | UNKNOWN，3 |

**[#25](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/25)。** 对照[已有证据](VERIFICATION.md#可选步骤去重复验)。将候选 Wasm 直接传给[七组对照](../benchmarks/compact/run.py)和[紧凑边界](../benchmarks/compact/boundary.py)。默认摘要、紧凑展开与首差回放通过，四组缩小、三组增大。两种编码各自恰好 16 MiB 时退出 4，再多一字节退出 2 且标准输出为空。三处状态一起替换仍可单独展开，给出可信原文的 `--expect` 会拒绝。Native 和 Wasm 耗时、峰值内存及还原成本沿用[历史测量](../benchmarks/compact/README.md#双端实测)，本轮未重新计时。

**收尾。** 仓外候选的 `moon check --target all --deny-warn`、`moon test` 和 `moon test --release --deny-warn` 通过，默认 Wasm 调试及发布各 634 项。M19 专项 10 项、#25 专项 4 项、展开单测 15 项通过。`moon info`、`moon fmt` 后七份接口正文一致，四份仅首行生成注释改变，已在临时副本还原。根包相对 `a91052c` 的增量检查及 `git diff --check` 通过。

**后续。** 两个议题各四项均有仓内记录，远端仍开放、未勾选。未在其他仓库联验样例包，未接触留出集，未做新候选的跨平台 CI 或 Pages 验收。原仓未暂存、提交、推送、打标签、发布或修改远端。临时目录可能被清理，模拟 SHA 仅用于本次预演。后续获授权后按真实提交重建并核对实际发布附件。

## 2027-01-01（UTC） · Codex · 原子谓词与切分顺序试验

阅读维护者提供的《01_P0核心基石与已核验资料》。在 [`edc4929`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/edc4929a51e2c5f88b28d604b37c9fb2abff3743) 的规则和查询上，用本机 Wasm 发布构建做离线对照。二进制 SHA-256 为 `6ef42745e1b7c67625d9e7fe920241bd928ad97b42f3d9f176017342b915091a`，与前一轮按提交重建的产物一致。本轮不涉及两个会话在做的 M19 候选包。

**分组与切分。** 借用[原子谓词](https://doi.org/10.1109/TNET.2015.2398197)的思路，对这三个固定查询按两版完整规则条件的真假向量分组。临时 Python 程序按独立整数条件逐点枚举，检查报告覆盖、无重复、已判动作与未知归属。在每一种轴序下，先按外层轴的值构造内层结果，再合并内层结果完全相同的相邻段。统计展开后的连续矩形数，未实现通用决策图或更改引擎。

- [SSH 收窄](../examples/range-demo/README.md)的 256 个来源只有两种匹配结果。255 个失去放行的来源分在 `.10` 两侧，完整报告需三段。按组取最小和最大地址会吞掉唯一例外。
- [M16.5 取反](../benchmarks/m165/README.md)的 4,096 个包分为 4 个命中第一条、1 个命中第二条、4,091 个均未命中。四轴全排列的 24 种连续切分均得 16 格。实跑 `local` 为 16 格 90 步，`global` 分配 256 格后仍有 1,015 个包未知，含唯一反例。
- [排除样例](../examples/range-demo/README.md#同一个首差两个变化方向)固定 `eth1`，来源尾段 0–7，TCP 目的端口 21–24。旧版仅匹配 22，新版要求来源尾段不在 2–3 且端口不在 21、23。分别有 18、6、6、2 个包均未命中、仅新版命中、均命中、仅旧版命中。实跑 `local` 在 12、13、41 步下逐格匹配仓内报告。另将 32 个组合各自提交单点查询，按矩形核对两侧去掉包坐标后的完整轨迹和费用相同，取每格一次双侧追踪的成本做模拟。

| 排除样例 | 完整覆盖格数 | 双侧合计步数 | 第一处已证实的变化 |
|---|---:|---:|---|
| 现有 local 实跑 | 12 | 41 | 第 13 步，.0–.1 的 24 新增放行 |
| 来源优先，相邻同结果合并模拟 | 11 | 37 | 第 13 步，同上 |
| 端口优先模拟 | 8 | 25 | 第 9 步，.2–.3 的 22 收回放行 |

**解释与下一步。** 端口优先时，21 和 23 各覆盖整个来源段，22 和 24 各分三段。12 步下可确认 16 个包和撤回的放行，但要到第 18 步才确认新增放行。现有顺序在第 13 步便确认新增放行。建议在 M21 对照中分开记录两个方向的首次发现、已判覆盖、全流程耗时和内存。现有[有序覆盖复核](../internal/verify/comparison.mbt#L517-L556)固定目的端口为最内轴。模拟未经过另一套顺序的生产覆盖校验，步数不包含构图、证据复核或报告写出成本。未测运行时提速。更换顺序前还需独立核对预算耗尽时的未知尾块、首差及报告兼容性。

**资料核对。** 以下四条 DOI 的正式题名与资料中的简写或改写不同。Z-P01 末位作者为 Jun Li。Z-P06 排除了源端口和连接状态，论文的合成样本至多 400 条。Z-P05 研究 Cilium，多层拒绝优先级应核对[固定版本文档](https://github.com/cilium/cilium/blob/v1.19.5/Documentation/security/policy/deny.rst#L15-L17)。原生 Kubernetes 双向许可仍按[官方语义](https://kubernetes.io/docs/concepts/services-networking/network-policies/)独立核对。

- Z-P01 [Kano: Efficient Cloud Native Network Policy Verification](https://doi.org/10.1109/TNSM.2022.3229675)
- Z-P04 [NPV: Fast Network Policy Verification for Cloud-Native Networking](https://doi.org/10.1109/ICDCS60910.2024.00050)
- Z-P05 [A Decision-Diagram Framework for Conflict Detection in Multi-Layer Cilium Network Policies](https://doi.org/10.3390/jcp6040136)
- Z-P06 [Automated, Formally Proven Conversion of Listed-Rule Firewalls to Tree-Rule Firewalls](https://doi.org/10.3390/sym18101596)

本轮仅更新两份交接记录，未改资料原件、源码、测试或副仓。未复现论文全部实验，未重跑全套测试，未提交或推送。

## 2027-01-01（UTC） · Codex · M19 两仓分工

与四位子智能体讨论主仓构建、试用包、用户验收和替代方案后，分别在 Moon-Fwcheck 和 Moon-Fwcheck-Playgrounds 新建会话。已核对两者工作目录及首次回复，均开始执行。主仓在[构建脚本](../scripts/build_release.py)中核对实际暂存的 Wasm，兼顾历史构建和四件附件。0.3.8 只在仓外演练。配套仓在本地候选包放入固定版本的两份规则和查询，保留[四份原报告](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/v0.12.0/vscode-extension/test/fixtures/m19)，从独立来源核对 CLI 摘要。

交叉复验需从能看到 `examples/` 的目录传入正斜杠相对路径，按旧版、新版顺序比较。普通、紧凑、缺状态和限 5 步四例预期退出码依次为 4、4、3、3。另核对两侧带状态的完整轨迹。版本字符串不足以区分 v0.3.7 附件和随后支持 M19 的开发构建。本轮仅协调、核对会话并更新记录，未验收新候选、提交、推送、关单或发布。

## 2027-01-01（UTC） · Codex · 四仓交接与 M19 复算

**基线。** 读四仓交接和最新日志，核对本地提交及 GitHub。主仓 [`edc4929`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/edc4929a51e2c5f88b28d604b37c9fb2abff3743) 的 [Actions #103](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52945083431) 三平台及 Pages 成功，部署记录与远端 `main` 同一 SHA。线上 HTML 返回 200，演示按钮与三个资料链接匹配模板，未操作浏览器。主仓接手时路线图、交接和日志已有未提交内容，均保留。三个副仓工作树干净。

**下载与源码的区别。** 用 GitHub 附件摘要核对本机 [v0.3.7](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.7) 的 `main.wasm`，运行 [UFW 查询](m19.md#复现-ufw-样例)时拒绝 `ctstate`，退出 2。在仓外用主仓提交归档和 RC3 重建发布模式的 Wasm CLI，与 [Playgrounds v0.12.0 的四份报告](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/v0.12.0/vscode-extension/test/fixtures/m19)逐字节相同。普通和紧凑报告均退出 4，展开后与原文一致。两侧 `trace --ctstate RELATED` 匹配完整轨迹，旧版第 5 行放行，新版第 2 行默认丢弃。缺状态或总预算 5 步均退出 3，结果未知。`NEW` 和 `ESTABLISHED` 均等价。主仓全目标严格检查、默认测试 634/634、根包接口增量检查通过。`moon info` 和 `moon fmt` 后七份接口正文不变，四份只有首行注释变化。

**副仓。** [Playgrounds 23 项作业](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/actions/runs/52918089648)、[Nftcheck 三平台](https://github.com/Dieci-Faust/Moon-Nftcheck/actions/runs/52078464408)、Netpol [三平台](https://github.com/Dieci-Faust/Moon-Netpol/actions/runs/52932794109)和[独立检查](https://github.com/Dieci-Faust/Moon-Netpol/actions/runs/52932797733)均成功。仓外空模块只添加 `moon_nftcheck@0.1.0`，使用已有注册表缓存，依赖树显示传递引入唯一的 `moon_fwcheck@0.3.0`，两者来自 registry。Wasm 和 JS 各通过两项调用测试，覆盖跨表先放行后丢弃及同级次序未知时的可能路径。建议 Nftcheck 对照[已存在的联合回放](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/v0.12.0/bridges/nftcheck)核对 M3.4。Netpol 保留 0.1.0 联合示例，后续可用 [#3](https://github.com/Dieci-Faust/Moon-Netpol/issues/3) 验证两版允许总数相同但具体连接一增一撤。

**建议。** 优先让用户下载后就能用 `moonrun` 复算 M19。配套材料保留 `examples/compare/` 相对路径，确保报告中的 URI 一致。按[验收记录](VERIFICATION.md)复核主仓 [#19](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/19)、[#25](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/25)。本轮仅更新主仓两份记录，未改副仓、重装扩展、动用留出集、提交、推送、关单或发布。

## 2026-12-31（UTC） · Codex · 工作台演示入口与在线资料

按维护者认可的[在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/)调整方案，将[顶栏](../web/index.template.html)的演示按钮移至「双版对比」旁并加以突出。小屏保留「演示」与完整无障碍名称。两种入口均复用原有第 4 包引导，未改分析与报告逻辑。「重置示例」仍回到第 1 包。「使用说明」新增三个静态链接，标明需联网、新标签页打开，保留原内容安全策略。同步[工作台文档](../web/README.md#评委-3-分钟验收捷径)与[浏览器测试](../scripts/test_web.cjs)。

构建后检查 320 至 1920 像素间的 44 种宽度。在本机 Chromium 中，顶栏均为一行，页面无横向溢出。另在 1440、980、768、390、320 像素下从顶栏进入第 4 包，双侧均为 `ACCEPT`，首次不同定位 6/6，停止位置 6/8。键盘触发、草稿保护、重置、离线保存副本和静态项目子路径通过。拦截模拟三个链接的主动跳转，确认各自在新页面打开、没有来源头或父窗口引用，原有草稿保留。打开帮助和运行演示不产生网络请求。

`scripts/build_web.py`、7 项拓扑测试、`scripts/check_web.py`（14 组词法，62 份单版和 36 份双版报告）、`scripts/test_web.cjs`、9 项变异脚本单测及 10/10 项网页变异检测均通过。仓外副本的源码与已发布包示例、634 项默认测试通过。`moon info` 和 `moon fmt` 后仅四个生成注释变化。`git diff --check` 通过。未在实体手机上复测。此次通过主仓现有流程部署，推送后另核对确切提交的三平台、Pages 和在线演示。

## 2026-12-31（UTC） · Codex · 在线工作台按钮评估

维护者询问在线工作台按钮是否需要更新。用 Chromium 查看[线上首页](https://dieci-faust.github.io/Moon-Fwcheck/)与[评审入口](https://dieci-faust.github.io/Moon-Fwcheck/#demo)。实测 981 像素宽时顶栏显示「3 分钟验收」，980、768、390、320 像素宽时隐藏，与[样式](../web/style.css#L282-L283)一致。390 像素宽时通过「使用说明」及直达链接都能选中第 4 包。普通双版对比及「重置示例」从第 1 包开始，符合[现有测试](../scripts/test_web.cjs#L864-L868)。

建议窄屏首页直接提供演示入口并复用原有引导，保留与 README、GIF 一致的定位文案。仅记录评估，未修改网页、部署或执行全套测试。如后续调整，复验窄屏布局、草稿替换确认与两种入口的默认选包。

## 2026-12-31（UTC） · Codex · 重录 VS Code 回放

按维护者选择，用 [Playgrounds v0.12.0](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.12.0) 重录[评审动图](images/ssh-replay.gif)后半段，同步[中文](../README.md#评委-3-分钟验收捷径)和[英文](../README.en.md#three-minute-review)的替代文本。Windows 上用 VS Code 1.151.1 和隔离配置安装已核对的正式 VSIX，安装目录中清单列出的 18 份文件均与附件一致。实际操作盾牌、打开回放报告、选择 `moon-fwcheck-replay/replay.json`、展开第 4 条并点击「首次分歧」和「停止位置」。两栏选中行先为 6/6，后为 6/8。新版侧栏另有「打开范围比较报告」，动图框选本例使用的「打开回放报告」。

原网页段 29 帧逐像素不变，VS Code 段 27 帧全部更新。逐帧解码核对尺寸 1152 × 536、56 帧、24.23 秒循环，成片 781,975 字节。离线 Chromium 在 320、390、910、1152 像素宽度检查两份 README 的动图、链接及页面宽度。安装指南、ZIP 和扩展版本均为 `v0.12.0`。未修改配套仓源码。

[`88e9672`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/88e9672b6ef40f666a2dad4873fc4e0bb475195e) 的 [Actions #101](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52938369511) 已通过三平台及 Pages。本次连同安装指南修正推送，按最终 SHA 重新验收并在交付时附运行链接。

## 2026-12-31（UTC） · Codex · Playgrounds 新旧试用包交叉复验

维护者询问 `v0.12.0` 是否能复验 `v0.8.0` 的演示。核对[旧版](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/v0.8.0/bridges/vscode/moon.mod)与[新版](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/v0.12.0/bridges/vscode/moon.mod)的编辑器引擎，均依赖 `Dieci-Faust/moon_fwcheck@0.3.0`。两份 VSIX 均内置编译后的引擎，要求 VS Code `^1.96.0`。`v0.12.0` 标签内的安装指南仍链接旧版 `v0.11.1`。两份 README 已指向[发布后校正的安装指南](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/0d9341fd2029d4b822ca149dc87d8d41e8e94869/docs/replay.md#在-vs-code-中复核)，并注明演示无需从 Mooncakes 下载依赖。

按 GitHub [`v0.8.0`](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.8.0) 与 [`v0.12.0`](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.12.0) 发布记录核对本地两份 ZIP 和其中 VSIX 的 SHA-256。回放、策略与抓包三套演示的 45 份文件逐字节相同。在临时目录用 Node.js 26 的权限模式禁用网络和子进程，清空 `PATH`，分别运行两份 VSIX 的 `worker.mjs` 读取新旧两套数据。12 组打开和指纹复核通过，四包轨迹一致，第 4 包预览均为 `ACCEPT` 第 6 行到第 8 行。未启动桌面扩展宿主，未推断旧版支持新版新增的范围报告。

核对 GitHub 实际渲染的指南锚点、试用包 URL 和报告路径。双语表格、评审跳转、本地源码与已发布包 README 示例、634 项默认测试及 `git diff --check` 通过。仓外 `moon info`、`moon fmt` 后仅四个生成注释不同。修正基于 [`88e9672`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/88e9672b6ef40f666a2dad4873fc4e0bb475195e)，推送后重新核对三平台和 Pages，最终 SHA 与运行链接随交付回复提供。

## 2026-12-31（UTC） · Codex · 评审入口与推送验收

按维护者建议，将[中文](../README.md#评委-3-分钟验收捷径)和[英文](../README.en.md#three-minute-review)的评审入口单列在生态表格之前。注明三分钟验收只需浏览器，三个下游项目仅展示复用情况。核对[工作台入口](../web/app.js#L400-L402)和两份 README 的首个演示链接，VS Code 复核仍为可选步骤。

本地按 GFM 渲染，确认评审链接出现在表格之前，解码后的锚点均对应表格下方唯一的验收标题，首步链接指向主仓 `#demo`。两个表格的 12 个链接一致。仓外复跑源码与 `0.3.0` 已发布包的 README 示例和 `moon test`（634/634）通过。`moon info`、`moon fmt` 后接口正文和源码不变。

本轮提交仅纳入两份 README、[生态边界](ecosystem.md)和对应交接记录，保留无关工作区修改。基线为 `22f268a`。推送后按新提交核对 Windows、macOS、Linux 与 Pages，完整 SHA 和运行链接随交付回复提供。

## 2026-12-31（UTC） · Codex · 双语 README 配套生态

在[中文](../README.md)和[英文](../README.en.md)简介后列出四仓六包、正式版与预发布版入口，保留直达三分钟验收的链接。将[生态边界](ecosystem.md)中已经落地的提案改为实际职责和联合示例。[发布脚本](../scripts/build_release.py)生成 Wasm CLI，[网页构建](../scripts/build_web.py)使用 JS。两份 README 均区分了这两项产物。

核对 Mooncakes 本地索引，五个下游包均直接依赖 `Dieci-Faust/moon_fwcheck@0.3.0`。`moon_netpol` 已发布 `0.2.0`，[主机 INPUT 对照](https://github.com/Dieci-Faust/Moon-Netpol/blob/main/examples/playgrounds/moon.mod)仍固定 `0.1.0`。核对主仓 `v0.3.0`、`v0.3.7` 和 Playgrounds `v0.12.0` 的 GitHub 发布记录及配套说明。更新 VS Code 试用包和 M19 报告说明，带状态的复算仍需生成报告的同版 CLI。

本地用 Marked 按 GFM 渲染，两个表格均为四列、四行数据，12 个链接顺序及目标一致。核对验收锚点、仓库与包的对应关系和双语 MoonBit 示例。在仓外副本中，`python scripts/check_source.py`、`python scripts/check_package.py --version 0.3.0 --no-update` 和 `moon test`（634/634）通过。`moon info` 和 `moon fmt` 后仅四份接口文件的生成注释不同，接口正文和源码不变。`git diff --check` 通过。

仅改文档，未重新安装 VSIX 或运行下游测试，未提交或推送。[Actions #100](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52910769559) 的三平台和 Pages 成功仅覆盖此前的 [M19 提交](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/22f268a1a9c86242fde2bf9df34ba166f8835980)。后续如推送本次文档，按新提交重新核对。

## 2026-12-31（UTC） · Codex · M19 提交与推送验收

维护者授权优先提交并推送 [M19](m19.md)。提交前核对本地和远端 `main` 均为 `9a8fff8`，候选实现与[修复后复验](#2026-12-31utc--codex--m19-选择器修复与回归)使用的源码一致。纳入两份 UFW 规则、查询、两份 MoonBit 测试和 M19 说明，同步接口、CI、M10 清单与紧凑展开。独立研究提案和无关历史交接保留在本地。

本次不关单或发版。推送后按新提交核对 Windows、macOS、Linux 及 Pages，完整 SHA 和运行链接随交付回复给出。此前的 Actions 成功记录仅覆盖旧版。

## 2026-12-31（UTC） · Codex · M19 选择器修复与回归

**本轮修改。** 按维护者要求，四名子智能体分别处理选择器、兼容文档、UFW 预算和紧凑展开。我负责整合，调整[逐格复核](../internal/verify/comparison_chains.mbt#L55-L64)，补充[跨链回归](../internal/verify/m19_oracle_wbtest.mbt#L263-L341)与[真实 UFW 报告替换检查](../scripts/check_m12.py#L703-L721)。[`Rule::ctstate_selector`](../trace.mbt#L47-L70) 保留签名，复制返回子句的状态列表。单包追踪直接使用私有校验结果。范围预检仍验证完整选择器，逐格复核从已准入的私有规则读取成员，避免每一步都复制列表。

**反例闭环。** 独立 MoonBit 调用方对只允许 `NEW` 的规则查询选择器，在结果上追加 `RELATED`。修复前原规则列表随之改变，修复后只保留 `NEW`，同一包仍按默认策略丢弃。[包外回归](../report_test.mbt#L98-L125)另核对完整轨迹。直接修改原 AST 的公开数组仍可改变策略。[兼容说明](m19.md#兼容性)记录这一边界、旧 `Packet` 解构警告和 Playgrounds 0.11.1 的限制。未改配套仓。

**证据和预算。** 两种分区下新增 UFW 共享 5 步、6 步及零格回归。跨链用例验证 `goto`、`jump`、返回、两个 `/31` 共享子链与取反来源。展开器现在核对 `model` 和 `packet` 的键序。六种部分状态替换均被拒绝。真实报告同时改动模型与两侧包的状态仍可单独展开，使用可信原文的 `--expect` 退出 2 且未创建输出文件。两种格式带 `ESTABLISHED` 时，Native 和 Wasm 均可写出含 LF 的 16 MiB，增加一字节则退出 2 且 stdout 为空。

**实测。** Windows、MoonBit RC3 仓外副本的严格检查、调试和发布测试均通过，每种构建分别为 Wasm 634、Wasm GC 578、JS 589、Native 623 项。M19 专项 10 项、展开单测 15 项、Wasm 行覆盖率 6,897 / 7,202（95.77%）。[双端进程对照](VERIFICATION.md#m19-固定连接状态复验)、旧 `compare` 与 `verify`、五份范围演示、M16.3 的 192 份差分报告及 16 项追踪、11 项 M11 和 11 项 M16.3 定向变异均通过。复跑上轮种子 191231 的 576 份报告，12,020 个已判包次与独立预期一致，6,412 个包次保留未知。独立 README 调用方和根包历史增量检查通过。运行 `moon info` 和 `moon fmt`，核对 7 个包的接口正文与修复前候选一致。

**交接。** 本地基线仍为 `9a8fff8`，原审查包仅对应修复前版本。未加载内核规则，未提交、推送、关单或触发远端 CI。后续若获授权，检查六份新增文件和本轮紧凑报告说明，并核对新提交的 Windows、macOS、Linux 及 Pages。

## 2026-12-31（UTC） · Codex · M19 独立复审与外审复现

**结论 B，建议修正后提交。** 对照 `9a8fff8329e2f4e156ed7740cd0e89a836b35e8b` 审查本地 [#19](m19.md) 候选。审查包 5 个摘要与补丁 43 个目标文件均匹配，包括 6 个未跟踪文件。先按议题手算，再核对 Gemini 的 B 和 DeepSeek 的 A。四项离线功能验收均通过，未发现 CLI 将未知或差异误判为等价的反例。建议提交前处理以下两项。

1. **P2，已复现共享数组。** [选择器](../trace.mbt#L49-L61)返回内部保存的子句。[状态数组](../policy.mbt#L28-L34)可由包外写入。使用 `*filter`、`:INPUT DROP`、`-A INPUT -m conntrack --ctstate NEW -j ACCEPT`、`COMMIT`，追踪 `RELATED`、TCP、`192.0.2.1:42000 → 192.0.2.1:80`。取 `r = policy.tables[0].chains[0].rules[0]`，调用 `r.ctstate_selector().unwrap().states.push("RELATED")` 后，复用同一个 `policy` 的 `trace_packet` 从默认丢弃变为命中放行。重新解析原文仍丢弃。建议让公共查询返回独立副本或只读结果，并让高频匹配避免重复复制。加跨包回归，要求改动查询结果后原策略仍丢弃。旧 AST 早已允许直接改 `state_clauses` 和 `unmodeled_flags`。主动清空后者能让含 `--ctdir ORIGINAL` 的规则从未知变成放行，此时 `has_unmodeled_match` 仍为真，补这一项守卫不能消除共享。CLI 与范围比较从规则字节解析，未发现这条外部写入路径。
2. **P3，已复现严格构建失败和文档偏差。** 包外按原七字段完整解构 [`Packet`](../trace.mbt#L37)，基线通过，候选产生警告 0056，启用 `--deny-warn` 时构建失败。仅给七字段加 `..` 在旧版会报 0046。两版均可局部解构并按字段读取余项，旧 `Packet::new` 示例通过。包外字面量构造和记录更新均被 4036 拒绝。[`check_source.py`](../scripts/check_source.py)只运行 README 示例。[架构第 8 条](ARCHITECTURE.md#L64)应写明 [CI](../.github/workflows/stable_check.yml#L44-L54) 先核对 `a91052c` 加五处声明变化，再单独核对全部生成接口。[`--root-baseline`](../scripts/check_interfaces.py#L51-L54)仅检查根包。建议在[兼容说明](VERIFICATION.md#L64)注明可空字段及旧调用方影响，在中英文 CLI 表补 `--ctstate`。

**独立验证。** Windows、MoonBit RC3，仓外副本严格检查及调试和发布各通过 Wasm 631、Wasm GC 575、JS 586、Native 620 项。M19 专项 7 项、紧凑展开 13 项、Native 与 Wasm 的 `check_m12.py --target native --release` 通过。以临时独立索引核对 M10 的 10 个家族、23 份文件。根包历史接口检查通过。`moon info` 与 `moon fmt` 后核对 7 个接口正文均与候选相同，只有根包和 `internal/verify` 相对基线有声明变化。

- **状态与缺失。** 三个大写查询值通过，非法值或重复键退出 2。倒序、重复、取反、混入 `INVALID` 或 `--ctdir` 等均未得到确定等价。未选入口独占的合法状态规则不再要求本次提供状态。省略 UFW 所需状态仍为未知，诊断文字有变化。7 组无状态规则各跑两分区和两格式，28 份 Wasm 结果与基线退出码、stdout 和 stderr 逐字节一致。
- **UFW 与回放。** 两种分区中 `NEW`、`ESTABLISHED`、`RELATED` 分别用 8、4、6 步，仅最后一种从放行变丢弃。12 次单侧回放与报告完整轨迹一致。共享 5 步时右侧停在第 2 行待执行位置，第 6 步证实首格差异。零格、零步和每侧 1 至 3 步均保留未知。建议将 5/6 步直接加入 [UFW 进程测试](../scripts/check_m12.py#L703-L741)。
- **顺序和分区。** [交接中的跳转例](../agent.md#m19-提交前审查)共 24 组符合手算。另用左侧仅 `-A INPUT -s 192.0.2.0 -j DROP`，右侧分别由 `.0/31` 和 `.2/31` 跳到同一 X，X 仅有 `-A X ! -s 192.0.2.0/31 -p tcp --dport 81 -m conntrack --ctstate RELATED -j ACCEPT`。两侧默认丢弃，查询 `192.0.2.0/30`、TCP 80–81、`RELATED`。全局 6 格 38 步、局部 4 格 25 步，差异仅在 `.2` 和 `.3` 的 81 端口。限 4 格时全局未知、局部已证差异。另用临时 Python 程序从同一组合描述分别生成规则文本和逐包预期，不调用产品解析器或追踪器来计算答案。种子 191231，96 对双栈策略、三状态、两分区，共 576 份报告、11,273 格。12,020 个已判包次的动作、步骤行号及命中或跳过事件全部一致，6,412 个包次受预算限制，另核对每格费用、停止原因和首差。

**外审分歧和既有边界。**

- [代表包复核](../internal/verify/comparison.mbt#L353-L357)与[写出快照](../internal/verify/comparison_snapshot.mbt#L100-L112)绑定状态。对真实 UFW 紧凑报告，在模型、左包、右包三处中任选一处或两处，把状态改成 `NEW`，六种改法都被拒绝。三处全改、全未知报告单改模型或只调换嵌套键序，单独展开可接受。[可信原文校验](../benchmarks/compact/expand.py#L210-L224)能识别差异，三处全改的 `--expect` 退出 2 且未创建输出。建议保留这个负例。未发现键序改变状态值或裁决。单独展开还接受超长接口名或含制表符的接口名及来源 URI，但拒绝 INPUT 的出接口。Python 的普通 `str` 子类查询与真实 JSON 经严格类型比较会被拒绝。两种格式带 `ESTABLISHED` 时，Native 和 Wasm 均可写出含 LF 的 16,777,216 字节，再多一字节则退出 2 且 stdout 为空。
- **大小写分开判断。** 本机 WSL Ubuntu 24.04 的 `iptables-translate` 和 `iptables-restore-translate` 1.8.10 均接受小写规则成员 `new`，与 `NEW` 翻译相同。本次实测不支持取消[规则规范化](m19.md#L38)。混合大小写模块名 `-m ConnTrack`、缺少匹配模块的 `--comment` 和 `--dports` 被该翻译器拒绝，候选可给出确定结果。模块归一和宽松语法在基线已存在。两版对无分隔的 `-s !192.0.2.2` 和未提供接口的 `-i +` 均有单包与范围准入差别。包内构造非法包、历史分析启发式、非精确规则少剪枝及仅按行号哈希均未证实造成此次对外误判。私有绑定字段会影响子句相等性，正序和倒序即使可见字段相同也不相等。
- **配套仓。** 本机 Playgrounds 0.11.1 的 `dist/worker.mjs` 在 `display: true` 下拒收三种带状态的 UFW 默认报告，省略状态才可显示，但结果已变为未知。应提示旧读取器限制，保留主仓状态证据。未验证安装版 UI、真实内核加载或外审所述全部压力规模，未接触外部留出集。

本轮仅更新交接和本条日志。未修改实现或配套仓，未提交、推送、关单或触发远端 CI。上述测试结果仅适用于本地候选。

## 2026-12-31（UTC） · Codex · M19 提交前审查交接

按维护者要求在 [agent.md](../agent.md#m19-提交前审查) 标明下一位的审查对象、复现命令、独立反例方向和交付要求。基线仍为 `9a8fff8`，候选在未提交工作区。提醒接手者检查 6 个未跟踪文件，将 Playgrounds 读取限制与主仓判定问题分开记录。尚未收到 Gemini 或 DeepSeek 审查报告。

本轮核对本机审查包的 5 项 SHA-256，补丁反向检查通过。把当前文件换行统一为 LF 后，43 个 Git 对象标识全部匹配补丁目标。只改交接和本条日志，未重跑功能测试，未应用补丁、提交、推送或外发材料。下一位先独立复核，再核验收到的外审意见。

## 2026-12-31（UTC） · Codex · M19 双模型外审材料

为 [#19](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/19) 准备 Gemini 和 DeepSeek 两份独立中文审查任务。每份都含验收条件、候选源码摘录、原始行号、回归测试及本机 Native 生成的两种 UFW 报告。另存纯提示词、补丁与 SHA-256 清单。文件在本机 `_build/audit19/`，未纳入 Git。

以 `9a8fff8329e2f4e156ed7740cd0e89a836b35e8b` 为基线生成 `issue19.patch`，包含 37 份修改和 6 份新增，排除路线图及两份交接记录。在仓外临时目录用基线原件通过 `git apply --check --whitespace=error`，实际应用后统一换行核对全部 43 个文件，均与候选一致。补丁 SHA-256 为 `3dd732c04bb86ca2a8c2a83563fd1a19ebed9889f1771ae755975a96a120c4b0`。本轮未改功能，未重跑整套测试，未提交、推送或向模型发送材料。待收到审查意见后核对反例。

## 2026-12-31（UTC） · Codex · M19 报告兼容性与下一步建议

核对远端 `main` 与本地 HEAD 均为 `9a8fff8`，[#19](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/19) 和 [#25](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/25) 仍开放。用本地 Native 发布构建对[同一对 UFW 规则](m19.md)生成两份默认 JSON，交给本机 Playgrounds 0.11.1 源码目录的 `dist/worker.mjs`，传入 `rangeReport` 并启用 `display`。指定 `RELATED` 时得到 `DIFFERENT`，读取器返回「模型字段、网卡名称或方向无效」。省略该字段时得到 `UNKNOWN`，可正常生成预览。未试装发布版 VSIX。

建议先在配套仓验证模型与两侧包的状态一致并显示该值。旧引擎无法保持状态时，明确限制复制和复算，保留命令行回放方法。主仓 M19 可单独验收，推送后再核对对应 SHA 的三平台与 Pages。本次只更新交接和日志，未改配套仓、提交、推送或操作远端议题。

## 2026-12-30（UTC） · Codex · M19 固定连接状态与双侧回放

**范围。** 先读本地交接和日志，核对 [#19 的四项验收](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/19)。本地与远端 `main` 均在 `9a8fff8329e2f4e156ed7740cd0e89a836b35e8b`，改动前严格检查和默认 624 项测试通过。保留接手时已有的路线图提案和历史记录。维护者指定只在本地实现和验收。

**实现。** 我把单个 `ctstate` 绑定到查询、两侧准入、代表包、预算中断、逐格复核和报告快照。解析器保留模块与状态条件的绑定，避免仅凭去重后的模块名接受重复或倒序条件。状态不匹配时分区跳过该条件，原始追踪仍计一步。状态命中的跳转继续收集子链切点。未建模扩展不因给定状态而放行。[UFW 样例](m19.md)仅 `RELATED` 改变动作。分工补齐单包 CLI、报告、手算路径和独立进程对照，另做只读复审。

**复验。** [四项结果和复现命令](VERIFICATION.md#m19-固定连接状态复验)覆盖双栈三链、预算、状态替换和两种报告。Windows 四后端调试与发布各通过 Wasm 631、Wasm GC 575、JS 586、Native 620 项。仓外副本 Wasm 覆盖 6,893 / 7,198 行。Native 和 Wasm 复验 `compare-range`、`verify`、`compare`、范围演示、紧凑展开和两种 16 MiB 边界。16 项追踪、11 项 M11、11 项 M16.3 变异均检出。复跑 192 份独立差分报告和 52 条参考追踪。M10 在临时独立索引核对 10 个家族的 23 份开发文件，离线演练和历史试评回放通过，项目暂存区未改动。

**兼容性。** 在临时目录从 `9a8fff8` 归档重建 Wasm，六组无状态条件查询分别以两种分区和两种报告输出，24 次的退出码、stdout 和 stderr 逐字节相同。原有 UFW 单包的文本、JSON 和 SARIF 也相同。旧 README 独立调用通过。`moon info` 和 `moon fmt` 后只有根包及 `internal/verify` 有接口增量。原先 CI 要求根包与 `a91052c` 完全相同，现从同一历史接口逐项加入 M19 声明再核对。误加函数或把可选参数变成必填均被拒绝。按既有 Git 文件字节口径，MoonBit 从 1,445,793 / 2,277,118（63.49%）到 1,468,705 / 2,306,797（63.67%）。

**交付边界。** 未读取系统连接表或独立留出集，未向内核加载规则。未提交、推送、关单或发版。后续若获授权，连同新样例和清单一起提交，并按新提交核对三平台与 Pages。此前 Actions #99 只对应预发布基线。

## 2026-12-30（UTC） · Codex · v0.3.7 发布后核对与下一步建议

核对远端 `main`、[预发布标签](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.7)及 [Actions #99](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52649634297)，均对应 `9a8fff8329e2f4e156ed7740cd0e89a836b35e8b`。Windows、macOS、Linux 和 Pages 全部成功，Latest 为 `v0.3.0`。对照 [#25](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/25) 的四项验收与[实测及复现](../benchmarks/compact/README.md)，已有证据支持关闭，远端清单尚未勾选。

用预发布 Wasm 在仓外临时目录对照 [#19](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/19) 的最小规则。两侧 INPUT 默认丢弃，旧版放行 `ESTABLISHED,RELATED`，新版只放行 `ESTABLISHED`。未指定状态时范围比较为 `UNKNOWN`，两次单包追踪均为 `uncertainMatch`，均退出 3。给查询增加 `"ctstate":"RELATED"` 后报未知字段，退出 2。建议后续先核对三种状态下的双侧追踪与紧凑报告还原，保留无状态规则旧输出。此次仅记录建议和基线，未改功能、提交或变更议题。

## 2026-12-30（UTC） · Codex · #25 提交与 v0.3.7 预发布准备

**范围。** 按项目三段版本号将本次 [GitHub 预发布](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.7)定为 `v0.3.7`。相对 `v0.3.5` 收录 IPv6、三链入口、证据复核、局部分区与取反优化、范围演示和可选步骤去重。同步清单、库与 CLI 版本、断言和中英文用法。Latest 和 Mooncakes 保留 `v0.3.0`，不改旧标签或附件。

**提交前。** Windows 四后端严格检查、调试与发布测试均通过，每种构建分别为 Wasm 624、Wasm GC 569、JS 580 和 Native 613 项。通过独立调用方 README、CLI 版本、发布溯源单测、12 项展开测试、两种格式的 16 MiB 与多一字节边界和 #26 双分区回放。用升版后的源码重测[七组样例](../benchmarks/compact/README.md#双端实测)，一轮预热、五轮计量，两端展开与原文一致，默认和紧凑输出摘要均与升版前相同。`moon info` 与 `moon fmt` 后核对根包接口没有变化，内部写出器增加可选参数。

**发布验收。** 提交前还没有本次远端结果。推送后以同一 `main` SHA 核对 Windows、macOS、Linux 与 Pages。只从该提交的 Git 归档构建附件，另验双格式报告和离线工作台。完整 SHA、Actions 链接、标签与附件以发布页和交付回复为准。

## 2026-12-30（UTC） · Codex · #25 外审修正与双端复验

**复核。** 维护者转交的 DeepSeek 结论为 B。隔离副本复现了两项 P2。无原文的展开会漏过伪造裁决、错位尾块和无效字段，已有测试未能区分内部一致性与原文核验。

**处理。** 复用 M12 逐格与费用检查，补充步骤、终点和模型约束。12 项 Python 测试包含两种模式都拒绝的损坏报告，以及仅凭原文才能确认的同侧引用、来源和预算变化。步骤表改用首项标志，MoonBit 测试先核对紧凑原文的序列化结果。新增独立重建基线的选项及 Python 展开进程的计时和峰值测量。发现小文件也按上限分配读取缓冲区，改为按实际大小读取并复测五轮。七组默认和紧凑输出摘要均与外审前一致。

**验收。** [外审复核记录](VERIFICATION.md#步骤去重外审复核)列出原版七组摘要、四后端测试、覆盖率、双端各 158 份带裁决报告及大小边界。已复测 #26 样例，接口仅有既定的内部可选参数。保留原有工作区改动和外审前的本地材料。本轮未提交、推送或关闭 #25。远端三平台与 Pages 待后续提交验收。

## 2026-12-30（UTC） · Codex · #25 外审材料

为维护者准备 DeepSeek 只读审计提示词、静态源码摘录和基于 `28f81c4b883130370c299ee9fdaa522ceb105361` 的工作区补丁，保存在本地 `_build/audit25/`。补丁包含 #25 的实现、测试、CI、测量及相关说明，不包含交接笔记和路线图。独立副本通过 `git apply --check --whitespace=error`，应用后核对 18 份文件，统一换行后均与工作区相同。未发送给第三方，未修改功能、提交或推送。外审结果待维护者回传。

## 2026-12-29（UTC） · Codex · 关闭范围变化演示 #26

按维护者要求收尾 [#26](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/26)。再次核对远端 `main` 指向 [`28f81c4`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/28f81c4b883130370c299ee9fdaa522ceb105361)，[Actions #98](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52556945695) 的三平台检查、各平台演示复验和 Pages 部署均成功。根据[验收记录](VERIFICATION.md#范围变化演示复验)勾选四项，关闭后回读确认状态为 `closed`、原因为 `completed`。本次只更新议题及本地交接，未提交或推送，#25 保留在本地。

## 2026-12-29（UTC） · Codex · #26 推送验收与 #25 步骤去重原型

**提交验收。** [#26](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/26) 独立提交 [`28f81c4b883130370c299ee9fdaa522ceb105361`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/28f81c4b883130370c299ee9fdaa522ceb105361)，核对远端 `main` 和 [Actions #98](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52556945695) 的 SHA 相同，Windows、macOS、Linux 和 Pages 全部成功。未关闭议题。保留早先的研究笔记及交接在本地。

**新增。** 按 [#25](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/25) 增加可选的 `compare-range --format compact-json`。MoonBit 继续用既有规则复核每格和快照，在写出时按侧登记完整步骤，保留有序引用、费用、停止行和所有未知区域。默认 JSON 和根包接口不变。增加 [Python 独立还原与双端复验](../benchmarks/compact/README.md)，同步中英文 README、用法、路线图和 CI。

**复核。** 分工实现展开、测量和紧凑边界，另请两名子智能体只读复审写出器与独立检查。修正切分测试对全局默认值的依赖，补上单侧步数与已用格数核查。每端 120 份带裁决报告逐字节还原，旧命令退出码和标准输出均保持一致，帮助及非法格式提示包含新选项。四后端严格检查、调试与发布、覆盖率、格式及接口差异见[验证记录](VERIFICATION.md#可选步骤去重复验)。

**结论。** 预热一次后测五轮，四轴长路径由 16,777,216 字节降至 3,043,147 字节，文件名再长一字节时仍可交付。没有重复的长路径可使紧凑版先超限。保持显式选择。#25 尚未提交、推送或进行远端 CI，不发版。后续提交时保留本地无关改动，复核新提交的三平台和 Pages。

## 2026-12-29（UTC） · Codex · 范围变化演示提交

按维护者要求单独提交并推送 [#26](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/26)。提交包含演示输入、固定报告、MoonBit 逐包预期、独立进程复验、CI、M10 登记和相关说明。提交前复核见[演示回归记录](VERIFICATION.md#演示对既有功能的影响)。保留独立研究笔记和早先的配套项目交接在本地。推送后按[月赛提交验收](../agent.md#月赛提交验收)核对同一提交的三平台和 Pages，运行链接随交付结果提供。#25 独立开发与审查，不随本次推送。

## 2026-12-29（UTC） · Codex · #25 前的演示回归审查

**范围。** 以 M16.5 `b52bb1b` 为基线，我重建两版 CLI，另由三名子智能体分别审查旧功能、下游读取和打包流程。[对照与边界记录](VERIFICATION.md#演示对既有功能的影响)未发现生产逻辑、公开接口或既有报告回归。保留工作区原有的调研与交接改动。

**复现和修正。** 在 SSH 报告校验后换入端口报告，旧导出流程会为错误文件计算有效摘要。现由[复验脚本](../scripts/check_range_demo.py)校验并导出同一份临时副本，清单只读一次。原先还会漏过空的单包结果、互换的轨迹、矛盾的范围证据和错误的归档标识。已补逐项核对、范围回放及版本与样例映射检查。调整中英文首页说明，明确收窄的是 `192.0.2.0/24`。

**复测。** Windows 本地四后端严格检查、调试和发布测试、`moon info`、`moon fmt` 及 7 份接口检查通过。M10 复核 10 个家族、21 份开发文件和 240 条回环记录。修正后 8 个损坏样本均被拒绝，校验后替换 3 个原文件未污染导出。新版离线包为 `_build/Moon-Fwcheck-range-demo-b52bb1b-audited.zip`，与初版相比仅许可证换行及摘要清单改变。

**边界与下一步。** 未启动 VS Code 窗口，未提交、推送或关单，未在远端运行本次改动。建议先独立交付 #26，再按 [#25](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/25) 评估可选格式，沿用默认报告与 16 MiB 边界作为回归对照。

## 2026-12-29（UTC） · Codex · 范围变化演示与报告兼容性

**接手。** 本地与远端 `main` 均为 M16.5 的 [`b52bb1b`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/b52bb1b7144af975547a2060c005b03c9b79d917)，[Actions #97](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52548705396) 三平台及 Pages 均成功，#24 已关闭。核对 [#26](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/26) 与 Playgrounds `ec404a6` 的 P15 归档。保留原有研究提案和历史交接。只在主仓补充示例、测试、CI 和说明。

**改动。** [演示目录](../examples/range-demo/README.md)提供 SSH 收窄版、查询、原始报告、输入摘要和预期。四个抽样包都没变，整段有 255 个来源收回放行。端口示例在 12 步时有 26 个组合未知，13 步确认新增 2 个、未知 24 个，41 步确认新增 6 个、收回 2 个、未变 24 个。[MoonBit 回归](../internal/verify/range_demo_wbtest.mbt)按手算条件逐包核对。[进程脚本](../scripts/check_range_demo.py)按原格计数、回放两种方向，另查 IPv6 超过 64 位的已判和未知组合。保留 CLI 及原有报告格式。

**复核与修正。** 独立复审从 M18 与 M16.5 的源码归档重建，88 份范围报告和 4 份抽样报告均与配套仓存档相同。仓外两次错移来源的变异均被逐包测试识别。另两位子智能体审查文档、样例、脚本和导出，未发现阻断问题。两人均指出导出目录缺少 M9 的两份要求。已补齐文件、目录说明及摘要，把导出步骤加入 CI。用导出目录完成 24 次双端命令检查、27 项摘要复核和重复导出保护。见[验证记录](VERIFICATION.md#范围变化演示复验)。

**本地验证。** Windows x64、MoonBit RC3 四后端严格检查通过。调试与发布各通过 Wasm 620、Wasm GC 566、JS 577、Native 609 项。独立副本 Wasm 覆盖率 6,755 / 7,057（95.72%）。`moon info`、`moon fmt` 和 7 份接口检查通过。将候选规则登记入 M10 的 `rule-order` 家族，完整历史副本与工作区均通过 10 个家族、21 份开发文件和 240 条回环记录检查。

**交付范围。** 本地 `_build/Moon-Fwcheck-range-demo-b52bb1b.zip` 含 28 份文件。未改动配套仓、启动 VS Code 或进行真实网络测试。#26 的远端检查、提交、推送和关单仍待本轮授权。

## 2026-12-29（UTC） · Codex · M16.5 提交前复核与交付

**范围。** 维护者要求提交前再由子智能体审核，随后关闭 [#24](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/24)。核对本地与远端 `main` 均为 M18 的 [`386e411`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/386e411c9cdebaacb054f087d2387673b885abc1)。本次提交包含来源取反优化、逐包与边界测试、双后端复现脚本、测量结果、CI 和相关说明。早先的独立研究笔记及配套项目交接保留在本地。

**再次复审。** 三名子智能体分别检查共享链和端点处理、测试与进程回放、议题验收和文档依据。独立重算 4,096 个组合的唯一差异、七组局部预算、两版生产源码摘要与 112 个计时样本。全局完整网格首差索引 343，默认 256 格未覆盖该包。局部首差索引 11。没有发现阻断问题。按复审建议更新交接状态和复现说明。

**提交前实测。** Windows x64、MoonBit RC3 通过四后端严格检查，调试与发布各通过 Wasm 618、Wasm GC 564、JS 575、Native 607 项。按 CI 参数执行 [M16.5 双端回放](../benchmarks/m165/run.py)，两种写法在各自分区下逐字节一致。[M10 检查](../scripts/check_m10.py)通过 10 个家族的 20 份已见文件及 240 条回环试评记录。`moon info`、`moon fmt` 后复核 7 份接口正文，根包与 `a91052c` 一致。

**远端验收。** 按[月赛提交验收](../agent.md#月赛提交验收)核对同一提交的 Windows、macOS、Linux 和 Pages。全部通过后在 [#24](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/24) 登记提交、运行链接及四项验收并关闭。未安排发版。

## 2026-12-29（UTC） · Codex · M16.5 源地址取反与独立复审

**接手与复现。** 从 M18 的 `386e411c9cdebaacb054f087d2387673b885abc1` 接手 [#24](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/24)。保留本轮前已有的研究提案、调研及 Playgrounds 记录。先用[手写 MoonBit 预期](../internal/verify/m165_oracle_wbtest.mbt)复现取反例局部模式退回全局的情况。默认预算只判定 3,081 包，唯一差异落在其余 1,015 个未知包中。

**实现与自审。** [切点收集](../internal/verify/partition.mbt)通过[比较入口](../internal/verify/comparison_regions.mbt)把原规则、此次调用的保守来源范围和实际数组下标传给[局部筛选](../internal/verify/comparison_local.mbt)。只用单段补集筛选内轴，原始切点保留给来源边界和回退。检查了子链占位、共享调用、平面一侧先写入切点、端点进退和扫描额度。来源分裂、目的地址或源端口取反的切点仍触发全局回退。默认网格、执行顺序、整格复核、单表验证和报告格式不变。

**本地验收。** [同机复测](../benchmarks/m165/README.md#同机结果)中，两种写法的局部报告一致，16 格、90 步判完 4,096 个组合。两侧回放 TCP `192.0.2.6:1006 → 198.51.100.6:2006` 均停在第 4 行，`ACCEPT` 变为 `DROP`。[CI](../.github/workflows/stable_check.yml) 已加入 Native 和 Wasm 检查，不设计时门槛。Windows RC3 四后端严格检查通过，调试和发布各通过 Wasm 618、Wasm GC 564、JS 575、Native 607 项。Wasm 覆盖率 6,755 / 7,057（95.72%）。`moon info`、`moon fmt` 后 7 份接口正文无变化，根包与 `a91052c` 一致。M12、M16.3 进程对照、M16.4 历史网格和报告上限均通过，M11 与 M16.3 各检出 11/11 项变异。见[详细复验](VERIFICATION.md#m165-取反来源复验)。

**独立复审与边界。** 三名子智能体分别检查调用范围和回退、随机逐包差分、议题与预算验收。两组独立模型各抽查 240 对策略，另测 276 种扫描额度与预算组合，未发现阻断问题。按验收复审建议补测整域排除，确认 `! -s 0.0.0.0/0` 不切端口，执行时跳过仍计步。见[复审记录](VERIFICATION.md#m165-独立复审)。使用补集时额外复制一次切点数组。取反跳转仍向子链传递较宽的父域，可能引入额外切点。

**本地开发阶段。** [四项本地验收](../ROADMAP.md#m165-源地址取反)已完成。未提交、推送、更新议题或发版。尚无 M16.5 的远端结果。后续获授权推送时，须核对同一提交的 Windows、macOS、Linux 和 Pages。

## 2026-12-29（UTC） · Codex · Playgrounds 范围报告接入建议

**衔接。** 主仓 [`386e411`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/386e411c9cdebaacb054f087d2387673b885abc1) 的 [Actions #96](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52540072613) 已通过三平台和 Pages，[#18](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/18) 已勾选四项并关闭。核对 Playgrounds `ca9caaf` 及扩展 v0.9.0。建议单独提供只读报告入口，保留 P12 双版样本预览和 P14 按要求评审。顶层 `firstDifference` 是格索引，已有路径首差结构含义不同。原始报告没有两侧规则内容摘要，单独导入只展示报告行号。

**本地样例。** 从主仓该提交的源码归档构建 Native 和 Wasm 优化版。对照 11 份全局分区报告及 1 份 SSH 四包报告，退出码、输出一致。另按手写条件逐点核对 10 份小域的已判动作和覆盖。IPv6 全域只检查零格预算和大整数计数。临时交接包 `_build/playgrounds-m18-386e411.zip` 含读我、规则、查询、预期和原始输出，已复核压缩包和文件摘要。本轮仅提供建议，未修改 Playgrounds、提交、推送或更新议题，未完成 [#26](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/26) 的双分区验收。

## 2026-12-29（UTC） · Codex · M18 提交与验收

**范围。** 维护者授权提交、推送并关闭 [#18](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/18)。提交前核对本地与远端 `main` 均为 `126fcbdc0c501ceeee273eef8a10acb490670681`。本次一并提交三入口实现、回归测试、进程对照、转发样例、已见清单和相关文档。独立研究提案和调研笔记保留在本地。未启动后续候选或发布新版。

**提交前复验。** Windows x64、MoonBit RC3 通过四后端严格检查和调试测试，Wasm 611 项、Wasm GC 557 项、JS 568 项、Native 600 项。`python scripts/check_m10.py` 核对 10 个家族的 20 份已见文件及 240 条回环试评记录。`moon info` 和 `moon fmt` 后核对 7 份接口正文，根包与 `a91052c` 一致。其余结果见[本地复验](VERIFICATION.md#m18-入口选择复验)和[定向复审](#2026-12-29utc--codex--m18-定向复审)。

**远端验收。** 按[月赛提交验收](../agent.md#月赛提交验收)核对相同提交的三平台与 Pages，四项成功后在 [#18](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/18) 登记交付 SHA、运行链接及四项验收，按完成关闭。

## 2026-12-29（UTC） · Codex · M18 定向复审

**外审结论。** 用户提供的 DeepSeek 报告建议提交，M18.1 至 M18.4 均通过，未列出 P0、P1 或 P2 缺陷。外审记录了 200 对策略、1,982 份报告、285,408 包次，其中已判 136,275 包次，未知 149,133 包次，未报告不一致。附件仅含报告，未附独立模型和三项临时测试。以上数字按外审记录引用，本轮没有复跑该批随机审计。

**唯一整理建议。** 核对[比较归纳](../internal/verify/comparison.mbt#L135-L149)和[写出复核](../internal/verify/comparison_snapshot.mbt#L94-L122)。完整追踪走 `Admitted`，写出走 `Recorded`。未支持的策略走 `Standalone` 时只有诊断，不会经过固定 `INPUT` 的完整轨迹检查。该检查为独立构造的白盒测试轨迹提供预期入口。在仓外副本中把该条件放宽为接受任意内置链后，[混入 FORWARD 轨迹的负例](../internal/verify/m12_comparison_wbtest.mbt#L412-L452)在第 452 行如预期失败。恢复后该文件 11 项通过。决定保留约束。将来如需扩展独立校验，应另传可信的预期入口。

**本轮验证。** 在当前工作区的仓外副本通过 Wasm 严格检查和 611 项测试，M18 专项在 Wasm 和 Wasm GC 各通过 12 项。`moon info` 和 `moon fmt` 后，7 份接口正文与工作区一致。本地及远端 `main` 仍为 `126fcbd`，本轮仅更新交接和日志，未改生产代码、提交、推送或修改议题。远端三平台和 Pages 待推送后按实际 SHA 验证。

## 2026-12-29（UTC） · Codex · M18 内置链入口选择与自审

**接手与范围。** 通过 Git 核对远端 `agent.md`、中文 README 和本地 `main`，均以 `126fcbdc0c501ceeee273eef8a10acb490670681` 为基线。回读 8 个开放议题和 [#18](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/18) 的四项验收。保留接手时路线图、交接和本日志的未提交内容。原有严格检查和 599 项 Wasm 测试通过。新增的[三链用例](../internal/verify/m18_isolation_wbtest.mbt)先复现仅改 `FORWARD` 导致默认 `INPUT` 为 `UNKNOWN`，再实现 M18.1 至 M18.4。

**改动。** [范围查询](m18.md)使用可选 `chain` 与 `outIface`。保留默认 `INPUT`，两侧共用入口和网卡。整表检查结构和支持范围，沿所选入口收集切点、构包、复核整格、归纳并核对写出快照。新增[IPv6 UDP 转发示例](../examples/compare/forward.json)，两份规则登记在 `dns-transports`。更新双语首页、用法、路线图和进程对照。根包、单表 `verify`、网页及发布版未改。

**自审。** 复现并修复[两个隔离问题](VERIFICATION.md#自审中的两个反例)。平面路径也可省去完全被遮蔽的切点，实际检查的每条规则仍计步。旧版无孤链的 4 格示例为 `UNKNOWN`，新版与带孤链的版本都在第 16 步证实 8090 的差异。静态调用关系决定是否需要当前入口的接口名，移除其他入口的最后一条调用不再误报。补齐拒绝入口替换测试的出接口构包，保留零预算和整表未支持负例。调整两处切点注入和 M11 全域终止注入，用原断言检出。另在仓外临时副本用独立脚本抽查 Wasm，种子 2026122918，180 对规则、两种分区，7,876 个已判包次未见动作、路径或预算冲突。这批抽查未纳入仓内测试，不代表生产准确率。

**验证。** [本地复验](VERIFICATION.md#m18-入口选择复验)通过四后端严格检查、调试和发布测试，Wasm 611 项、覆盖率 95.68%。Native 和 Wasm 的 102 份进程报告一致，原 89 份又与 M16.4.4 Native 对照一致。逐条运行文档中的转发比较和两次 `trace`，退出码为 4、0、0，分别在第 7 行放行和第 4 行默认丢弃。M11、M16.3 两组变异各检出 11 项。双模式归档、输出上限和 README 独立调用均通过。M10 已见清单检查使用 `git ls-files`，已在仓外 Git 副本中暂存两份新增规则并通过检查。

**交接。** 复跑 M18 专项 12 项，执行 `moon info` 和 `moon fmt`。7 份生成接口仅 `internal/verify` 的正文有变化，两个函数和三个结构增加入口及出接口，根包与 `a91052c` 一致。建议提交前定向复核网卡要求和有限预算下的切点变化。未提交、推送、修改议题、发版或验证远端三平台与 Pages。后续候选仍先评估 #24。

## 2026-12-29（UTC） · Codex · 将独立验证与算法优化写入路线图

**范围。** 在 [路线图](../ROADMAP.md#独立验证与算法优化)记录 M22–M26 五项研究提案、建议时机和首轮验收目标。用[两端口反例](../ROADMAP.md#贯穿测试与证据复核的两端口反例)说明独立逐包预期、有限预算的运行结果与覆盖完整性如何区分。同步交接，保留 M18 优先、随后评估 M16.5 的顺序。

**检查。** 接手时 `HEAD` 为 `126fcbd`，三份文档已有未提交改动。核对新增链接、锚点、表格及差异空白，确认原有内容保留。示例引用上一轮实测。本轮仅更新文档，未重跑算法测试、变更 GitHub 议题、提交或推送。

## 2026-12-29（UTC） · Codex · 数学工具调研复核

**范围。** 阅读仓外《Moon-Fwcheck AI 数学与工具调研》v2，对照 v1 的工具与建议章节及当前源码 `126fcbd`。接手时路线图、交接和本日志已有本地改动。核对了本机 `moon prove --help`，未运行形式证明，未独立核验数学论文或外部项目的构建。

**临时试验。** 在仓外副本的白盒测试中导入 `moonbitlang/core/quickcheck`，未安装额外模块。种子 7，随机生成 1,000 次非空端口集合，另穷举 80–87 的 255 个非空子集与 36 个闭区间，共 9,180 对。逐端口核对 [uniform_ports](../internal/verify/comparison_uniform.mbt#L54-L74) 的全含和不交结果。另一项试验故意只看代表包命中的放行规则是否覆盖整格，旧版先丢弃 TCP 81 再放行所有 TCP，新版直接放行所有 TCP。固定下界 80，将非负宽度截到 7，QuickCheck 经 31 次成功缩减得到宽度 1。两项试验在 Wasm、Wasm GC、JS、Native 均通过。另复跑 [M13.1 导出](m13.md#复现与导出)，共 40 组、8,548 包次。

**结果与边界。** 用 Native 和 Wasm 分别跑 `global` 和 `local`，其余三轴固定。查询 80–81，给 1 格为 `UNKNOWN`，2 格为 `DIFFERENT`。查询 81–82，1 格已证实差异且 82 仍未知。反例针对简化判据，当前实现正确区分三种情况。源端口数字 65535 可用，65536 和字符串 `"65535"` 均退出 2。本轮只补交接和日志，未改调研文档、生产代码、测试、议题或排期。下一项仍为 M18.1。

## 2026-12-29（UTC） · Codex · 整理范围比较议题与接手顺序

**清理过期优先级。** 本地及远端 `main` 为 `126fcbdc0c501ceeee273eef8a10acb490670681`。接手时交接、路线图与本日志已有未提交改动。核对 [M16.2 四项验收](VERIFICATION.md#m1624-交付复验)和 [Actions #94](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52435135921)，确认 `cba9cff` 的三平台和 Pages 成功，且已合入当前基线。勾选 [#23](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/23) 的四项，去掉「必做」和置顶，按完成关闭并保留历史。核对当前基线 [Actions #95](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52483036090) 后，将三链复现、预算与证据验收写入 [#18](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/18)。

**候选与分工。** 新建 [#24 取反切分](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/24)、[#25 追踪步骤无损去重](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/25) 和 [#26 范围变化演示](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/26)，统一标为「后续候选」。M18 后优先评估 #24。更新 #19 的前置条件、#21 的测量基线和 #20、#22 的适用边界。主仓保留 CLI 示例与复核职责，未改配套仓。

**核对与下一步。** 回读 GitHub 的 8 个开放议题与已关闭的 #23，核对正文、标签、勾选状态及置顶列表。逐一检查 31 处固定提交文件链接及锚点。从 #18、#24、#26 正文提取输入和命令参数，使用已核对摘要的 Native 与 Wasm 程序复跑，标准输出和退出码跨后端一致，符合[上一轮基线](#2026-12-29utc--codex--范围比较优化评估)。同步本地路线图与交接。下一项仍是唯一置顶的 #18，从 M18.1 开始。本轮未改算法、重跑全套测试、提交或推送。

## 2026-12-29（UTC） · Codex · 范围比较优化评估

**范围与基线。** 对照交接、首页、路线图和仓外《Moon-Fwcheck 思想集》两版 v1.1，评估下一步投入。本地与远端 `main` 均为 `126fcbd`，接手时路线图、交接与本日志已有未提交修改。核对 [CLI 源码与两端程序摘要](../benchmarks/m164/selection.md)，用已归档的 Native 与 Wasm 在临时目录复测，以下对应调用的标准输出与退出码一致。[三链样例](../ROADMAP.md#m181-三链样例)只改 `FORWARD`，省略入口时两种分区均为 `UNKNOWN`，诊断 `chain`、0 步。M18.1 仍先写入口隔离测试，轮换未选链的合法规则并核对所选链的预算消耗。

**取反回退。** 查询 TCP，源 `192.0.2.0/29`、目的 `198.51.100.0/29`、源端口 1000–1007、目的端口 2000–2007。两版 `filter/INPUT` 默认 DROP，第一条放行 `192.0.2.0/30:1001 → 198.51.100.1:2001`，第二条将 `192.0.2.6:1006 → 198.51.100.6:2006` 从 ACCEPT 改为 DROP。以独立整数条件枚举 4,096 个组合，逐格检查覆盖、已判动作和未知归属，并在两侧回放唯一差异。默认预算下 `local` 用 16 格、90 步找出差异。两版第一条同时改用 `! -s 192.0.2.4/30`，只在查询域内与原条件等效。[现有回退](../internal/verify/comparison_local.mbt#L212)使结果与全局相同，256 格、1,532 步，未知 1,015 个组合，含唯一差异。可先评估在查询域内保留排除方向，只为单段补集缩小候选，继续用原规则复核整格。

**展示与证据。** [M9 收窄例](m9.md#四个包都通过时还会漏掉什么)四包仍相同。另固定 TCP 42000 → `198.51.100.20:22` 比较整个 `192.0.2.0/24`，仅 `.10` 保留放行，另 255 个来源从第 8 行放行转为第 3 行默认丢弃。[M15 排除例](m15.md#m152-地址与端口排除)的总步数上限为 13 和 41 时首差均为格 3，新增放行、收回放行、未变、未知分别为 (2, 0, 6, 24) 和 (6, 2, 24, 0)。适合作为 Playgrounds 直接读取范围报告的候选验收。

**体积试验。** 本地 250 份归档按原文字节摘要去重得 115 份。用 Python 将左右侧各自重复的完整步骤按首次出现编号，保留每条路径的有序引用。展开后 115 份逐字节还原，72 份变小、43 份变大。`scanf` 局部报告从 5,837,889 降到 460,397 字节。另测[四轴长路径](../benchmarks/m164/check_output.py)，恰好 16 MiB 的局部报告离线编码后为 3,036,351 字节。原 CLI 文件名加一字节仍退出 2、无输出。只测体积，未测新编码耗时、内存或在 CLI 中实现。

**检查与交接。** 在独立副本通过四后端严格检查、默认 599 项测试、`moon info` 和 `moon fmt`。7 份接口中 5 份只变化生成器首行。本轮仅增补两处交接记录，未调整路线图、开发功能、提交、推送或发版。

## 2026-12-29（UTC） · Codex · M18 入口选择交接

**状态。** 我核对了本地 `HEAD` 与远端 `main`，均为 `126fcbdc0c501ceeee273eef8a10acb490670681`。[Actions #95](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52483036090) 对该提交的 Windows、macOS、Linux 检查和 Pages 部署全部通过。[#18](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/18) 仍开放，四项待验收。我将[开发交接](../agent.md#下一步建议)的首项改为 M18.1，并在[路线图](../ROADMAP.md#m18-内置链入口选择)写明入口隔离的输入、预期和后续检查。

**基线实测。** 我核对了 [M16.4.4 源码摘要](../benchmarks/m164/selection.md)和 [Native 全局版摘要](../benchmarks/m164/selection-native.json)，在临时目录用 `_build/m1644-final/A.exe` 复测[三链样例](../ROADMAP.md#m181-三链样例)。轮换改动链与查询入口，逐侧追踪 8079、8080、8081，共 3 × 3 × 3 × 2 = 54 次。入口、停止链、动作、行号及步数均符合手算。仅改动入口的 8080 有差异，1 步停在第 5、6 或 7 行。相邻端口均用 2 步停在第 2、3 或 4 行的默认策略。

**当前限制与下一步。** 对三个变体各跑 `global` 和 `local`，现有 `compare-range` 省略入口时 6 次均为 `UNKNOWN`，退出码 3，诊断 `chain`，`stepsUsed` 为 0。我从路线图提取规则与查询复跑，核对了九组预期及新增的文档链接。下一位先把手算预期写成 MoonBit 测试，再改查询和准入。本轮只更新三份文档，未实现 M18，未重跑全套构建与测试，未提交、推送或发版。

## 2026-12-29（UTC） · Codex · M16.3 至 M16.4.4 推送验收

**范围。** 维护者授权将本地成果推送至 `main`，暂不发布新版。提交前核实本地与远端均为 `cba9cff2627e13d58097dee53aedb1b74997a4c2`。本次收录范围证据复核、可选局部网格、基准与复验、Linux 检查和文档。默认网格、包版本、发布标签及附件保持不变。按原 Git 文件字节口径，较 M16.2 增加 MoonBit 81,694 字节、Python 98,575 字节。MoonBit 占 1,374,746 / 2,143,600（64.13%）。新增 Python 主要用于独立对照和进程测量。

**提交前检查。** 在 Windows 复跑四后端严格检查、默认 Wasm 599 项和分区基准 Python 17 项，全部通过。执行 `moon info`、`moon fmt`，逐项核对 7 份接口并还原 5 个文件的生成器首行。仅内部 `verify` 新增 `compare_local_bytes`。已核对双语首页、文档链接、两端选型归档和源码摘要，暂存差异通过空白检查。更完整的[算法复验](VERIFICATION.md#m1644-分区选择复验)见上一轮记录。推送后按实际 SHA 核对 Windows、macOS、Linux 及 Pages，运行链接与结果随交付回复提供。下一项为 M18。

## 2026-12-29（UTC） · Codex · M16.4.4 算法选择与密集分区优化

**决策。** 接手时 `main` 为 `cba9cff2627e13d58097dee53aedb1b74997a4c2`，已有 M16.3 至 M16.4.3 的工作区改动。按维护者要求在本地实测选型。将白盒原型移入 [MoonBit 分区实现](../internal/verify/comparison_local.mbt)，在 `compare-range` 提供 `--partition local` 和 `--partition global`。原命令默认全局。内部新增 `ComparisonQuery::compare_local_bytes`，保持根包、旧调用、单表 `verify`、报告字段和三种预算不变。[隔离脚本](../benchmarks/m164/stage.py)只替换副本的默认选项。

**优化。** 在每个上层前缀内分别扫描递增的源地址、目的地址与源端口，保留可能相交的切点。固定目的端口跳过源端口筛选。首版将多端口逐段建索引，复现查询外端口提前耗尽上限，`port-holes` 已判覆盖从原型的 65,749 包降到 11 包。改为每个条件索引一次并复查原集合，恢复与原型相同的报告。新增正向 IPv6 跨 `/64` 及最高端点、离散端口空隙、额度回退、损坏证据和显式选择测试。

**结果。** [15 组同机对照](../benchmarks/m164/selection.md)在 Windows Native、Wasm 各预热 2 轮并计时 7 轮。局部较全局增加 12 组覆盖，较原型增加 4 组，其他持平。`scanf` 本版在 768 步时已判 13,824 包，全局 1,024 包。默认预算局部判 143,535 包，仍有 118,609 包未知。Native 耗时为 207.87 毫秒，全局为 31.09 毫秒。分区单独计时比原型快，扩大覆盖后仍要承担追踪和写出成本。长轨迹局部报告在恰好 16 MiB 时成功，文件名增加一字节后退出 2，全局仍能交付差异，故保留显式选择。

**复验与交接。** [四后端调试与发布、覆盖率 6,667/6,972、17 项 Python 单测及本机 WSL Wasm](VERIFICATION.md#m1644-分区选择复验)通过。复验两种网格各 24 份历史摘要，仓内 146 对，第二份外审模型 620 对随机与 125 对定向输入，另查 16 份错误或未支持输入和 130 次单侧回放。外审工作副本仅更新密集样本的手算预期，原件未改。本机 `_build/m1644-final/` 保存本轮证据。两种模式各通过 M12、M16.3 和 11 项 M16.3 定向变异。默认路径另通过 M8b 的 28 份报告及 M11 的 11 项变异。同步两份首页、路线图、说明、交接及 Linux 检查步骤。未触碰留出集或真实防火墙，未提交、推送、发布或运行远端 CI 与 Pages。尚未验证 macOS。下一项 M18 入口隔离未启动。

## 2026-12-29（UTC） · Codex · M16.4.3 第二份外审复核

**版本与口径。** 新外审采用独立的 Python 参考模型。其 A、B 的 Wasm 摘要与上轮冻结的 A、B2 一致。原随机脚本按样例号共用目录，异常只计数并打印。复制模型、生成器和校验器到本机 `_build/m1643-review2/`，分种子和版本保存输入及结果。直接逐组调用，异常或退回未知即失败。以下复验与前一次 MoonBit 外审、仓内对照分别统计。

**随机查询。** 每种子 120 对策略，经预算变化和左右交换产生 310 对查询。`0x1643AB` 有 46 对格数减少，6 对新增已判 216 包次，其中 120 个差异。`0x4d313331` 有 82 对格数减少，4 对新增已判 386 包次，其中 258 个差异。按 620 对查询逐点重算 158,720 包次，含未分配尾块。共同已判 95,048 包次，双侧路径符合逐包预期。新增 602 个已判包次，退回未知 0，两版共同未知 63,070 包次，含真实差异 18,068 包次。没有整份报告改变裁决。每端各 1,240 份报告，Windows Native 与 Wasm 输出和退出码一致。

**定向核对。** 另跑 24 对基准、66 对预算及 35 对专项，两个后端对应报告一致。外审的归档表只比较 7 个摘要字段，本轮另核对 48 份基准 stdout 摘要，Wasm 回放 130 次。两版均抽查跨 `/64` 的六个端点。16 组无效或未支持输入的退出码及诊断相符，stderr 比较统一换行。`scanf` 样例共 262,144 个包，两版均有 256 个完整格和 3 个尾块，均为 UNKNOWN。A 判完 1,024 包，用 768 步，输出 302,880 字节。B 前 126 格保留完整源端口范围，随后回退到全局内轴，共判完 65,175 包，用 49,026 步，输出 5,764,424 字节。步数包含扩大覆盖后访问的后续规则，不能直接当作耗时倍率。

**采用限制。** 核对外审的两份替换实验源码和日志，基于新增 M16.4.3 测试前的 218 项。切换 `compare_bytes` 的 13 项失败均包含在切换 `trace_regions` 的 24 项内。[M12 测试](../internal/verify/m12_coverage_wbtest.mbt#L46)按 16 格索引仅 5 格的结果，夹具越界。[M16.3 测试](../internal/verify/m163_uniform_wbtest.mbt#L22)在首差格号断言处提前失败，未执行后续合并反例。保留旧断言并另验候选损坏检测。未重做全库替换、变异或内存测量，不合并外审与仓内峰值。汇总在本机 `_build/m1643-review2/review.json`。本轮只更新交接和日志，未改算法、提交、推送或启动 M16.4.4。

## 2026-12-29（UTC） · Codex · M16.4.3 独立差分与预算回归

**来源与范围。** 接手时 `main` 为 `cba9cff2627e13d58097dee53aedb1b74997a4c2`，已有 M16.3、M16.4.1–2 和外审版本核对的本地改动。记录 372 份工作文件的摘要，初始严格检查和默认 591 项测试通过。从冻结源码重建 A，用本地 [stage.py](../benchmarks/m164/stage.py) 重建 B2，两份源码和 Wasm 摘要分别匹配归档。外审原件保持不变，在副本中按摘要绑定版本、分开保存证据、将统计提示改为失败断言。三个刻意改坏的门槛均触发指定错误。

**外审结果。** [独立模型 C](../benchmarks/m164/differential.md#外审模型-c) 每版复验 182 组。172 份受支持小域各 147,190 包次。候选新增 57,865 个已判包次，含 7 个差异包次，未见退回未知或共同已判动作、路径冲突。57,859 个新增包次来自同一四轴样例的变体。两版仍有 4,027 个真实差异包次未证实。两份 IPv6 大域按边界复核，另查 8 份诊断。两版 Native 对照 Wasm 共 364 次，stdout 和退出码一致，10 份 stderr 差别限于换行。602 次单侧 Wasm 回放一致。本机复验包 `M16.4.3-local.zip` 的 SHA-256 为 `6c22c9c6c0e227bcfc7749a08de361f603b70ebfe8821030a3e4e9f422acd7f0`，解压后重跑得到逐字节相同的汇总。

**仓内回归。** 新增 [MoonBit 的 48 包用户链样例](../internal/verify/m164_differential_wbtest.mbt)和[双版本对照](../benchmarks/m164/differential.py)。首次只校验默认预算的候选覆盖，临界 96 步和 17 格的全局报告也能通过。补上四轴各预算的手算格数、费用、覆盖与首差后，7 份错用网格和 4 份证据改写均被拒绝。每端 146 组共 106,496 包次，新增已判 38,435 个，含差异 43 个。全局构建与冻结 A 的 Wasm 不同，另用当前工作区重建两端入口，146 组 Wasm 对照与冻结结果一致。

**验收与后续。** [本地自检](VERIFICATION.md#m1643-独立差分复验)包含四后端严格检查、调试与发布，仓外覆盖率 6,520/6,819 和 14 项 Python 单测。同步两份首页、路线图、复验文档和交接。未修改生产代码、默认算法、预算或公开接口，未做一般性能评估、真实内核或留出集验证。未提交、推送或运行远端 CI 与 Pages。M16.4.4 另查报告兼容和采用成本，M18 尚未启动。

## 2026-12-29（UTC） · Codex · M16.4.3 并行审查版本核对

**身份。** 维护者提供了 DeepSeek 在 M16.4.1 期间启动的并行审查报告。其 A 为 [M16.3 基准](../benchmarks/m164/reference.json)。早期 B 和当前版本有五个生产文件不同，报告最终指定的 B2 与当前 [stage.py](../benchmarks/m164/stage.py) 生成的 63 份构建输入按 LF 核对一致。B2 的 Wasm SHA-256 为 `e0eaa547531b31b6ade407355e31b3af097eae6512f5f9ee328185c7287fffdd`，匹配[本机候选归档](../benchmarks/m164/local.json)。报告关于交接文档滞后的描述早于 M16.4.2 收尾。

**重放。** 原审查按样例名共用输出目录。182 组有留存输出，另三组只留输入。分别运行 A Wasm、B2 Wasm 和 B2 Native，在仓外按版本保存。原输出有 56 组只匹配 A、30 组只匹配 B2、96 组两版均匹配。B2 两端退出码和 stdout 一致，五份错误的 stderr 仅 Windows 换行不同。逐格检查原 7,629 个完整格均由单个 B2 完整格覆盖，除代表包外双侧路径一致，含 2,064 个差异格。29 组增加已判包，未见退回未知。16 组关联规则正序全预算统计复现 1,276 → 685 格、10,257 → 5,380 步。

**校正与范围。** `corr-8` 和 `corr-13` 的 17、7 是 B2 全预算首差格号，两种顺序下的有限预算均为 UNKNOWN 且无首差。扫描样例每侧 600 行、597 条规则。仓外临时插桩确认剩余 254 次、下一轮需 1,186 次时触发回退，去掉记录行后输出与留存结果一致。外审检查器按路径名识别 B，部分 B 专项计数通过 `expect_stat` 仅打印。此次核实了检查器摘要与源码，重放的是 CLI，未重新运行独立模型 C。后续复审需分开保存两版证据并让 B 专项门槛真正断言。未修改算法、提交或推送。

## 2026-12-29（UTC） · Codex · M16.4.2 局部切分原型

**范围。** 接手时本地 `main` 和远端均为 `cba9cff2627e13d58097dee53aedb1b74997a4c2`，另有未提交的 M16.3 和 M16.4.1。仓外保存了 363 个工作文件。开工前严格检查和 583 项默认测试通过。原始的 `reference.json` 和 `partition.txt` 保持不变。

**实现与取舍。** 两轴预期先在全局网格复现 25 格与目标 9 格的差距。抽出共用的前缀遍历、追踪和报告归纳，增加 [MoonBit 候选入口（现已迁移）](../internal/verify/comparison_local.mbt)。仅对外轴仍有交集的条件切分内层。实际参与切分的外轴取反规则触发整对回退。初版按 256 个条件一次性回退，新增一条重复规则就可能使覆盖骤降。改为累计筛选 65,536 次，放不下下一轮时沿用全局内轴并保留已发出的前缀。直接切换全库时 13 项测试仍要求原网格的格号、步数或有限预算结论。最终只在[实验 CLI 副本](../benchmarks/m164/stage.py)切换调用，保留原库与全部旧测试。M12 分别检验全 IPv4 域的 121/122 步和 13/14 步门槛。

**实测。** [24 组原型结果](../benchmarks/m164/local.md)在 Native 和 Wasm 各预热 2 轮、采 7 轮，336 次计时。四轴样例从 1,042 个包提高到 4,096 个包，17 格、96 步。原第二个差异在未分配的格号 468，候选在格号 12 确认。交替端口 257 包仍留最后 1 包未知。Wasm 核对原 3,534 个已判格均保留完整双侧路径，12 组增加已判包。IPv6 的 128 条规则样例仍有 83.98% 未知，两端进程耗时中位数均略增。

**自检与后续。** [主仓严格检查、调试和发布](VERIFICATION.md#m1642-局部切分复验)各通过 Wasm 591、Wasm GC 538、JS 549、Native 580 项，仓外覆盖率 6,520/6,819。隔离构建未复制网页包，默认 Wasm 580 项通过。两种 CLI 都做了 Native/Wasm 范围报告、固定种子逐包核对和 11 项 M16.3 故障注入，默认路径另验证 M11 变异和 M8b。更新两份首页、路线图、复验说明、交接和 Linux 工作流。尚未进行 M16.4.3 外部独立差分、M16.4.4 采用评估或 M18 开发。未提交、推送或触发远端 CI 与 Pages。

## 2026-12-29（UTC） · Codex · M16.4.1 分区基准与覆盖成本

**范围。** 接手时 `main` 为 `cba9cff2627e13d58097dee53aedb1b74997a4c2`，工作区已有未提交的 M16.3。先将该 SHA 与 M16.3 补丁在仓外重建，354 份源码与资料按 LF 核对一致。初始严格检查与默认 581 项测试通过。按维护者要求完成 M16.4.1，并在仓外提供 M16.4.3 独立差分审查提示词。未开发候选算法，未改变生产逻辑、预算或命令行输出。

**实现与发现。** 新增 [MoonBit 分区回归与微基准](../internal/verify/m164_partition_wbtest.mbt)及 [24 组进程对照](../benchmarks/m164/README.md)。从单轴到四轴，理论格数依次为 5、25、125、625，四轴时默认只分配 256 格。余下 4 个矩形覆盖 3,054/4,096 个包。单改第一条或第二条规则动作均消耗 1,532 步，前者在格号 156 证实差异，后者唯一差异在未分配的格号 468。保留 255–257 个端口逐一交替的必要切点对照。报告分别记录未知包数、未知原因、整批裁决以及耗时与内存，避免把矩形个数当成包数。

**自检。** Windows 11、MoonBit RC3。Native、Wasm 发布版各预热 2 轮、采样 7 轮，336 次计时，逐次核对退出码和输出摘要。另跑一次双后端 `--check` 并核对 M12 的 89 对历史报告。两项分区计时每端各 7 轮。严格检查、调试与发布四后端各通过 Wasm 583、Wasm GC 530、JS 541、Native 572 项，仓外覆盖率 6,508/6,807（95.61%）。7 项 Python 测试通过。同步中英文 README、路线图、[验证总览](VERIFICATION.md#m1641-分区基准复验)、交接和 Linux 工作流的离线归档校验。

**边界与后续。** 主测量来自本机，峰值为整个 CLI 进程的工作集，未锁定系统负载。Linux 辅助进程的内存口径只做单元复测，未在 macOS 测量。样本有意覆盖预算耗尽，未进行内核或外部留出集评估。M16.4.2–4 和 M18 分开安排。本轮未提交、推送或运行远端 CI 与 Pages。

## 2026-12-29（UTC） · Codex · M16.3 范围证据加固与自检

**基线与范围。** 从 `cba9cff2627e13d58097dee53aedb1b74997a4c2` 的干净工作区接手，默认测试 561 项通过。[Actions #94](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52435135921) 只覆盖这份 M16.2 基线。按维护者同意的外审复核建议，先处理漏切传播、入口、中断与写出证据，再补[独立差分、预算和性能检查](m16-evidence.md)。本轮保留原命令、JSON、语法和预算语义，未接入 M18。

**反例与修正。** 先复现包内扩大格子、替换声明或中断证据、改写结论和总步数的错误。第一次实现复用了分区器的区间交叠和网卡匹配。临时改坏一个端口端点判断，两侧检查一起漏掉 TCP 23，错误地把 22–23 判为等价。改为按[执行路径直接检查闭区间与网卡](../internal/verify/comparison_uniform.mbt)，同一注入现退出 2 且无裁决输出。未在原版正常 CLI 输入中复现这一误报。准入阶段绑定声明和默认策略。归纳时按已扣步数复核中断侧与下一指令。写出前核对[格子快照](../internal/verify/comparison_snapshot.mbt)并重算首差与步数。另修正零名额仍能接纳多个未知块的内部检查，补测不支持与分区耗尽的原因互换。

**验收。** [本地复验](VERIFICATION.md#m163-范围证据复验)在 Windows RC3 完成。严格检查和 20 项新增专项通过，调试与发布各通过 Wasm 581、Wasm GC 528、JS 539、Native 570 项。仓外覆盖率 6,508/6,807（95.61%）。Native 与 Wasm 发布版各核对 192 份独立差分报告及 6,000 条规则的两种零预算。89 份历史报告在两后端之间、基线与当前 Wasm 之间均逐字节一致，退出码相同，每端回放 168 条单侧追踪。Python 校验器也检查外轴区间、尾块数量和左右来源。M8a/M8b/M8c 进程对照、M10 离线重算、独立源码调用通过。M8b、M8c、M11、M16.3 分别检出 14、18、11、11 项定向变异。CI 增加 Linux 差分和变异检查。同步中英文首页、架构、路线图、验证记录与交接。

**限制与后续。** [三组 Wasm 进程耗时](VERIFICATION.md#本机耗时对照)的中位数较基线增加 1.03%–2.63%，包含进程启动、加载和输出，未隔离系统负载。预检、切点排序和写出成本不受追踪步数直接限制。两份相同策略也可能因 625 格超过默认上限而返回未知。测试依赖受支持的规则模型，未使用外部留出集或复跑真实内核。工作区未提交、未推送，未运行新版本的远端 CI 和 Pages。下一项仍为 [M18 入口隔离](../agent.md#下一步建议)。

## 2026-12-29（UTC） · Codex · M16.2.4 提交前复核与 IPv6 示例

**范围。** 从 `27edac679e15ec3efa173cdd1f92e8969bfaf2ab` 上的 M16.2.1–3 工作区接手，严格检查和原有 556 项默认测试通过。按维护者要求核查早期条件、分区连续性和错误传播，四步合并为一次提交。沿用 [旧版 SSH 规则](../examples/dual-stack.v6)，[新版](../examples/compare/ssh-limited.v6)仅收紧 SSH 的源网段。实跑[比较与两次回放](m16-ipv6.md#回放-ipv6-ssh-变化)，6 格 26 步，格号 3 的动作从第 6 行放行改为第 3 行默认丢弃。另核对共享预算 15/16 步的分界。同步中英文 README、已见清单、路线图和交接。

**问题和修正。** [5 项白盒反例](../internal/verify/m162_evidence_wbtest.mbt)在加固前均失败。包内替换右侧空链证据时，两个相反默认动作的步骤完全相同，原平面校验会误判等价。现共用有序单包求值与逐步复核，快照保留各侧裁决和停止位置，并检查原侧别、网卡、四轴子范围和三项预算。未发现正常 CLI 输入能直接替换内部证据。早期拦截截短路径后，M11 旧断言未执行，改为精确检查报错位置、内容和预算值，保留原步数断言。

**验收。** 见 [#23 四项复验](VERIFICATION.md#m1624-交付复验)。Windows RC3 全目标严格检查通过，调试与发布各通过 Wasm 561、Wasm GC 508、JS 519、Native 550 项。仓外覆盖率 6,404/6,703（95.54%）。Native 与 Wasm 的 89 对范围报告及退出码一致，每端回放 80 条首差追踪。加固后另与 `v0.3.5` Wasm 复测 71 份 IPv4 报告。M8a、M8b、M8c 跨后端对照，M8b 和 M11 判定器与 14、11 项变异、独立源码调用均通过。M10 核对 10 个家族、18 份开发文件及 240 条历史裁决和终止行。

**边界和后续。** 离线测试未使用外部留出集，未运行内核试验或大规模吞吐基准。极大规则的单侧回放可能因附带诊断超出报告限制，已补充[说明](m12.md#回放报告中的差异包)。下一项为 [M18 入口隔离](../agent.md#下一步建议)。最终提交与 Actions 随交付回复提供，未发版或关单。

## 2026-12-29（UTC） · Codex · M16.2.3 IPv6 独立复核

**接手。** 保留 M16.2.1、M16.2.2 未提交改动。全目标严格检查和原有 554 项默认测试通过。根据 [#23](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/23) 和[路线图](../ROADMAP.md#下一步建议)，本轮补测试和复验记录，未改比较算法或接口。

**逐包与进程检查。** [新增两项 MoonBit 测试](../internal/verify/m162_grid_wbtest.mbt)，用两个低 64 位完全相同的 `/126`、两种协议和两张入站网卡核对 1,024 个包。手写预期覆盖平面规则和带地址、端口排除的 `Goto` 子链。两种顺序共 516 次比较，逐包检查每份报告的分区归属。UDP 从 `eth1` 进入时第 591 步才确认格号 85 的差异。扩展 [M12 进程检查](../scripts/check_m12.py)，用整数检查 IPv6 端点与完整覆盖，用原地址族回放两侧首差。同步中英文 README、[IPv6 说明](m16-ipv6.md#m1623-独立复核)、路线图和 [agent.md](../agent.md)。

**复验。** Windows RC3 调试与发布各通过 Wasm 556、Wasm GC 503、JS 514、Native 545 项。仓外 Wasm 覆盖率 6,365/6,663（95.53%）。WSL2 RC2 通过 Wasm 严格检查、调试与发布各 556 项及发布版 M12 检查。Native 与 Wasm 的 88 对范围报告及退出码一致，每端回放 78 条单侧追踪。另与 `v0.3.5` Wasm 逐字节对照 71 份 IPv4 报告。仓外定向注入调试与发布各检出 10/10。M8a、M8b 双后端对照、独立源码调用、M11 判定器与 11 项变异均通过。见[核对方法与结果](VERIFICATION.md#m1623-ipv6-独立复核)。

**交接。** 本地与远端 `main` 基线均为 `27edac679e15ec3efa173cdd1f92e8969bfaf2ab`。未提交、推送、关单或发布，未运行内核试验或使用仓外留出集。下一步为 M16.2.4，补充可回放的 IPv6 示例、双语说明并逐项验收 #23。

## 2026-12-29（UTC） · Codex · M16.2.2 双版 IPv6 接入

**接手与范围。** 保留 M16.2.1 未提交改动。全目标严格检查与默认 545 项测试通过后，接通 `compare-range --family ipv6`。默认 IPv4。查询在打开两侧规则前校验地址族，预检、平面与用户链求值、分区、证据复核和 JSON 报告共用该选择。无地址条件、无可用预算及未支持的输入也保留地址族。同步两份 README、[命令说明](m12.md)、[架构](ARCHITECTURE.md)、[路线图](../ROADMAP.md)与 [agent.md](../agent.md)。

**问题与修正。** 初次集成要求归纳域与预检域完全相同，M14 现有回归指出这会误拒已准入域内的端口子范围。改为检查两份策略与所核对范围的地址族，保留逐格覆盖和代表包复核。新增映射地址测试最初误用了区域的字段名，按实际追踪格式改为 `sourceIp` 和 `destinationIp`。另用步骤相同的空链默认裁决检验错误代表包会被拒绝。

**验收。** 新增 [9 项功能测试](VERIFICATION.md#m1622-ipv6-双版接入复验)，[三组手算结果](m16-ipv6.md#单表基线与双版结果)均已复现。Windows RC3 全目标严格检查通过，调试与发布各通过 Wasm 554、Wasm GC 501、JS 512、Native 543 项。仓外 Wasm 覆盖率 6,365/6,663（95.53%）。M8a、M8b、M12 双后端对照、独立源码调用、M11 判定器与 11 项变异通过。临时目录另核对 13 对 IPv6 报告和退出码，Native 与 Wasm 每端回放 14 条单侧追踪。执行 `moon info`、`moon fmt`，仅 `internal/verify` 的三个入口及 `ComparisonQuery` 增加地址族，根接口不变。

**交接。** 本地与远端 `main` 仍为 `27edac679e15ec3efa173cdd1f92e8969bfaf2ab`，未提交、推送、关单或发布。下一步为 M16.2.3 独立逐包复核及进程回归。未改工作台、配套仓或历史附件，未执行内核试验或使用独立留出集。

## 2026-12-29（UTC） · Codex · M16.2.1 IPv6 分区覆盖校验

**范围。** 本地与远端 `main` 起点均为 `v0.3.5` 的 `27edac679e15ec3efa173cdd1f92e8969bfaf2ab`，严格检查与 541 项默认测试通过。按维护者要求分步完成，本轮仅做 [M16.2.1](m16-ipv6.md#m1621-覆盖校验)。已撤回起步时的命令行和进程检查扩展。Wasm 发布版实测 `compare-range` 对 IPv6 查询或 `--family ipv6` 仍退出 2。

**实现与反例。** 最初两项 IPv6 覆盖测试在原实现上均失败。[比较器](../internal/verify/comparison.mbt)现按各轴的原生类型验证相邻闭区间，与[分区器](../internal/verify/partition.mbt)共用跨 64 位进位。最终[四项测试](../internal/verify/m162_coverage_wbtest.mbt)覆盖源、目的各漏掉整个 `/64`、最大地址、混用地址族、越界回绕及合并后缀。手写端点与分区器独立。最大地址仍未知时，即使其余部分的默认动作一致，也不会判等价。

**复验。** Windows RC3 全目标严格检查通过，调试与发布各通过 Wasm 545、Wasm GC 493、JS 504、Native 534 项。仓外 Wasm 覆盖率 6,310/6,613（95.42%）。M8b 和 M12 的 Native 与 Wasm 对照、M8b 和 M11 的判定器单测及 14、11 项变异均通过。仓外另做[九项定向注入](VERIFICATION.md#m1621-ipv6-覆盖校验复验)，Wasm 调试及发布各检出 9/9，注入前与还原后各通过 4 项。执行 `moon info`、`moon fmt`，七份接口正文无变化，保留仓库原有生成器首行。

**交接。** 已同步[路线图](../ROADMAP.md#下一步建议)、[覆盖说明](m12.md#如何检查覆盖)与 [agent.md](../agent.md)。未提交、推送、关单或发布。下一步为 M16.2.2，统一查询、两份规则解析、代表包及回放的地址族。三组 IPv6 双版手算例尚待端到端复验。

## 2026-12-28（UTC） · Codex · v0.3.5 预发布回滚点

**范围。** 按维护者确认的版本号，将 M15.1 固定入站网卡、M15.2 地址与端口排除、M16.1 UDP 范围比较和议题安排纳入同一回滚点。同步模块清单、版本函数、测试、两份 README、[路线图](../ROADMAP.md)和[恢复方式](../agent.md#历史版本与恢复点)。仅在 GitHub 标为预发布，保留正式版和 Mooncakes 0.3.0。IPv6 范围比较与三入口链选择仍待实现。

**提交前检查。** Windows RC3 全目标严格检查、Wasm 调试和发布各 541 项、发布版 M12 进程检查、独立源码调用、发布溯源拒绝用例均通过。CLI 版本横幅为 `moon-fwcheck 0.3.5`，根包接口与 `a91052c` 一致。最终提交、三平台与 Pages 运行和附件核验结果随[GitHub 预发布记录](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.5)交付。

## 2026-12-28（UTC） · Codex · 建立六条开发议题并置顶赛前必做项

**安排。** 按维护者的优先级检查 GitHub，原有 17 条 Issue 均已关闭。新增并置顶 [M16.2 IPv6 范围比较 #23](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/23) 与 [M18 内置入口链选择 #18](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/18)，均标记为“必做”。[M19 显式连接状态 #19](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/19) 标记为“轻量可选”。[M17 消息类型与代码 #22](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/22)、[M20 NAT 范围验证 #20](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/20) 和 [M21 性能 #21](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/21) 标记为“赛后维护”。

**核对。** 逐条检查标题、正文、标签和引用文件，回读 GitHub 确认六条开放且仅两条必做置顶。同步[路线图](../ROADMAP.md#赛前与赛后安排)和[交接](../agent.md#接手状态)。本次仅建单和更新文档，六项验收均待执行。保留本地 M15.1 至 M16.1 改动，未提交或推送。下一步先验证 M16.2 的 128 位区间覆盖，再推进 M18。

## 2026-12-28（UTC） · Codex · M16.1 UDP 范围比较与 IPv6 评估

**开发。** 接手未提交的 M15 工作区，全目标严格检查和默认 535 项测试通过。按维护者要求让 `compare-range` 每次比较一个 IPv4 TCP 或 UDP 范围。沿用 `Protocol::parse`，JSON 要求显式字符串，内部旧调用默认 TCP。两侧预检可以接受混合协议的规则。实际执行到的另一协议规则仍然计步，不贡献切点。平面规则和用户链共用查询协议，代表包、证据复核、报告和回放保持一致。未建模条件、协议取反和不支持的动作保留整域未知。

**示例与测试。** [DNS 示例](m16.md)中仅 UDP 53 的来源扩大，`192.0.2.2` 和 `192.0.2.3` 新增放行，TCP 查询仍等价。执行两次范围比较和两次原包回放，另验 26/27 步分界。新增[六项 MoonBit 回归](VERIFICATION.md#m161-udp-范围比较复验)，四轴网格逐包做 1,920 次单侧核对，用户链另做 160 次单侧求值与 174 次双侧比较。两份 DNS 规则归入 `dns-transports`，已见清单现有 10 个开发家族、17 份文件。

**复验。** Windows RC3 全目标严格检查通过，调试与发布各通过 Wasm 541、Wasm GC 489、JS 500、Native 530 项。Wasm 仓外覆盖率 6,298/6,602（95.40%）。WSL2 RC2 的 Wasm 严格检查、调试和发布各 541 项及发布版 M12 进程检查通过。Native 与 Wasm 的 71 对范围报告及退出码一致，每端回放 64 条单侧证据。另将 M14 与当前 Wasm 发布版的 41 对历史报告逐字节对照。M8a、M8b、M8c、源码调用方、M8b 和 M11 判定器及 14、11 项变异通过。仓外另注入 11 项协议相关错误，Wasm 调试和发布各检出 11/11，前后对照通过。

**IPv6 评估。** [评估记录](m16-ipv6.md)区分单表实测与双版手算预期。两组各 6 项既有 Wasm 测试通过，M14 单表三份离线范围报告的 10 个代表包可逐条回放。当前 `compare-range` 对 IPv6 查询仍退出 2。下一步建议先验跨 `/64` 进位、最大地址、覆盖缺口与合并后缀，再接通两侧策略解析和回放的地址族。

**交接。** 已同步中英文首页、[路线图](../ROADMAP.md#下一步建议)与 [agent.md](../agent.md)。`moon info`、`moon fmt` 后还原五处生成器首行。内部 `verify` 两个入口和三个结构增加协议，根接口与 `a91052c` 一致。最初临时副本混入生成器首行和 Windows 行尾差异，统一为当前检出的 Git 换行设置后，完整历史副本通过七份接口、格式、M10 登记、240 条历史裁决及终止行和 M12 双后端检查。按原 Git 文件字节口径，较 M15.2 新增 MoonBit 17,088 字节，现为 1,247,426 / 1,908,369（65.37%）。未运行真实内核试验，未接触外部留出集，未改网页或配套仓。未提交、推送或发布。远端 `main` 为 `dab07f122c6300f21980fc70dc8b86546da772f5`，[Actions #92](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52316049975) 仅覆盖 M14。

## 2026-12-28（UTC） · Codex · M15.2 地址与端口排除

**接手与实现。** 按维护者要求在未提交的 M15.1 工作区上继续。基线全目标严格检查和 526 项默认测试通过。先用手写的 135 格核对单表切分和 1,152 个包，确认双版比较仍被旧预检拒绝。现已允许源、目的地址和端口分别取反，包括 `multiport` 列表。带排除条件的一侧即使没有用户链，也保留原始规则并复用 M8b 分区器。路径复核使用 `Rule::matches_v4`，避免把被排除的集合当成命中范围。协议和网卡取反仍整域未知，输入错误优先。查询、报告字段和预算未变。

**例子与复核。** [排除示例](m15.md#m152-地址与端口排除)用 12 格、41 步检查 32 个包。TCP 22 对两个来源改为丢弃，TCP 24 对另六个来源改为放行。直接执行文档命令并回放格号 3、5 的两侧证据。已同步双语首页、路线图、架构与[交接](../agent.md)。新规则归入 `admin-ssh` 已见家族。在带完整历史的仓外临时副本检查了 15 份开发文件、9 个家族、240 个历史裁决及终止行、格式和七份生成接口。

**验证。** [9 项新增测试](VERIFICATION.md#m152-排除条件复验)覆盖端点、补集、网卡、调用返回与预算。仓外故意把排除的源网段传入子链时，原用例未能检出。加强子链条件后，Wasm 调试和发布版各检出 8/8 项注入，前后对照均通过。Windows RC3 全目标严格检查通过，调试和发布各通过 Wasm 535、Wasm GC 483、JS 494、Native 524 项。仓外 Wasm 覆盖率 6,289/6,594（95.37%）。WSL2 RC2 通过 Wasm 严格检查、调试和发布各 535 项及 M12 发布版进程检查。Windows 通过源码调用方、M8a、M8b、M8c 与 M12 的 Native/Wasm 对照、M8b 和 M11 判定器单测及 14、11 项变异。范围比较新增 11 份报告，合计 59 份 JSON 及退出码一致，每端回放 52 条首差单侧证据。

**交接。** `moon info`、`moon fmt` 后已核对并还原五处生成器首行。M15.2 未增加接口变动，保留 M15.1 的 `internal/verify` 变动，根接口与 `a91052c` 一致。按原 Git 文件字节口径，M15.1 与 M15.2 相对 M14 累计增加 MoonBit 27,591 字节，合计 1,230,338 / 1,886,332（65.22%）。未触及独立留出集，未运行内核试验，未改网页或配套仓。本地和远端 `main` 仍为 `dab07f122c6300f21980fc70dc8b86546da772f5`，[Actions #92](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52316049975) 仅对应 M14。工作区未提交、未推送、未发版。下一项建议[评估 UDP 范围比较](../ROADMAP.md#下一步建议)。

## 2026-12-28（UTC） · Codex · M15.1 固定入站网卡

**选择范围。** 接手时本地与远端 `main` 均为 [M14 的 `dab07f1`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52316049975)。工作区已有路线图、交接和日志三份规划改动，沿用其中的第一项建议。基线全目标严格检查和 520 项默认测试通过。三路只读复核提醒，忽略网卡会让只适用于 `eth0` 的全域规则截断后续切点，可能漏掉 `eth1` 上的端口差异。

**实现。** `compare-range` 支持可选的 `inIface`。两侧完整预检后，带 `-i` 的一侧通过原规则和链索引分区，跳过的规则仍计步。代表包、路径复核、报告与两次回放使用相同名称。省略名称时保留原有的保守预检，取反和出站条件仍未支持。用[SSH 示例](m15.md)实跑三条文档命令，从 `eth1` 进入的 TCP 22 由旧版第 2 行丢弃改为新版第 3 行放行。已同步中英文首页及[路线图](../ROADMAP.md#下一步建议)。

**验证。** [6 项新增测试](VERIFICATION.md#m151-入站网卡复验)覆盖 9 个名称、180 次单侧求值、304 次双向范围比较和异常证据。Windows RC3 全目标严格检查通过，调试与发布各通过 Wasm 526、Wasm GC 474、JS 485、Native 515 项。仓外 Wasm 覆盖率 6,287/6,593（95.36%）。WSL2 RC2 通过 Wasm 严格检查、调试与发布各 526 项及 M12 进程检查。Windows 通过 M8a、M8b、M8c、M12 的 Native 与 Wasm 进程对照、源码调用方、M8b 与 M11 的判定器和 14、11 项变异。仓外另做网卡条件相关的定向变异，调试与发布各检出 8/8 项，前后对照通过。

**样例与交接。** 两份新规则按 `admin-ssh` 登记。[M10 历史校验](../scripts/check_m10.py)继续检查固定基线，新增路径从首次登记起核对。已见清单共 14 份文件、9 个家族，离线回放 240 个历史裁决和终止行。`moon info`、`moon fmt` 后仅 `internal/verify` 的两个函数和三个结构新增 `in_iface`，还原五处生成器首行，根接口与 `a91052c` 相同。另在带完整历史的仓外临时副本中复验 7 份生成接口、格式、M10 历史登记和 M12 双后端命令。未接触仓外留出集、未执行内核试验，未改网页或配套仓。本轮保留本地改动，未提交、推送或发版。下一项建议先验证排除子网的边界，再评估离散端口取反。

## 2026-12-28（UTC） · Codex · M14 后续方向与 Playgrounds 分工

按维护者要求更新[开发交接](../agent.md#下一步建议)和[路线图](../ROADMAP.md#下一步建议)。核对本地与远端 `main` 均为 `dab07f122c6300f21980fc70dc8b86546da772f5`，[Actions #92](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52316049975) 三平台和 Pages 全绿。该运行对应 M14 代码提交。

查阅 [Playgrounds v0.9.0 的范围报告说明](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/v0.9.0/bridges/policy/README.md)。插件已有按源地址展示放行变化和定位规则的功能，尚未直接接入 M14。原建议的主仓摘要暂缓，优先评估入站网卡和排除条件，再分别考虑 UDP、IPv6。仅调整文档，核对交接、路线图和新增链接。未改代码或配套仓，未运行功能测试。

## 2026-12-28（UTC） · Codex · M14 双版用户链比较

**先审查。** 接手 [`fe615c47c0e520054f2862f6198d96bc6da30d97`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52310504377)，三平台和 Pages 已成功。先请三位子智能体分别检查准入、证据和预算。原版在仓外严格检查及 507 项默认测试通过。发现平面模型在整域命中时会停止收集切点，且原证据只接受 INPUT 最后一步。直接放行跳转会漏掉子链和返回后的规则。

**实现。** 在 `compare-range` 加入显式无环用户链、`-j`、`-g`、`RETURN` 和链尾返回。每侧完整预检后，平面侧沿用 M11，多链侧复用 M8b 可达范围，合并后共同分区。多链侧用迭代执行栈复核路径和位置。原始引擎保留未命中的检查步数。只在完整覆盖、两侧最终动作一致时判等价。未增加预算，JSON 字段与退出码不变。见 [SSH 地址变化示例](m14.md)。

**交叉复审。** [13 项新增回归](VERIFICATION.md#m14-双版用户链复验)覆盖预检、逐包预期、调用与返回、预算边界、错误证据和重复调用。M13.3 的原两包输入在 8 步时找到差异，7 步时未知。原未支持负例改用子链 REJECT。按复审建议让独立参考只按最终动作判差异，补上第 257 个循环触发的省略提示。文档示例用 Native、Wasm 复验，`192.0.2.1` 新增丢弃，`192.0.2.2` 新增放行。仓外还核对了合成策略、深链和循环。未触及 M10 外部留出集或运行内核试验。

**验收。** Windows RC3 严格检查通过，调试和发布各通过 Wasm 520、Wasm GC 468、JS 479、Native 509 项，仓外 Wasm 覆盖率 6,270/6,576（95.35%）。WSL2 RC2 通过 Wasm 严格检查、调试和发布各 520 项及 M12 进程检查。复测 M8a、M8b、M8c、M12 的 Native 与 Wasm 报告，含新增 8 份多链报告。M8b、M11 变异判定器及 14、11 项注入通过。Wasm 调试和发布版的 M13.1 和 M13.2 导出摘要保持不变。`moon info`、`moon fmt` 后七份接口正文不变，五处生成器首行已还原，根接口与 `a91052c` 一致。按原 Git 文件字节口径，MoonBit 增加 27,485 字节，合计 1,202,747 / 1,851,112（64.97%）。

**边界。** 当前限单张 filter 表、IPv4 TCP、INPUT 和已建模的正向条件。任意循环均保守返回整域未知。未改网页，未发版。下一项建议评估如何汇总新增放行、丢弃和未知范围。按授权推送 `main`，最终 SHA 与运行链接随交付回复提供。

## 2026-12-28（UTC） · Codex · M8b 用户链切分与非首表追踪修正

**排查。** 接手 [M13.3 的 `e2b318af90f311a326e2c1cac3bd63425f360d3d`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52305723340)，三平台与 Pages 已成功。按维护者建议与三位子智能体分查并发、历史实现和额外切点。初版 M8b `97853e7`、`v0.3.0` 和 M13.3 单进程即可复现 480 包样例。初版与 M13.3 的 176 次串行、并行和批次对照中，相同输入的结果一致。整批步数依次扣除，独立进程对照未覆盖任意共享内存并发。

**改动。** [旧分区器](m13.md#用户链与切分成本)把子链不可达条件也用于整条要求的切分，耗尽 256 格时还有 56 包未知。现在沿跳转传递地址与端口范围，排除不可达切点，并检查同链最近一条精确终止规则的遮蔽。多入口和碎片化端口按[保守上界](m8b.md#用户链切分的边界)回退。原 480 包和对照 432 包均降至两格六步，全部证明丢弃。另将非首表追踪的临时换位改为独立表列表，保留原表与来源序号。该路径未参与 480 包样例，256 次多表命令行对照前后一致。

**复审。** 新增 9 项范围回归和 1 项选表回归。用[独立递归参考](../internal/verify/chain_oracle_wbtest.mbt)复核多入口、跳转、返回、循环和预算中断。按复审意见补测 34 段端口回退、取反地址和部分命中的离散端口。1,536 包样例在原预算内查完 162 格，放行版能找到反例。320 份双栈合成策略按原表和非首表共核对 204,800 包次，均符合独立预期。详见[测试口径与限制](VERIFICATION.md#用户链切分与选表复验)。

**本地验收。** Windows RC3 全目标严格检查通过，调试与发布各通过 Wasm 507、Wasm GC 455、JS 466、Native 496 项。仓外 Wasm 覆盖率 6,186/6,490（95.32%），新增 7 项定向故障在调试与发布版均由指定断言检出。复跑 M8a、M8b、M8c、M12 进程检查，M8b、M11 变异判定器及 14、11 项注入，检查 M13 两组导出和文档命令。WSL2 RC2 通过 Wasm 严格检查、调试和发布各 507 项及 M8b 的 28 份报告检查。`moon info`、`moon fmt` 后 7 份接口正文不变，已还原 5 处首行差异，根接口与 `a91052c` 一致。按原 Git 文件字节口径，MoonBit 增加 22,335 字节，合计 1,175,262 / 1,819,239（64.60%）。

**边界和后续。** 分区数仍可能偏多，本次不推断通用耗时收益。未增加预算，未使用 M10 留出集或真实内核，未发版。建议下一项先评估[双版用户链语义与路径证据](../agent.md#用户链接手建议)，当前 `compare-range` 仍未支持用户链。本轮提交并推送 `main`，实际 SHA 和 Actions 链接随交付回复提供。

## 2026-12-28（UTC） · Codex · M13.3 结果复算与用户链评估

**先审查再推进。** 接手 `f95602e7b0a875c55ad8ff2620b208b640cdc670`，已核对 [Actions #89](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52300944277) 三平台与 Pages 成功。按维护者要求，先请三位子智能体分查 M13.2。仓外复跑原 494 项，重算 637 次比较，另查 5,696 次双向混合预算。未发现本批正常样本误判，随后开展 M13.3。本轮只提交并推送 `main`，最终 SHA 与 Actions 链接随交付回复提供。

**统计与反例。** [MoonBit 分组统计](m13.md#如何重算)在原有逐包和预算断言通过后计数。637 次中 356 次有差异（含 238 次仍有未知），6 次域内等价，275 次未知。已判 54,626 包次均与独立预期一致。另测 4 次整域未支持、4 次策略错误、4 次请求错误。把触端漏切的故障注入缩至两包，原版与恢复版均在共享 4 步时未知、5 步时发现差异，只有故障版误判等价。

**扩展与复审。** [新增三项测试](../internal/verify/m13_extension_wbtest.mbt)检查输入优先级、子链切点和调用方续接。提交前子智能体复算 10 组统计并复审代码和文档。按建议补测 `Goto` 非代表包 101 和共享 5/6 步边界，明确内部与 CLI 限额。已从文档提取规则和查询实跑。[480 包样例](m13.md#用户链与切分成本)全为 DROP，保守切出 270 格，剩余 56 包未查，范围报告为未知。下一项建议先建立 IPv4 TCP 用户链独立控制流样本，核对 M8b，再决定如何扩展双版比较。

**本地复验。** Windows RC3 全目标严格检查通过，调试与发布各通过 Wasm 497、Wasm GC 445、JS 456、Native 486 项。两套 JSON 导出跨后端一致。仓外 Wasm 覆盖率 6,109/6,410（95.30%），调试和发布各检出 M13.2 原 14 项与新增 9 项变异。Native 和 Wasm 通过 M8a、M8b、M8c、M12 进程对照，另测 Native 200 份报告、M11 判定器及 11 项注入。WSL2 RC2 通过 Wasm 严格检查、调试和发布各 497 项及 M12 进程检查。详见[验证记录](VERIFICATION.md#m133-结果复验)。

**范围。** `moon info`、`moon fmt` 后 7 份生成接口正文不变，已还原 5 处生成器首行，根接口与 `a91052c` 一致。按原 Git 文件字节口径，MoonBit 增加 11,785 字节，合计 1,152,927 / 1,796,904（64.16%）。未改变生产语义、CLI、网页和公共接口。未使用 M10 仓外留出集，未运行真实内核试验，未发版。

## 2026-12-28（UTC） · Codex · M13.2 覆盖、预算与两轮审查

基线为 `6812b132d173f10a6e3e6bbf19e495eac9e87bf8`，此前已核对 [Actions #88](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52297361258) 三平台和 Pages 全绿。按维护者要求，在实现前和提交前分别请三位子智能体审查，修正后再复核。这次只提交并推送 M13.2，不发版。新提交的 SHA 和 Actions 结果随交付回复提供。

**实现。** [6 项 MoonBit 测试](m13.md#m132-覆盖与预算)从 M13.1 的整数条件逐轴求相邻点的匹配变化，独立推算格号与各侧开销。展开报告每格，逐点核对唯一归属、证据、反例和未知范围。充足预算时 40 组共 8,548 包次、6,021 格、43,227 步，左右交换后逐格对照通过。其中 38 组有差异、2 组域内等价。另测三种限额与受限时的顺序差异。

**审查。** 前置审查提醒区分包号和格号、同动作路径以及先左后右。提交前注入两种端点漏切均能通过当时的 493 项。已补源、目的端口各一组三包输入，另补两侧预算平局和早停样本原文核对。复审确认原缺口关闭。最终仓外 Wasm 调试和发布各 14/14 项故障命中指定断言。最初的侧别变异被生产归纳先拒绝，改在归纳后注入，另按实际首次失败的 `sparse` 样本校正代表包变异判据。两轮前后正常对照均通过。见[验收与范围](VERIFICATION.md#m132-覆盖与预算复验)。

**复验。** Windows RC3 全目标严格检查通过。调试和发布各通过 Wasm 494、Wasm GC 442、JS 453、Native 483 项。40 组样本的八份导出一致且与 M13.1 相同。Wasm 仓外覆盖率 6,109/6,410（95.30%）。Native 和 Wasm 的 M8a、M8b、M8c、M12 进程对照通过。另验 200 份 Native CLI JSON、M8b 及 M11 变异判定器和 14、11 项注入。WSL2 RC2 仓外 Wasm 严格检查、调试和发布各 494 项及 M12 进程检查通过。按原 Git 文件字节口径，新增 MoonBit 21,378 字节，合计 1,141,142 / 1,785,119（63.93%）。

**范围。** `moon info`、`moon fmt` 后 7 份接口正文不变，已还原 5 份生成器首行差异，根接口与 `a91052c` 一致。未修改生产算法、根包接口或工作台。未进入 M10 留出集或真实内核环境。下一项按 [M13.3 接手清单](../agent.md#m133-接手清单)整理结果，评估用户链语义与独立样本。

## 2026-12-28（UTC） · Codex · M13.1 独立小域、模型优化与复审

从 `c0d415f` 和工作区已有的三份 M12.4 交接文档继续。维护者要求建立模型后由子智能体优化、全面复审，再提交并推送 `main`。本轮不发版。新提交的 SHA 与 Actions 结果随交付回复提供。

**实现。** 新增 MoonBit 白盒测试、样本和基准。以 [M11 整数模型](../internal/verify/m11_reference_wbtest.mbt)作为初版逐包参考，另行核对原文与有序条件。8 组手算加 32 组固定种子共 8,548 包次，左右动作不同 4,552 包次。已复验 [PowerShell 导出步骤](m13.md#复现与导出)。仅在测试包引入 `bench`、`env`，没有改动生产求值、CLI 或网页。

**优化与复审。** 模型跑通后由子智能体优化，仅求动作时不构造停止位置与步数，用值类型保存结果行。最终版本 7 轮中位数，8,192 包的 Wasm 参考与优化分别为 1,240 和 706.43 µs，Native 分别为 1,390 和 472.48 µs。两位审查者另从导出原文独立复算，逐包结果一致。复审发现同动作路径退化及先乘后检查的断言缺口。补充手算输入校验、溢出与上限相邻样本后复审通过。仓外 Wasm 调试与发布各 12/12 项注入命中指定失败位置，前后正常对照通过。详见[复验记录](VERIFICATION.md#m131-独立小域复验)。

**验收。** Windows RC3 全目标严格检查通过。调试与发布各通过 Wasm 488、Wasm GC 436、JS 447、Native 477 项，8 份导出一致。仓外 Wasm 覆盖率 6,109/6,410（95.30%）。M12 的 37 项、Native 与 Wasm 的 M8a、M8b、M8c、M12 进程对照及 M11 判定器 7 项、定向变异 11 项通过。WSL2 RC2 仓外 Wasm 严格检查、调试与发布各 488 项及 M12 进程对照通过。`moon info`、`moon fmt` 后七份接口正文不变，还原五份工具链生成的首行改动。根接口与 `a91052c` 一致。按原 Git 文件字节口径增加 MoonBit 17,211 字节，合计 1,119,764 / 1,763,741（63.49%）。

**下一步。** [M13.2](m13.md#m132-覆盖与预算) 将独立答案与生产分区、预算和反例逐点核对。本次未进行该项验收，未接触 M10 仓外留出集，也未做真实内核试验。

## 2026-12-28（UTC） · Codex · M12.4 托管验收与 M13.1 交接

核实本地与远端 `main` 均为 [`c0d415f6f17c014d00471dab6faec014c3e0cc2f`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/c0d415f6f17c014d00471dab6faec014c3e0cc2f)。[Actions #87](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52292605372) 对应同一提交，Windows、macOS、Linux 及 Pages 均成功，三平台都通过范围比较进程检查。上轮部署后已从线上 README 的 GIF 核对第 4 包，旧版第 6 行、新版第 8 行放行。

本轮只更新交接文档。在 [agent.md](../agent.md#下一位-ai-从这里开始)补充起步命令、预期来源和可复跑样本的交付内容。[路线图](../ROADMAP.md#m12-与-m13)分列 M12 已验收和 M13 待启动，先建立逐包预期，再检查生产报告的覆盖、预算与反例。M13.1 尚未实施，未接触 M10 仓外留出集。

在仓外干净副本复跑 Windows 全目标严格检查和默认测试，484 项通过。其中 M12 的 37 项、M12.4 的 14 项分别筛选复跑通过。`moon info` 和 `moon fmt` 后七份接口正文及 MoonBit 源码一致，根接口与 `a91052c` 一致。本轮未重新运行变异或托管工作流，#87 仅覆盖上述源码提交。

## 2026-12-28（UTC） · Codex · M12.4 外审整改与提交前复验

基线为 `d1ece15` 和上轮本地 M12.4 工作区。按维护者要求处理两份外审意见，提交前安排三位智能体复审，另行跑多轮回归与变异。维护者已授权该轮提交并推送 `main`。本次不发版，托管结果及提交号随交付回复提供。

**实现与复核。** 在 MoonBit 与 CLI 固定源和目的各一个内部子网，核对三格、首差异与计步。比较报告的消息使用可见转义，内部保留原解析消息和位置。修正空数字判断，预检前验证内部查询，检查未知格计步、跳过事件、末步动作及渲染时的步骤副本。见[整改与复验](VERIFICATION.md#m124-外审整改)。正常输入未复现误判等价。复审发现进程脚本仍会放过尾格拆分、中间格停止行和末格两侧步数改写。补入逐格预期、跳过步骤及诊断位置后，原审核者复验 4 组正常样例通过，10 项定向改写全部被拒绝。

**回归。** Windows RC3 全目标严格检查、调试与发布各通过 Wasm 484、Wasm GC 432、JS 443、Native 473 项。仓外 Wasm 覆盖率 6,109/6,410（95.30%）。WSL2 RC2 仓外 Wasm 调试与发布各 484 项、M12 进程检查和接口正文核对通过。该环境没有 C 编译器。Windows Native 与 Wasm 核对 M8a、M8b、M8c 各 36、28、92 份报告，M12 共 33 份，每端回放 30 条单侧证据。另测 16 MiB 含 LF 及多 1 字节、长链回放、文件名、控制字符与错误通道。

**变异。** 我在仓外分别对 Wasm 调试版和发布版逐项注入 8 个故障，每轮均命中全部指定断言，变异前后各 14 项 M12.4 对照通过。M12 进程检查另拒绝 33 次报告改写。M11 判定器 7 项、定向变异 11 项均通过。M8b 判定器 11 项通过，14 项指定变异均检出。

**交接。** 根包与 `a91052c` 保持一致。内部接口变动限于 `terminal` 转义函数和 `ComparisonReport` 私有字段标记。按前次 Git 文件字节口径，较外审前本地状态 MoonBit 增加 8,444 字节，Python 进程对照增加 14,774 字节，MoonBit 为 1,102,553 / 1,746,530（63.13%）。未接触仓外留出集，未复跑外审缺少种子的整批样本。下一项为 [M13.1](../ROADMAP.md#m12-与-m13) 独立小域逐包验证。

## 2026-12-28（UTC） · Codex · M12.4 外审意见复核

基线仍为 `d1ece15` 加本地 M12.4 改动。按上轮约定核对 Gemini 和 DeepSeek 的评审意见，并将重合问题合并为[外审复核记录](VERIFICATION.md#m124-外审复核)。本轮仅更新评审、路线图和交接记录。未修改实现或测试，未暂存、提交或推送。

仓外副本重建 Windows RC3 Native 与 Wasm 发布版。M12 进程对照及 R1–R7 的 13 组配置通过。另测解析诊断控制字符、错误通道、含 LF 恰好 16 MiB 及多一字节、连字符文件名和单侧长链回放。五种宽容语法在 WSL 离线翻译中均被拒绝。分工复核确认源和目的子网分别漏切时，两个变异均通过 Wasm 476 项与 M12 进程检查，只有注入错误的对应样例误判等价。16 类报告改写中 11 类通过指定检查。非法查询和快照长度不一致仅用包内白盒构造复现。

建议提交前先补子网切点回归、诊断显示和进程断言，再核对新增测试进入提交树。现有输出未显示正常输入误判等价。未复跑外审的整批随机样本，未测峰值内存，未接触仓外留出集。M13.1 独立小域样本可并行准备。

## 2026-12-28（UTC） · Codex · M12.4 交叉复审与反例回放

接手时本地与远端 `main` 均为 `d1ece15d92e9cd472eac5322ae01b331971f4a8d`，已核对该文档提交的 [Actions #86](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52280479787) 三平台和 Pages 全绿。本轮只在本地推进 M12.4。三位同模型智能体分别复核分区、预算与预检、追踪回放。已测正常 CLI 输入未复现误判等价。未接触仓外独立验收集，未加载规则或发包。

**问题与改动。** 临时漏掉离散源端口规则的切点会把 25 包里唯一的动作差异判为等价，基线的两组测试未检出。新增[六项 MoonBit 测试](../internal/verify/m12_review_wbtest.mbt)，覆盖该变异、受限预算下的左右顺序、待执行的默认策略、双方均未支持与输入错误优先级，以及两项内部追踪不一致。复现了步骤与结论不符及等长改写后仍能渲染的问题。[归纳](../internal/verify/comparison.mbt)检查末步与此前的跳过事件，[渲染](../internal/verify/comparison_report.mbt)核对完成格的只读步骤副本。两处修改分别有失败对照。额外拷贝最多 50,000 个步骤引用，不重跑策略。未测峰值内存。

**验收。** Windows RC3 全目标严格检查通过，调试与发布各通过 Wasm 476、Wasm GC 424、JS 435、Native 465 项。默认 `internal/verify` 105 项含 M12 的 29 项，`cmd/main` 41 项。仓外覆盖率 6,091/6,392（95.29%）。M11 判定器 7 项与指定变异 11 项通过。M8a、M8b、M8c 分别核对 36、28、92 份报告。[M12 进程检查](../scripts/check_m12.py)核对 23 份 JSON，各端回放 24 条单侧证据。补测 2⁹⁶ 个组合的分区体积、121/122 步边界、五种报告改写与同名来源的 10,001 步回放。WSL2 RC2 仓外 Wasm 严格检查、发布 476 项、M12 进程检查与接口正文对照通过，缺少 C 编译器，未测 WSL Native。另用 194 组输入比对修改前后 Wasm，stdout 与退出码均一致。见[复验与限制](VERIFICATION.md#m124-本地复验)。

**交接。** 仅内部 `ComparisonReport` 新增私有字段标记，根包与 `a91052c` 一致。按原文件字节口径，MoonBit 增加 10,156 字节，Python 增加 8,891 字节，MoonBit 为 1,094,109 / 1,723,312（63.49%）。本轮未提交、推送或发布，尚无对应托管验收。可请外部评审复核[判定边界](m12.md#m124-交叉复审)。下一项为 [M13.1](../ROADMAP.md#m12-与-m13) 独立小域样本。

## 2026-12-28（UTC） · Codex · M12.3 托管验收与首页统计更正

已核对 `main` 的 `7fc10a4334634e5f6fb8cab54ad94a5b79274c2e` 与 [Actions #85](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52279216753) 的提交一致。Windows、macOS、Linux 和 Pages 全部成功，三个系统均通过 `compare-range` 进程对照。从 GitHub README 的演示图打开线上工作台，确认默认选中管理网 SSH 第 4 包，首次分歧为第 6 行，左右分别在第 6、8 行放行。

复核时发现两份首页的简介仍引用旧的 428 项和 95.32%。改为链接[验证总览](VERIFICATION.md#总览表)，统一维护各后端测试数和本地测量条件，保留 Linux CI 的 95.0% 下限。本次仅改文档，最终提交单独核验三平台与 Pages。独立验收仍可固定上面的源码提交，后续为 M12.4 交叉复审。

## 2026-12-28（UTC） · Codex · M12.3 主线交付

维护者授权推送 M12.3。接手时本地和远端 `main` 都是 `6be47c2fe4200f7732b5aff27cf4f9a529868a26`，本次一并交付 `compare-range` 依赖的 M12.1 判定、M12.2 回放及 M12.3 命令、测试、工作流和文档。仅纳入已核对的 29 个路径，未读取或上传独立验收集。留出集的来源复核、封存清单和未公开的查询仍由保管方在仓外管理。

推送前在 Windows RC3 复跑全目标严格检查和默认 470 项，调试与发布各通过 Wasm 470、Wasm GC 418、JS 429、Native 459 项。[M12 进程检查](../scripts/check_m12.py)通过，包括 19 份 JSON、边界预算、差异包回放、报告超限和断管。`moon info`、`moon fmt`、`moon fmt --check` 通过。仅 `internal/verify` 的接口正文比 M11.6 多 34 行，根包与 `a91052c` 一致。按[月赛清单](../agent.md#月赛提交验收)核对推送提交的三平台及 Pages，SHA 与运行链接随回复交付。本轮不发版，后续推进 M12.4 交叉复审。

## 2026-12-28（UTC） · Codex · M12.3 范围比较命令和 JSON 报告

在 M11.6 的 `6be47c2fe4200f7732b5aff27cf4f9a529868a26` 上保留 M12.1–2 本地改动和 M10 分工记录。接手时全目标严格检查及默认 458 项通过。按维护者同意的方向，新增 [`compare-range`](m12.md#m123-命令行与-json)，让使用者无需预列所有报文即可比较限定范围的最终动作。旧 `compare` 的确定变化仍允许退出 0，`verify` 继续按指定要求判定。

- **设计与实现**　三位智能体分别评审 JSON 结构、CLI 兼容性和输入输出边界。用 MoonBit [解析单个范围对象](../internal/verify/comparison_query.mbt)，按原数字文本校验端口和预算。请求合法后才读取两侧原始字节，共用 M11 预检与 M12 判定逻辑。[报告](../internal/verify/comparison_report.mbt)保留规范化域、来源、实耗、零基首差异索引和各格证据，16 MiB 含末尾 LF。输入错误与三态分开。同步中英文 README、[示例](../examples/compare/range.json)和路线图。
- **复核与修正**　Windows 首轮 Native 发布测试中，深层 JSON 模式触发 MSVC C1061。拆开嵌套断言后通过。复审发现白盒测试读取的示例文件未复制到 M8b、M8c 变异副本，已将读取顺序检查移到[进程脚本](../scripts/check_m12.py)，白盒测试改用内存管道。另查 45 组非法数字，补入差异格前后均未知、左右交换及单包回放。修正后本地复核无阻断。
- **默认限额**　将双侧长链实测固化为 3 项进程对照。256 格用满 50,000 步时可判等价，少一步时末格右侧停在第 102 行，少一格时保留未分配区域，两者都为未知。Windows Native 与 Wasm 发布版的 19 份 JSON 和退出码一致，各端 6 条追踪回放、9 项错误、报告超限和断管通过。原始规模、耗时及复验方法见[验证总览](VERIFICATION.md#m123-本地复验)。三平台工作流已加入该脚本。
- **本地验收**　Windows RC3 严格检查、默认 470/470、`internal/verify` 99/99、`cmd/main` 41/41。调试和发布各通过 Wasm 470、Wasm GC 418、JS 429、Native 459 项。仓外 Wasm 覆盖率 6,076/6,377（95.28%）。WSL2 RC2 通过 Wasm 严格检查、发布版 470 项和进程脚本，未配置系统 C 编译器，未测 WSL Native。
- **兼容性**　M8a、M8b、M8c 跨后端分别核对 36、28、92 份报告，示例和每端 52 条追踪对照通过。M8b、M8c、M11 变异分别检出 14/14、18/18、11/11，M11 判定器 7/7。M9 门禁、M10 已见样本离线回放和独立源码调用通过。`moon info`、`moon fmt`、格式检查通过。七份接口正文仅 `internal/verify` 较 M12.2 增加 12 行，已还原另六份生成器首行变化。根接口与 `a91052c` 一致。原字节口径新增 MoonBit 26,788 字节、Python 12,196 字节。
- **后续**　按维护者要求保留本地改动和评审结论，未暂存、提交、推送、运行托管 CI 或发版。未接触留出集。下一项 [M12.4 交叉复审](../ROADMAP.md#m12-与-m13)重点核对误判等价、两侧未判定、预算及证据回放。外部评审尚未安排。M13 再用独立模型穷举。

## 2026-12-28（UTC） · Codex · M12.2 复核首个差异包

保留 M12.1 本地改动和 M10 交接记录。接手时本地与远端 `main` 均为 `6be47c2fe4200f7732b5aff27cf4f9a529868a26`，工作区全目标严格检查及默认测试 453/453 通过。本轮继续按维护者要求只保留本地改动与评审结论。

- **回放**　[判定测试](../internal/verify/m12_comparison_wbtest.mbt)给出手写报文，按 `Different(i)` 读取首个差异格，核对报文与四轴下界。[回放测试](../internal/verify/m12_replay_wbtest.mbt)重新解码原字节并解析，直接调用根包 `trace_packet`，逐侧比对完整追踪和步数。复验 A/B 的 20/21 步分界、已证实差异前后的未知区域和 A/C 四格等价。回放只在测试中进行，不重复扣共享预算。
- **评审与改进**　三位智能体分别复核回放路径、手算边界与变异。原 D1、D2 首差异的两侧位置和步数相同，已补[左右交换的 4/5 步分界](m12.md#m122-首个差异包回放)、带计数插入的原始位置、仅右侧目的地址或源端口上界、预算相等时的中断和相反默认动作。三项复审均无阻断。仓外变异初测有一个未用变量警告，改为只给回放原文前置空行后仍检出。最终 Wasm 调试与发布各无警告检出 12/12，变异前后各通过 8 + 5 项对照，见[验证总览](VERIFICATION.md#m122-本地复验)。
- **本地验收**　Windows RC3 全目标严格检查、`internal/verify` 91/91 通过。调试及发布各通过 Wasm 458、Wasm GC 410、JS 421、Native 447 项。仓外副本 Wasm 覆盖率 5,892/6,178（95.37%）。`moon info`、`moon fmt` 与格式检查通过。七份接口正文与 M12.1 一致，已还原六份生成器首行差异。原字节口径新增 MoonBit 测试 8,038 字节。
- **范围**　仅更新测试与文档。未暂存、提交、推送或运行托管 CI，未接触留出集。回放与生产代码共享解析器及根追踪引擎。下一项 [M12.3](../ROADMAP.md#m12-与-m13) 先确定命令行与 JSON 约定，M12.4 交叉复审，M13 再用独立模型穷举。

## 2026-12-28（UTC） · Codex · M10 留出集分工准备

按维护者要求整理可转交同项目协作者的提示词。对照[留出集规范](m10.md#提交候选元数据)与[初筛脚本](../benchmarks/m10/screen.mbtx)核对摘要、整族排除、文件与家族计数口径。完整输出含候选标识，交接时仅回传汇总。下一步由保管方复核来源、许可、脱敏和历史接触情况。本次仅整理交接，未采集、筛查或封存样本，未运行模型或内核评测。

## 2026-12-28（UTC） · Codex · M12.1 整域三态判定与本地复审

接手时本地与远端 `main` 均为 M11.6 的 `6be47c2fe4200f7732b5aff27cf4f9a529868a26`，该提交的 [Actions #84](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52265728643) 三平台及 Pages 全绿，[#17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17) 已关闭。本轮按维护者要求保留 M12.1 工作区改动与评审结论供查看，未暂存、提交、推送、操作远端 Issue 或发版。

- **实现**　先写[判定测试](../internal/verify/m12_comparison_wbtest.mbt)与[覆盖测试](../internal/verify/m12_coverage_wbtest.mbt)，再实现 [`compare_policies`](../internal/verify/comparison.mbt)。[双侧预检](../internal/verify/iptables_adapter.mbt)保留规范化域和来源，输入错误优先，未支持时保留覆盖整域的零步未知证据。预检通过后一次逐格追踪，在归纳前检查四轴有序覆盖。缺格、重复、越界或完整证据矛盾均拒绝给出结论。首个已证实的动作差异优先，未查区域及原因一并保留。
- **样例**　[六包基线](m11.md#六包基线)中，A/B 双侧共 20 步时末格右侧尚未执行，21 步时定位第六格。每侧每包限一步，前五格均中断，双侧共 10 步时仍找到同一差异。A/C 的路径不同，15 步完成四格后判为范围内等价。另查零预算、最高地址和端口、四轴合并余区及九种损坏的覆盖序列。
- **本地验收**　Windows RC3 全目标严格检查通过。新增 8 + 2 项，`internal/verify` 86/86，调试及发布各通过 Wasm 453、Wasm GC 405、JS 416、Native 442 项。仓外副本 Wasm 覆盖率 5,892/6,178（95.37%）。M11 判定器 7/7，11 项固定变异均命中预期断言，前后正常对照各 11/11。[独立源码调用](../scripts/check_source.py)复现 README 中的 TCP 443 第 3 行放行。`moon info`、`moon fmt` 和格式检查通过。按接口脚本的正文规则核对七份接口，仅 `internal/verify` 增加 22 行，已还原其余六份生成器首行差异。根接口与 `a91052c` 一致。
- **评审反馈**　设计复核指出未支持分支需要保留范围与来源，以及部分证据不足以证明等价。已通过共用预检、覆盖校验和负例测试处理。三位智能体[分头复审](VERIFICATION.md#m121-本地复验)均无阻断。仓外逐点复核 771 份报告，每份 4,096 个包。独立调用方验证三态和诊断，临时注入的 9 项错误均由指定断言检出。文档已明确遇到输入错误时只汇总输入错误诊断。报告的格子列表只读，原始追踪的步骤数组仍可变。
- **范围与下一步**　按原 Git 文件字节口径，工作区新增 MoonBit 19,187 字节。根包、CLI、工作台和版本未变。未为 M12.1 运行托管 CI、安装发布包或请外部评审。下一步按 [M12.2](../ROADMAP.md#m12-与-m13)把从原始字节重新解析并独立回放首个差异包的检查纳入回归。命令行及 JSON 留给 M12.3，仓外抽查未计入 M13 的独立穷举。

## 2026-12-28（UTC） · Codex · M11.6 变异回归、输入诊断和整体验收

接手时本地和远端均为 [P1 的 `1ea1f55`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52259623641)。保留上轮未提交的规划与日志，更新[路线图](../ROADMAP.md#m116-外审整改与验收)、中英文首页、[验收记录](VERIFICATION.md#m116-复验)和[交接](../agent.md#m116-接手清单)。维护者授权复审和本地验收后推送 `main`，同一 SHA 的三平台与 Pages 全绿后再更新并关闭 [#17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17)，不发版。

- **P2-1**　[变异脚本](../scripts/check_m11_mutations.py)仅在临时副本注入错误，分别核对测试名、断言位置、失败值和汇总。Windows RC3 和 WSL RC2 的[判定器单测](../scripts/test_m11_mutations.py)各 7/7，Wasm 发布模式各检出 11/11，原版与还原版每轮各通过 9 + 2 项。三平台 CI 增加判定器单测，Linux 增加实际变异。
- **P2-2**　先补[四项适配回归](../internal/verify/m11_adapter_wbtest.mbt)。原实现有三项分类失败，闭引号相邻选项的对照通过。[适配器](../internal/verify/iptables_adapter.mbt)现按 CLI 规则检查所有链与规则中的名称，新增错误不回显原名。独立 `!` 紧接参数时报输入错误，带分隔的取反归未支持。交换两侧、零预算、额外表与终结后的规则均核对诊断。WSL 只用 `iptables-restore-translate` 1.8.10 做[离线词法对照](m11.md#名称与分词)。
- **本机验收**　Windows RC3 全目标严格检查、M11 专项 38 项和 `internal/verify` 76 项通过。调试与发布各通过 Wasm 443、Wasm GC 395、JS 406、Native 432 项。仓外干净副本 Wasm 覆盖率为 5,831/6,116（95.34%）。`moon info`、`moon fmt`、格式检查和七份接口正文检查通过，已还原生成器首行差异。根接口与 `a91052c` 一致。
- **兼容性**　Wasm 与 Native 各通过 12 次 A/B/C 回放和 52 条参考追踪，双版 36 份、验证 28 份、入站 92 份报告对照通过。M8b、M8c 定向变异分别检出 14 和 18 项。M9 门禁、M10 离线计分与 240 项回放、示例基线 13 个查询及 7 份文件通过。JS 桥与 Wasm 的单版 62 份、双版 36 份报告一致。图布局 7 项、离线 Chrome 10 场景和静态子路径通过。网页变异首轮 9 项检出，`web-ignore-incomplete-table` 超时，单项重跑命中第 398 行。未改超时或判据，随后整轮重跑检出 10/10，无错误。
- **独立调用**　当前源码由 `check_source.py` 核实本地依赖边。另用 `check_package.py --version 0.3.0` 从 Mooncakes 安装，核对独立项目中 `.mooncakes` 下模块的版本。两者的 README 均得到 `TRACE001`、TCP 443、第 3 行 ACCEPT。下载的四个 [v0.3.0 附件](release.md)与标签提交 `00229a37fce219b64696ff517eae9aab92919b41` 核对通过。历史 HTML 和 Wasm 一分钟验收、两次违反要求退出 4 和范围反例回放均通过。另对两个版本执行相同的 15 次名称与分词检查，退出码和两路输出逐项一致。历史安装结果只对应 v0.3.0。
- **复审**　三位智能体分别复核变异与判据、输入语义和位置、兼容性与验收证据。补记旧式取反的转换结果，修正[验证总览](VERIFICATION.md)中仍沿用旧样本数的报告对照说明。未另请外部评审。
- **范围**　按原 Git 文件字节口径新增 MoonBit 7,692 字节、Python 12,874 字节。匹配语义、准入与关键断言保留在 MoonBit。未运行内核试验、外部留出评测或修改配套仓。整域判定和新命令留给 M12。最终提交号与 Actions 链接随交付回复提供。

## 2026-12-28（UTC） · Codex · M11 收尾与 M12–13 规划

从 [`1ea1f55`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/1ea1f5524fab06400fa4cc9ff2ea1b47a973d5ae) 接手，核实该提交的 [Windows、macOS、Linux 和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52259623641) 均通过。本轮仅更新[交接清单](../agent.md#m116-接手清单)、[路线图](../ROADMAP.md#m116-外审整改与验收)和本日志。三项 P1 已完成，[#17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17) 保持开放，进度 5/6。

- **M11.6**　先把上轮只在仓外验证的 11 项变异固定为可重复的回归检查，再核对名称、分词、错误优先级和左右交换诊断。整体验收时分别记录开发源码调用和已发布包的独立安装，避免把历史版本的安装结果算作新代码验证。
- **[M12 与 M13](../ROADMAP.md#m12-与-m13)**　先用 D1–D3 验证整域结论和差异包回放，再接入命令行与 JSON 并交叉复审。M13 按 D4 独立穷举小域，核对覆盖、未知范围、预算和对称性后再评估扩展。
- **本轮检查**　在仓外临时副本运行全目标严格检查、默认测试（439/439）、`moon info`、`moon fmt` 和 `moon fmt --check`，均通过。按仓库脚本核对 7 份接口正文，归一化换行后核对 113 份 MoonBit 源文件，内容均未变。未重跑四后端全套、覆盖率、变异或独立安装，未修改实现或远端 Issue。

## 2026-12-28（UTC） · Codex · M11.6 三项 P1 整改

从 [M11.5 的 `5c4e582`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52249279335) 接手，按维护者要求更新[路线图](../ROADMAP.md#m116-外审整改与验收)，优先处理下条外审复核中的三项 P1。主仓 [#17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17) 保持 5/6。本轮授权推送 `main`，暂不发版。

- **独立参考**　[整数模型](../internal/verify/m11_reference_wbtest.mbt)使用完整 UInt32 地址。保留原有 134,695 次对照，增加[逐前缀与交叠规则测试](../internal/verify/m11_ipv4_wbtest.mbt) 2,574 次，共 137,269 次单侧对照。[转换检查](../internal/verify/m11_consistency_wbtest.mbt)逐条核对 IP 区间、端口段、协议、动作、位置和默认动作。
- **分区和执行**　[逐格追踪](../internal/verify/comparison_regions.mbt)在完整预检后独立筛选两侧切点，复用原有分区，再用原表追踪。无关切点反例从 257 格缩为两格，真实 257 格仍保留最后一格未判定。原始单包上限与剩余总量相等且未完成时记单包限制。适配器和两个使用入口共用预算校验。[九项回归](../internal/verify/m11_regions_wbtest.mbt)另查 20 与 21 步、零步数、四个剩余矩形和 IPv4 上界。
- **仓外负对照**　分别改错无交集过滤、全域截断、右侧切点、预算相等归因、右侧剩余步数、零预算名额、实际追踪上限、参考模型的源下界与目的上界、参考停止条件和适配器动作。11 次均触发指定测试的断言失败，前后各通过 9 + 2 项正常对照。临时变异未入库。
- **本地复验**　Windows RC3 全目标严格检查通过，M11 专项 34 项。调试与发布各通过 Wasm 439、Wasm GC 391、JS 402、Native 428 项。干净副本 Wasm 覆盖率 5,802/6,088（95.30%），独立源码调用 README 成功。Native 与 Wasm 的 36 份双版报告、28 份验证报告及退出码对照通过。只有 `internal/verify` 新增接口。按原 Git 口径新增 MoonBit 24,946 字节。
- **后续**　仍需把关键变异纳入可复跑的检查并完成 M11.6 整体验收。未做独立下载安装、真实内核试验或外部留出评测。尚未实现整域结论、命令行和 JSON 输出。推送后在交付回复中记录最终提交和三平台、Pages 结果。

## 2026-12-28（UTC） · Codex · M11 外审复核

核对 DeepSeek 和 Gemini 对 [`5c4e582`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/5c4e582a7ea29bb4196fd04b581a8d1f71cd2581) 的审查。两份报告都未指出已支持子集内可复现的错误裁决。独立模型只比较两个 /24 内的 TCP 包，134,695 次单侧对照中有 131,072 次来自同一规则的目的端口枚举。[适配测试](../internal/verify/m11_adapter_wbtest.mbt#L448)另有 IPv4 两端的断言。建议将高位地址、跨八位组网段、多次插入和规则字段逐项核对加入一致性测试。

- **准入复测**　在仓外副本中逐份将原始输入与显式空 INPUT 默认 DROP 表配对，调用 [prepare_comparison](../internal/verify/iptables_adapter.mbt)。源、目的均为 IPv4 /0，端口均为 0–65535。示例及网页样本 10 份，3 份 Ready、6 份未支持、1 份解析错误。M10.2 的 10 个 IPv4 家族仅 `pilot01-p09` 进入 Ready。按[试评查询](../benchmarks/m10/pilot.json)拆分，6 个家族使用 UDP，4 个使用 TCP。其余 3 个 TCP 家族都有用户链。这些比例只描述所选输入的准入情况。
- **接口与诊断**　RC3 允许其他包读取 `PreparedComparison.max_steps`，拒绝赋值、复制改写和直接构造。包内白盒手工改为 −1 后空链仍取默认动作，正常入口拒绝 −1、0、100001。实测 `!-s` 和 129 字符用户链分别为未支持的取反和链。闭引号紧接选项的两例进入 Ready。接入 CLI 前再核对[词法约定](m8c-review.md#分词对照)与名称检查。
- **切点实验**　在仓外组合现有 [M8b 分区函数](../internal/verify/partition.mbt)和原始追踪。固定 TCP `203.0.113.8:42000 → 198.51.100.20:0–256`，两侧默认 DROP，右侧只放行端口 256。左侧分别试两种写法，第一种仅对域外源 192.0.2.0/24 逐条放行 128 个奇数端口，第二种先无条件 DROP，再逐条放行这 128 个奇数端口。逐端口追踪均只在 256 发现差异。全量取切点得到 257 格，限 256 格时末格未分配。按侧调用 `cut_spaces` 再合并只得到 0–255 和 256 两格，双侧代表包合计分别耗 261 和 5 步。建议仅裁剪切点，保留原始规则与计步，按[预算约定](m11.md#双侧判定与预算)先分配名额，再用原始引擎逐侧追踪。
- **验证范围**　Windows RC3 全目标严格检查、M11 定向 4 + 12 + 7 项通过。调试和发布各通过 Wasm 428、Wasm GC 380、JS 391、Native 417 项。独立干净副本的 Wasm 覆盖率为 5,759/6,042（95.32%），README 本地源码调用通过。远端 `main` 同一提交的 [Windows、macOS、Linux 和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52249279335) 均成功。本轮仅更新交接与日志，临时实验未入库。未重跑独立下载安装、旧入口全套验收或变异，未实现 M12。[#17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17) 仍为 5/6。

## 2026-12-28（UTC） · Codex · M11.5 转换一致性

从 [`5873495`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52234868965) 接手 [M11 #17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17)。原始追踪和适配器共用解析器及部分匹配逻辑，单靠二者相符可能漏掉共同错误。本轮只修改 MoonBit 白盒测试及文档。M11 进度为 5/6，维护者授权提交并推送 `main`，暂不发版。

- **方法**　从旧测试提取 A、B、C 和插入样例原文，保留旧断言。新增[独立整数模型](../internal/verify/m11_reference_wbtest.mbt)和[七项对照测试](../internal/verify/m11_consistency_wbtest.mbt)。手工录入区间、顺序与坐标，先算不限步数的首个终点，再按预算确定待执行点。单独解析原文，核对原始追踪、保留的策略回放和有序表示的证据。
- **结果**　[五组单包对照](m11.md#m115-转换一致性)每轮 134,695 次，包含左右互换和重复报文。离散端口规则在 0 和 65535 放行，全部空洞在限一步时停在链尾待执行点，限两步时默认丢弃。四轴样例的 576 个报文在三步上限下只改变一处动作。另两项测试覆盖不准入和非法请求。
- **审查**　三位智能体分别复核独立性、停止证据和验收范围。根据首审补充两个非对齐 /24 的精确上下界、完整端口域、拒绝样例的同一上限和停止链。未委托外部评审。
- **仓外负对照**　分别改错三处共用输入、两处参考算法、五处 IR 结果、一处输入绑定和一处原始追踪，十二次均由预期用例和断言检出。另让共用的 `PortSet::contains_port` 漏掉 65535，确认限一步时原引擎和 IR 同时误报 `StepLimit`，手写预期与独立模型仍为首条规则放行，测试按预期失败。两轮还原后均通过 7/7。未保留变异或修改生产代码。
- **Windows RC3**　全目标严格检查、原基线 4/4、适配 12/12、一致性 7/7 通过。调试和发布各通过 Wasm 428、Wasm GC 380、JS 391、Native 417 项。覆盖率 5,759/6,042（95.32%）。`moon info`、`moon fmt`、七份接口正文与历史根接口比对通过。按原 Git 文件口径新增 MoonBit 19,439 字节。最终 SHA 和三平台及 Pages 验收结果随交付回复提供。
- **后续**　下一项为 M11.6 整体验收。尚未进行双侧范围分区、真实内核试验或外部独立留出评测。没有更改生态仓、依赖、公开接口或版本。

## 2026-12-28（UTC） · Codex · M11.3 有序策略与 M11.4 双侧适配

从 `0d7289b` 及上轮未提交的 M11.1–2 接手，按维护者授权一起交付到主仓 `main`。[M11 #17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17) 保持开放，前四项见[语义规范](m11.md)和[路线图](../ROADMAP.md)。同步更新中英文首页、[验证总览](VERIFICATION.md)和[交接](../agent.md#m11-双策略范围比较)。

- **实现**　先写九项测试确认新入口尚缺，再实现[有序规则和单包求值](../internal/verify/ordered_input.mbt)与[双侧原始字节适配](../internal/verify/iptables_adapter.mbt)。原引擎接受的裸片段可能带有隐式表，显式表和入口必须按同一文本核对。表序号保留原始顺序，损坏的 COMMIT 行按解析器恢复规则处理。先检查两侧文件，再决定是否支持。只有两侧完整通过，才能分别求值。
- **边界**　RC3 严格检查会拒绝仅由白盒测试使用的私有入口。两个入口仅通过 [internal/verify 的接口](../internal/verify/pkg.generated.mbti)提供给模块内部，规则和动作私有。根接口与 `a91052c` 一致，未更改现有命令、网页、依赖、版本或检查阈值。按原 Git 字节口径，M11.1–4 新增 MoonBit 36,361 字节，五类语言合计中的占比从 61.27% 变为 62.16%。
- **审查与回归**　三位智能体分别复核架构、语义和验收方法。根据首审补充隐式表的序号与位置、无模块前缀的状态和标志、恰好 4 MiB、原始追踪和单包求值使用同一步数上限等检查。[适配测试](../internal/verify/m11_adapter_wbtest.mbt)共十二项。仓外逐一改错表头、接口通配、诊断优先级、多表序号、文件上限、左右选择、执行顺序、链尾计步、恰好用完步数和源端口，十次均由预期用例检出，变异前后各通过 12/12。
- **本机**　Windows RC3 全目标严格检查通过。调试与发布各通过 Wasm 421、Wasm GC 373、JS 384、Native 410 项。Wasm 覆盖率 5,759/6,042（95.32%）。README 独立调用、`moon info`、`moon fmt` 和根接口历史比对通过。远端三平台及 Pages 按推送后的同一 SHA 核验，最终结果与运行链接随交付回复提供。
- **后续**　M11.5 需结合独立参考逐包核对转换一致性，M11.6 再完成整阶段验收。当前未实现双侧分区和范围等价判定。没有外请评审、运行内核试验、改动配套仓或发布版本。

## 2026-12-28（UTC） · Codex · M11.1 架构复核与 M11.2 语义验收

用 `gh` 建立 [M11 #17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17)，逐项更新至 2/6，保持开放。核对工作区和远端基线均为 `0d7289b`，保留上轮未提交的交接与日志。[规范](m11.md)、[路线图](../ROADMAP.md)、[验证总览](VERIFICATION.md)及中英文首页区分现有能力和待实现的双策略比较。

- **M11.1。** 追查文件入口、解析器、规则顺序、单包追踪、M8a 和 M8b。现有分区器仅包内可见，后续优先在 `internal/verify` 复用。裸片段也可能有已提交的表，显式表头要核对同一原文的词法位置。
- **M11.2。** 固定 IPv4 TCP 单入口的输入、错误、未知、来源和预算。新增[四项 MoonBit 基线](../internal/verify/m11_baseline_wbtest.mbt)。另以 Wasm CLI 逐项核对六包 A/B、B/A、A/C 和三版各两项范围要求。A/B 仅最后一包改变动作，A/C 四包仅路径不同。所有样例归入已见回归。
- **交叉审查。** 三位子智能体分别检查依赖与接口、输入与证据、手算预期与预算。首审指出多表诊断的原序号、最后一个闭区间和两种限额同时触发时的归因不够明确，测试也未锁定逐侧步数。修订规范和断言后，三位均复审通过。临时副本分别改错差异包序号、前缀累计步数、停止列及两步上限，每次恰有一项失败，恢复后 4/4 通过。未另请外部评审，本轮不涉及生产求解逻辑。
- **Windows RC3。** 仓外副本严格检查通过。调试和发布各通过 Wasm 409、Wasm GC 361、JS 372、Native 398 项。覆盖率 5,600/5,873（95.35%）。README 独立调用、`moon info`、`moon fmt`、七份接口检查及根接口历史比对通过。临时副本仅生成接口首行注释变化。
- **范围。** 未改生产代码、生态仓、版本或根接口，未启动内核试验。未提交或推送，未在 macOS、Linux、Pages 验收本轮改动。下一项为 M11.3 内部表示。

## 2026-12-28（UTC） · Codex · 四仓规划复核与双策略比较的验收建议

与一位子智能体独立审阅四仓后讨论推进顺序。[交接](../agent.md#季度赛与配套项目)已区分已发布的包、源码联动和候选能力。按维护者安排，Moon-Nftcheck 的下一轮工作留到 2027 年 1 月。参照[章程第 4.2 节](https://bxup9uklfcb.feishu.cn/wiki/Dx4Bwd6D1i3GfHkajQCcF7SznEd#VXdkdjgJMokzjYxHXorchwYrnv3)与[第六章](https://bxup9uklfcb.feishu.cn/wiki/Dx4Bwd6D1i3GfHkajQCcF7SznEd#doxcn2gngK2YHoEx4NE4trYZ40Y)，季度维护评选与月度共建激励分开判断，一月申报口径待确认。

- **现有能力。** 用 [`0d7289b`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52081769803) 的 Wasm CLI 在临时副本中将 [SSH 放行规则](../examples/compare/after.v4#L8)的来源从 `/24` 缩为前半个 `/25`。原四包完全相同。枚举 256 个源地址，128 项裁决改变，首个为 `192.0.2.128`。补回后半段后，裁决变化归零，128 项仅路径改变。[Playgrounds 的策略入口](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/v0.9.0/bridges/policy/README.md)已有固定目的地址、固定端口和预期动作下的源网段对照。
- **候选验收。** 固定 IPv4 TCP、`filter/INPUT` 默认 DROP、源网段 `192.0.2.10/31`、源端口 42000、目的地址 `198.51.100.20`，目的端口 65533–65535。A 只放行该源网段的 65534–65535。B 在前面增加一条仅丢弃来自 `.11`、目的端口 65535 的规则。C 把 A 的放行拆为两个 `/32`。对整个范围分别要求全放行、全丢弃，三版的 `verify` 均报违反。逐一列出六包用 `compare` 核对，A/B 仅上述一包改变裁决，交换左右后动作对调。A/C 六包裁决相同，四包路径不同。该样例已见，只能作回归。
- **建议。** 首先让主仓只凭两份策略和范围找出可重放的反例。只有非空范围全部覆盖、两侧裁决均确定且一致，才报告范围内等价。没有反例且仍有未知时保留未判定区域。建议用独立小域穷举验证，再由 Playgrounds 消费结果。未实现或测试新求解器。
- **验证范围。** 已核对上述远端基线的 Windows、macOS、Linux 与 Pages 全绿。Windows 临时副本用 RC3 通过严格检查、默认测试、四后端调试及发布测试（各为 Wasm 405、Wasm GC 357、JS 368、Native 394），覆盖率 5,600/5,873（95.35%）。`moon info`、`moon fmt` 和七份接口检查通过，仅临时副本的生成接口首行注释变化。只更新主仓交接与本日志，未改配套仓、运行内核试验、提交或推送。

## 2026-12-27（UTC） · Antigravity · 升级本机工具链至 RC3 并更新中英文 README 口径

按维护者要求，将本机 Windows MoonBit 工具链升级至官方最新稳定版 `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`（与远端三平台 CI [`647faa3`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52054879017) 一致），同步将[中文](../README.md)与[英文](../README.en.md) README 的验证工具链说明从 `moonc v1.0.0-rc1` 更新为 `moon 0.1.20261218` / `moonc v1.0.0-rc3`，并更新[交接](../agent.md#接手状态)。

- **本机验证（Windows · `moonc v1.0.0-rc3+59b6157b9`）**：全目标严格检查（`moon check --target all --deny-warn`）、默认与跨目标测试（`wasm` 405、`wasm-gc` 357、`js` 368）、README 命令行示例、`moon info` / `moon fmt` 与 `scripts/check_interfaces.py` 均通过；恢复 RC3 自动改写的 `.mbti` 头部注释，保留 `pkg.generated.mbti` 与 `a91052c` 逐字节一致。
- **范围**：仅更新文档，不改动 MoonBit 源码、公开接口或 `v0.3.0` 标签。推送后按最终 SHA 核对三平台检查与 Pages 部署，结果随交付回复提供。

## 2026-12-27（UTC） · Codex · 提交并部署验收捷径

维护者已授权提交并推送下述演示到主仓 `main`，由原有 [检查工作流](../.github/workflows/stable_check.yml) 部署工作台。提交前核对本地与远端均为 `e345e79`，复查 11 个文件及 GIF 摘要，全目标严格检查、405 项默认测试和 README 独立调用通过。子智能体复核了单版初始载入、切换与草稿保护。保留主库和扩展的现有版本。推送后以新 SHA 核对三平台、Pages、线上动图和网页定位，最终结果随交付回复提供。

## 2026-12-27（UTC） · Codex · 评委 3 分钟验收捷径

[中文](../README.md)和[英文](../README.en.md)首页用同一个管理网 SSH 包串起[网页工作台](../web/README.md#评委-3-分钟验收捷径)与 VS Code 盾牌。点击首页链接或动图直接打开 `#demo`，工作台也能从顶栏或「使用说明」启动。沿用双版对比的四个包和原有计算结果，只在演示中预选第 4 包。普通「双版对比」仍从第 1 包开始。首次载入才读取片段，已改动的双版输入保留替换确认。复审修复了深链首次「从单版载入」可能复制空文本，以及快速切换打断内置示例后无法继续的问题。

用 Playwright 录制本地构建页面，在独立 VS Code 配置中安装 [Playgrounds v0.8.0 试用包](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.8.0) 内的 VSIX，自动采集盾牌打开回放报告、展开第 4 条和两次定位的画面。核对网页与试用包的规则和查询，首次分歧为第 6 行，旧版第 6 行、新版第 8 行均放行。截取操作区域，添加字幕、点击标记和行框，合成[循环 GIF](images/ssh-replay.gif)（1152 × 536、56 帧、24.23 秒）。两份首页共用该文件，离线 HTML 不加载动图。核对下载链接、安装锚点、动图逐帧解码和中英文首页本地预览。

本机 Windows 通过全目标严格检查、405 项默认测试、README 独立调用、`moon info` 和 `moon fmt`，无 MoonBit 源码或接口变化。工作台构建、7 项拓扑测试、14 组词法、62 份单版和 36 份双版对照、断网 Chromium、静态子路径、9 项变异脚本测试及 10/10 项网页变异检查通过。另查 320 至 1920 像素的 28 种宽度，单版和双版无页面横向溢出。未在 macOS、Linux 或线上部署环境复测本轮改动。基线 [Actions #77](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51979114703) 已核对，提交部署单独记录。

## 2026-12-26（UTC） · Codex · 从主仓进入 Playgrounds

在[中文](../README.md)和[英文](../README.en.md)首页导航表的浏览器入口下方增加 [Moon-Fwcheck-Playgrounds](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds) 和 [VSIX 安装指南](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds#第一次用先装-vs-code-扩展)，方便从主仓直接找到扩展和试用示例。已核对两份 README 的表格、目标仓库响应及 GitHub 渲染后的章节锚点。全目标严格检查、默认测试 405 项、README 调用示例、`moon info` 和格式检查通过。仅修改文档，未重测扩展。推送后核对同一提交的三平台检查和 Pages。

## 2026-12-26（UTC） · Codex · 静态修补提交验收

维护者授权将下述修补提交并推送到 `main`。提交前核对本地与远端均为 `d33ec01`，交付范围为采集和验证脚本、离线测试及文档。保留 `v0.3.0` 标签。推送后的三平台结果、Pages 部署、完整 SHA 和运行链接随交付回复提供。

## 2026-12-26（UTC） · Codex · 修补读表失败、计数缺失和示例基线覆盖

复核 [`d33ec01`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/d33ec0145f3e71ff02064b83cf4f1e3928895d4d) 后，按维护者要求只做静态修补。[Actions #75](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51918458992) 对应修补前的主仓。未更改 MoonBit 核心、公开接口、版本或原始观测文件。

- **读表和计数**　新探针保存加载前、发包前后各次读表的退出码和标准错误，读取失败立即中止该条查询。两套复核共用 [计数表解析器](../benchmarks/probe_evidence.py)，严格核对表头、结束标记、逐条计数、链声明和非 INPUT 策略计数。源规则仍可省略计数。
- **旧记录**　原 `c4e0812` 的 496 条试评及校准记录和 13 个示例查询均未保存读表退出码。按 LF 固定原环境文件（含两轮摘要）及整个 `kernel.json` 的 SHA-256，仅对这些原件提示退出码未知。未补写成功状态。新记录核对当前采集脚本和解析器摘要。
- **写入保护**　任何查询失败、接受性检查缺失或退出码异常都会阻止发布。示例采集器在同目录临时文件上复核完整记录，再原子替换 `kernel.json`。[离线测试](../benchmarks/test_probe_evidence.py)用模拟结果检查失败时旧文件不变。
- **本机验证**　Windows，MoonBit RC1、Python 3.12.6。严格检查和默认 405 项通过。调试版与发布版各通过 Wasm 405、Wasm GC 357、JS 368、Native 394 项。独立临时副本覆盖率 5,600/5,873（95.35%）。`scripts/check_m10.py` 通过 15 项 MoonBit 脚本测试、9 次演练、240 个查询回放、两轮计数复核和 6 项新回归。`benchmarks/baseline/check_baseline.py` 通过 13 个查询及 7 份文件对照。`moon info`、`moon fmt`、七份接口检查与 `git diff --check` 通过。
- **范围**　未启动真实内核采集、未发包、未更改防火墙。新采集路径仅做模拟验证，后续如需重新采集，须单独取得授权并保留历史原件。

## 2026-12-26（UTC） · OpenSeek · 安装 Batfish 0.36.0 并抽测示例

维护者授权自行下载并安装工具，按上一轮老规矩（两个新子智能体：测试、反驳，往返至 OK）补充 Batfish 实测后推送。上一条日志中“环境无 Java/Batfish”是上一轮历史状态，本轮已改变。

- **安装（仓库外）**：Temurin JRE 21.0.13.1 解压到 WSL `/home/miku/jre21`；Batfish allinone 0.36.0 取自社区仓库 `bigthomas12123/batfish-allinone` 的 commit `3de65d6365842bad290d7f8b20108358f7f86e55`（2026-11-21；README 声称基于官方 commit `bd675b560bb01e0db9260b7d55175ddb7ed2f93b` 构建，jar SHA-256 `c72669b4f617954df76e9f1af6fd3a7420b1933c274aae234c9555c77ae442a6` 与 README 一致；本机核对但未独立复现构建）；PyBatfish 2026.9.17.3748 安装到 scratch 目标目录（Windows Python 3.12.6）。WSL2 服务 `127.0.0.1:9996`，`/v2/version` 返回 `{"Batfish":"0.36.0","api_version":"0.0.0"}`。仓库未新增脚本、快照或二进制。
- **抽测（临时，原始输出与快照未入库）**：用 `hosts/<name>.json`（`iptablesFile` + `hostInterfaces.eth0`）+ `iptables/<name>.iptables` 快照测试 `ai-order.v4`、`compare/after.v4`、`dual-stack.v4/v6`。`fileParseStatus`：3 份 IPv4 示例 PASSED；`dual-stack.v6` 用 IPv6 接口前缀时 host FAILED，改 IPv4 前缀后两项 PASSED 但查询异常、无可比结果。`testFilters` 对 11 个 IPv4 查询：按动作/裁决 8/11 一致（after 4/4、dual-v4 3/3、ai-order 仅管理网 SSH 一致但命中第 8 行而非第 6 行）；按外部基线 §1 的裁决+停止行口径 7/11。`ai-order` 第 6 行 `-m multiport` 在 Batfish 0.36.0 的 `IptablesParser.g4` 未建模（整行丢弃），导致 Redis/HTTPS/网段外 SSH 三个动作不同；`initIssues` 的 `Convert warning (unimplemented): Do not support complicated iptables rules yet` 来自 `HostConfiguration.simple()`（默认 DENY 等），不能归因于 multiport。`filterLineReachability` 在 3 份示例返回 0 行（ai-order 第 6 行丢弃后第 7/8 行可达，0 行自洽，不与 FW001/FW002 直接对比）；合成两条同端口规则快照返回 1 行不可达（`BLOCKING_LINES`）。
- **文档**：`docs/baseline.md` §4 的 Batfish 行改为“本环境抽测”，新增“Batfish 本环境抽测记录（2026-12-26）”（版本/来源/未入库声明/比较口径/结论）；同步更新 `docs/VERIFICATION.md`、`docs/CONTRIBUTIONS.md`、`docs/ecosystem.md`、`agent.md`；上一轮开发日志条目保留为历史。
- **子智能体**：第一轮新的测试与反驳各指出必须修改项（§4 适用范围仍只写翻译/语法检查、解析 3/4 与 v6 改用 IPv4 前缀 PASSED 矛盾、8/11 未限定只比动作而含停止行应为 7/11、initIssues 告警误归因 multiport、filterLineReachability 0 行误读、旧“未与第三方比较”句、缺新日志、社区构建未保留“README 声称/未独立验证”限定、raw 输出未入库未声明、§4 末尾仍写“若继续对比”等），全部修正；第二轮新测试/反驳复核仅剩 `agent.md` “本页 §1”指代与日志占位、§4 引言“本环境实测”措辞等文字项，均已修正，无实质性异议。
- **验证**：本轮仅文档变更；推送后按最终 SHA 核对三平台和 Pages，链接随交付回复。

## 2026-12-26（UTC） · OpenSeek · 外部基线补充成熟工具横向定位对照

维护者要求在 [docs/baseline.md](baseline.md) 直接追加成熟静态分析/策略工具的 Markdown 对照表（不新增 Python），并另起两个新子智能体（测试、反驳）往返挑刺至 OK 后推送。

- 在 [docs/baseline.md](baseline.md) 追加“## 4. 与成熟工具/策略工具的横向定位对照（非基准）”：Moon-Fwcheck、Batfish/PyBatfish、iptables-translate/iptables-restore-translate、nft、iptables-restore --test/真实内核；同时修正适用范围、CRLF 归一说明和互操作性边界，并更新 `agent.md`。
- 本环境实测（WSL2 Ubuntu 24.04.5 LTS，iptables/ip6tables 1.8.10 nf_tables，nftables 1.0.9）：单条 multiport 规则翻译退出 0；7 份示例直接翻译 6/7 退出 0（工作副本 `examples/path/ingress.v4` 为 CRLF，报 `table name 'nat\r' invalid`），按 LF 归一后 7/7 退出 0；翻译产物 7/7 通过 `nft -c -f`（`unshare -Urn` 非特权 netns）；`nft -c -f` 直接读原始 `examples/ai-order.v4` 报语法错误。环境无 Java/Batfish，未下载未运行，表中明确标为公开文档口径；不声称与 Batfish 的裁决或性能对比。
- 子智能体来回：第一轮测试与反驳各指出必须修改项（退出码漏 1、单表/选表与输出格式写法、适用范围与第 4 节冲突、Batfish 负向断言未实测、CRLF 归一说明、`ip6tables-restore-translate` 命名、互操作性措辞等），全部修正；第二轮测试只指出“13 个示例”应作“13 个查询”，已改，反驳回复 OK。
- 验证：仅文档变更（`docs/baseline.md`、`agent.md`、本日志）；推送后按最终 SHA 核对三平台与 Pages，链接随交付回复。

## 2026-12-26（UTC） · OpenSeek · CI 实时覆盖率、M10.2 原始探针入库与外部内核基线

维护者要求补充实时覆盖率、把 M10.2 的 240 组内核探针随仓库提交并做外部基线实测。本轮不改 MoonBit 核心、公开接口、示例规则或版本号。

- **实时覆盖率**　新增 [scripts/check_coverage.py](../scripts/check_coverage.py)：先 `moon coverage clean`，再运行 `moon test --enable-coverage` 并严格校验测试汇总存在且全部通过（当前 405 项；缺少总计行、0 项或失败均报错），最后用 `moon coverage report -- -f full_summary` 读取刚采集的数据并解析 `Total: covered/total`，要求不低于 95.0%；`report` 不重跑测试，避免把失败测试仍退出 0 的 `moon coverage analyze` 用作判据。[stable_check.yml](../.github/workflows/stable_check.yml) 的 Linux 任务每次运行它。在 `c33e4ce` 的仓库外干净副本实测 **5,600/5,873 = 95.35%**（405 项测试全部通过），替换文档中旧基线 `5,597/5,873`。本机主工作区的 `_build/release/private-staging-check` 没有读取权限，故本地在干净副本测量；CI 为全新检出。
- **M10.2 探针与原始记录入库**　在相同的 WSL2 环境（Ubuntu 24.04.5 LTS、内核 `6.18.54.1-microsoft-standard-WSL2`、iptables/ip6tables 1.8.10 nf_tables、nftables 1.0.9）以非特权用户（uid 1000）运行 [benchmarks/m10/probe/probe.py](../benchmarks/m10/probe/probe.py)：每个查询一个全新 `unshare -Urn` 用户和网络命名空间，隔离前提、地址/路由、`restore --test` 和发送结果不符即记错并在全部完成后非零退出；核对加载规则（归一 `iptables-save` 补写的 `-m tcp`/`-m udp`），读前后 `iptables-save -c` 并只发送一个 TCP SYN / UDP 数据报；探针不接收人工预期或模型裁决（校准 id 为 `calibration-01`…`08`）。提交了 `round1.jsonl`、`round2.jsonl`（每轮 8 个校准对照 + 240 个查询，逐条含完整前后计数表）、`environment.json`（不含主机名）与 [verify_probe.py](../benchmarks/m10/probe/verify_probe.py)。`verify_probe.py` 从原始计数表离线重算 8 个校准和 240 个查询的裁决、命中行和终止行，核对隔离前提、精确五元组 guard、规则文本、两轮一致和原观测摘要，并拒绝 11 类损坏记录；[check_m10.py](../scripts/check_m10.py) 末尾运行它。240 个查询的裁决、终止行、命中行集合两轮一致并与原观测摘要相同：98 ACCEPT / 142 DROP，主样本与配对组各 49/71。
- **外部基线**　新增 [benchmarks/baseline/](../benchmarks/baseline/)：`manifest.json` 固定 4 份示例、13 个回环可达 `filter/INPUT` 查询和 7 份规则文件；`probe_examples.py` 复用 M10.2 的 worker 采集真实内核裁决与 `iptables-restore --test` 结果到 `kernel.json`；`check_baseline.py` 从原始计数表重算并核对隔离前提、规则文本、精确五元组 guard、摘要与接受性记录，再运行当前 CLI 对照。结果：13/13 查询的裁决、outcome kind 与停止行一致（10 ACCEPT / 3 DROP），7/7 示例文件被 `iptables-restore --test` 与 `analyze` 同时接受。Linux CI 每次运行 `check_baseline.py`（其中构建 wasm 发布版 CLI）。新增[外部基线文档](baseline.md)并更新 README、README.en、VERIFICATION、CONTRIBUTIONS、m10 文档和本日志。
- **本地验证**　`moon check --target all --deny-warn`、`moon info`、`moon fmt` 通过；`python scripts/check_m10.py` 通过（含 15 项独立脚本测试、离线演练、240 项回放及两轮探针离线复核与自检）；`python benchmarks/baseline/check_baseline.py` 通过（13 查询 + 7 文件 + 自检）；`moon test` 405/405 通过；`check_coverage.py` 在干净副本输出 5,600/5,873 = 95.35%。改动仅涉及 Python/JSONL/Markdown/工作流，未改 `.mbt`、`.mbti` 或 `moon.pkg`。
- **复核修正**　按要求请三名子智能体分别审查 M10.2 探针、覆盖率脚本/CI 和外部基线，并进行了两轮挑刺。已修正：覆盖率脚本先清理数据、改用 `coverage report` 并严格校验测试结果；探针在隔离前提不满足时记错、校准 id 不携带预期、环境记录去除主机名并正确使用 `--pilot`；校验器补上 8 个校准、命名空间 inode 与宿主对照、精确 guard（拒取反与额外条件）、规则文本不变、发送前计数为 0、两轮文件身份和更完整自检；文档同步修正方法描述、边界和出处。两轮复审后复跑全部检查通过。
- **未验证与边界**　外部基线只有 13 个查询、4 份示例，仅限回环可达且无接口匹配的 `filter/INPUT`；`ufw.v4`、`docker-bridges.v4` 与 `path/ingress.v4` 只做了接受性检查；未与第三方静态分析器对比；M9 三例、独立留出集和真实部署仍未完成。重新运行 M10.2 探针会因 `iptables-save` 时间戳产生不同字节摘要。推送后按最终 SHA 核对三平台和 Pages，运行链接随交付回复提供。

## 2026-12-26（UTC） · Codex · M10.2 主分支交付

维护者授权提交并推送。我核对了本地和远端 `main` 的基线均为 `21974c6`，复查了[合成输入](../benchmarks/m10/pilot.json)与[观测摘要](../benchmarks/m10/observations.json)的 SHA-256。此次交付包含试评数据、离线回归和文档，原始记录与内核探针留在本地。保留模块版本 `0.3.0` 和原有标签，不另发版。推送后核对新提交的三平台检查、Linux M10 步骤和 Pages，完整 SHA 与运行链接随交付回复提供。

## 2026-12-26（UTC） · Codex · M10.2 合成双栈回环试评与离线回归

我固定被测版本 [`21974c6`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/21974c6816bbda3e2c5626ae92bb27f3e2fdbf29)，其 [Actions #71](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51882634634) 已通过三平台和 Pages。两个不带项目上下文的 AI 会话各编写五组双栈配置、查询和预期。运行前约定奇数家族选 IPv4，偶数家族选 IPv6，另一栈单独统计。20 份配置初筛均待复核，两个家族的双栈规则字节相同。准备程序改为核对同族相同内容，保留全部输入，固定 18 个不同规则摘要、240 个查询和被测 Wasm。

我按维护者单独授权在全新、无外网的 WSL2 用户和网络命名空间内做[逐包对照](m10-pilot.md)。每轮先做八个校准对照，每个查询单独核对隔离、路由、规则接受情况、前后计数和终止规则或默认策略。两轮各 98 次 ACCEPT、142 次 DROP。120 个主样本和 120 个相关配对查询的裁决、终止行、命中行集合全部一致。没有根据超时推断裁决。首次采集误读了 `trace` 缺少的批量字段，纠正后核对两次原始输出、退出码和标准错误，240 项均一致。八种损坏记录均被复核程序拒绝。

我在 [MoonBit 初筛](../benchmarks/m10/screen.mbtx)排除了试评家族及改名副本，并用[回放脚本](../benchmarks/m10/pilot.mbtx)校验逐包裁决和终止行。按只读复核意见补查双栈缺项和地址类型。Windows RC1、WSL RC2 均通过 15 项独立脚本测试的调试和发布模式、原有离线演练与 240 项回归。Windows 全目标严格检查、405 项默认测试、`moon info`、`moon fmt` 及七份接口比对通过。独立 MoonBit 脚本增加 7,865 字节，仓库 Python 增加 2,924 字节。未改核心、工作流、版本或接口。

仓库保留[合成输入](../benchmarks/m10/pilot.json)和[观测摘要](../benchmarks/m10/observations.json)。本地交付包 `M10-pilot-21974c6.zip` 的 SHA-256 为 `086c778398570dc5c2e7c7fda4605eff65ba015ac95430027e64de8bd3637674`，解压后 23 个文件的摘要和离线复核通过。未提交、推送或发版。后续应由独立保管方封存新来源，排除本批及其派生样例。本批无法覆盖 M9 三例、真实部署或外部留出集。

## 2026-12-26（UTC） · Codex · M10.1 历史检查修复交付

维护者授权提交并推送。我核对了本地和远端 `main` 均为 `f922b00`，确认本次只交付[检查脚本](../scripts/check_m10.py)、[复现说明](m10.md)、[交接](../agent.md)和本日志。保留 `v0.3.0`，不另发版。下条记录列出本地验证结果。推送后按新提交核对三平台检查和 Pages，完整 SHA 与 Actions 链接随交付回复提供。

## 2026-12-26（UTC） · Codex · M10.1 拒绝浅克隆和分叉基线

我核对了本地和远端 `main` 的 [`f922b00`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/f922b00061825b2fd3ad59fff6d2423b37094d1a)，[Actions #70](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51772923800) 的 Windows、macOS、Linux 和 Pages 均通过。针对增量审计 P2-01，我在临时仓库登记中间版本再恢复原版。旧脚本在完整库检出了漏登，在深度为 1 且单独取回基线的副本中却通过了检查。换成分叉分支上的基线也会误通过。

我在[历史核对入口](../scripts/check_m10.py)先排除浅克隆，再确认固定基线是 `HEAD` 的祖先。只将 `merge-base --is-ancestor` 的退出码 1 解释为非祖先，其他 Git 错误继续上报。[复现说明](m10.md#一次复现)补充了恢复步骤。两项回归分别核对具体报错。复跑原始反例后，两种误通过均已消除。在进程内分别模拟跳过两项检查，回归均能检出。

Windows RC1 和 WSL RC2 均通过 Git 回归、11 项独立 MoonBit 测试和进程对照。仍排除 9 个家族的 12 份文件，9 个离线结果没有可比内核证据。Windows 全目标严格检查、405 项默认测试、`moon info`、`moon fmt` 和七份接口比对通过。Python 外围检查与回归增加 1,533 字节，未改 MoonBit 核心、清单、样例或工作流。未提交、推送或发版，阶段一继续暂停。获准推送后按新 SHA 核对三平台和 Pages。

## 2026-12-25（UTC） · Codex 主审 · 修正合并分支的清单漏检，阶段一收尾

我核对了 [`7548731`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/75487310838cff25792368f329dc03b691577c26) 和 [Actions #69](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51770815346) 的三平台与 Pages 结果。审计提出一项条件性 P2。主仓已有的两次清单变更在两种遍历下相同，临时 Git 仓库却能复现分支登记中间版、删除清单并恢复、合并后被默认路径日志漏掉的问题。

我将[历史核对](../scripts/check_m10.py)改为对 `baseCommit..HEAD` 使用 `--full-history`，按拓扑顺序从父提交开始检查。清单不存在时跳过该提交，相同内容只读一次，其他 Git 错误仍会中止检查。[维护说明](m10.md#同一路径更新时如何保留旧版)明确可达范围。新增合并回归要求保留中间摘要时通过，漏登时给出原提交与样例路径。移除 `--full-history` 后，回归按预期失败。

两名子智能体分别复核历史遍历与合并回归。我按复核意见隔离临时仓库继承的 Git 环境，实测指定外部工作区、索引和 Git 目录后均未写入外部目录。Windows RC1 和 WSL RC2、RC3 均通过合并回归、11 项独立脚本测试和进程对照。仍排除 9 个家族的 12 份文件，9 个离线结果没有可比内核证据。Windows 全目标严格检查、405 项默认测试、`moon info`、`moon fmt` 及七份接口检查通过。

本轮 Python 历史核对和测试增加 3,321 字节。未改 MoonBit 核心、样例、清单内容或版本，未扩大评测或另发版本。按[交接记录](../agent.md#接手状态)暂停开发，本次提交号和 Actions 链接随交付回复提供。

## 2026-12-25（UTC） · Codex 主审 · 修正 00229a3 增量审计的三项 P2

我以 [`v0.3.0` 提交 `00229a3`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/00229a37fce219b64696ff517eae9aab92919b41) 为基线。[Actions #68](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51589664420) 的三平台与 Pages 已通过。本次只修订主分支的离线评测和文档，保留原 CLI、公开接口、版本号、标签及发行产物。

- **P2-01**　我在隔离副本复现了前两个修改版裁决互换后总数不变、旧检查仍通过的问题。[进程对照](../scripts/check_m10.py)现在先检查两份四包报告的整数索引与顺序、唯一的双桥未判定记录，再按 9 个 ID 对照手写结果和 `offline` 标记。6 个负例覆盖裁决交换、记录换序、布尔索引、重复、缺项和多项。三次 CLI 调用仍得到 6 次 ACCEPT、2 次 DROP、1 次未判定，可比数为 0，正确率和可判定比例均为 `null`。
- **P2-02**　[MoonBit 初筛](../benchmarks/m10/screen.mbtx)按路径继承家族，将历史与现行摘要一并排除。[清单](../benchmarks/m10/seen.json)保留 9 个家族、12 份现行文件，历史表初始为空。我在独立 Git 副本连续两次更新同一路径，另补录一个版本，再恢复初版。新旧内容全部命中，删除基线、中间版、仅补录的历史条目或伪造摘要都会失败。[维护步骤](m10.md#同一路径更新时如何保留旧版)说明了来源提交和回退方式。
- **P2-03**　[验证总览](VERIFICATION.md#技术亮点摘要)区分文件、物理行和名称字段的检查，注明 CLI 与工作台各自的容量限制及命令预算。保留注释和普通参数原有的分词行为。

三名子智能体分别检查采集、历史保留和文档。根据复审，我补查了仅在旧清单历史中出现的版本及来源提交的可达性，并区分报告末尾 LF 的计量方式。三方复核通过。Windows RC1、WSL RC2 和固定 RC3 均通过 11 项独立脚本测试的调试和发布模式及进程对照。Windows 全目标严格检查与 405 项默认测试通过，`moon info`、`moon fmt` 和七份接口检查通过。相对 `v0.3.0`，MoonBit 独立脚本增加 2,659 字节，Python 对照增加 4,015 字节。未封存留出集，未进行内核试验或发布新版本。主分支验收结果随交付回复提供。

## 2026-12-24（UTC） · Codex 主审 · v0.3.0 第一阶段发布准备

维护者要求在 M10.1 后同步文档，并将第一阶段成果发布到 GitHub 和 Mooncakes。我核对了 [M10.1 提交 `a1088692b30696b4b4f43965dbf7e41dccdf80bf`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/a1088692b30696b4b4f43965dbf7e41dccdf80bf) 的 [Actions #67](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51588784798)，Windows、macOS、Linux 和 Pages 均成功。另查 Linux 上的 M9 门禁和 M10.1 离线演练，两项均通过。

相对 `v0.2.0`，命令行新增 `trace-path`，工作台增加双版诊断提示，分词修复可能影响旧策略裁决，根包接口保持兼容。我选择次版本 `0.3.0`，同步模块、版本横幅、测试、中英文 README、[发布说明](release.md)、路线图和[交接](../agent.md)。[学习笔记](security-learning-notes.md)保留早期笔记的历史链接，新增三个离线案例。M9 模板沿用已复验的工具提交和摘要。

- **本地验证**　Windows RC1 全目标严格检查通过，调试与发布各通过 Wasm 405、Wasm GC 357、JS 368、Native 394 项。`moon info`、`moon fmt` 和七份接口对照通过，根包公开接口与 `a91052c` 一致。独立源码调用方运行 README 得到 SARIF 2.1.0、`TRACE001`、INPUT 第 3 行 ACCEPT。
- **发行附件**　我扩展[构建验证](../scripts/build_release.py)，从 `0.3.0` 起检查三条范围证明、INPUT 第 8 行放行和第 3 行 DNAT 后 FORWARD 第 9 行放行。已用本地 Wasm 复跑，溯源负例通过。学习笔记的 SSH 副本验证结果为 `0/4`，反例在第 3 行默认 DROP，恢复后为 `0/0`。
- **打包预演**　用干净 Git 文件树运行 `moon package --list`、`moon package` 和 `moon publish --dry-run`。候选包中七份 `moon.pkg` 齐全，253 个文件与归档逐字节一致，未混入本地外审原稿或验收目录。正式发布从最终提交重新打包，先核对三平台和 Pages，再回验 GitHub 四个附件及 Mooncakes 独立安装。最终 SHA、运行链接与发布结果随交付回复提供。

本阶段保留 [M10.1](m10.md) 的离线边界，尚无独立留出或内核正确率。暂停功能开发，两个下游仓库尚未创建。

## 2026-12-24（UTC） · Codex 主审 · M9 与 M10.1 分阶段交付

我按维护者要求先将 M9 的手动接入、外审修正与回归单独提交到主仓 `main`，再交付 [M10.1](m10.md)。M9 提交 [`28fff3701cc0577f8701147b26e5d57a3dc366bc`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/28fff3701cc0577f8701147b26e5d57a3dc366bc) 的 [Actions #66](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51587538083) 已通过 Windows、macOS、Linux 和 Pages，Linux 的 M9 接入回归成功。我在与该提交文件树一致的干净副本中通过全目标严格检查、405 项默认测试、10 组门禁、27 项报告与退出码负例、2 项构建负例和 1,285 处相对链接检查。外审原稿和验收归档留在本地。

我在 Windows 复跑了 M10.1 的初筛与统计脚本，调试和发布各 9 项测试通过。[进程对照](../scripts/check_m10.py)按 9 个家族排除全部 12 份开发文件。9 次离线调用产生 6 次 ACCEPT、2 次 DROP 和 1 次未判定，没有可比内核观测，正确率和可判定比例均为 `null`。`moon info`、`moon fmt`、独立脚本格式与接口检查通过，七份接口无变化。中英文 README 和[验证总览](VERIFICATION.md)区分 M9 的测试数和 M8c 的覆盖率。

本阶段功能开发到 [M10.1](../agent.md#接手状态)为止。独立留出集尚未封存，未进行内核试验。两个[配套项目](ecosystem.md)均未建仓，计划在 2027 年 1 月初维护者恢复工作后再推进。维护者随后要求在核对 M10.1 三平台与 Pages 后单独整理文档并发布 GitHub 和 Mooncakes 版本。

## 2026-12-24（UTC） · Codex · 季度评选与下游复用证据

我核对了[赛事章程](https://bxup9uklfcb.feishu.cn/wiki/Dx4Bwd6D1i3GfHkajQCcF7SznEd)第 4.3 节、[上季官方评分表](https://github.com/moonbitlang/Hackathon2026/blob/9d9c17a92d0b7e285f7ebb61df68f5c1849d732f/src/App.tsx#L789-L796)及[本期赛程](https://moonbitlang.github.io/Hackathon2026/#awards)。四项各 25 分的表明确标注 8 至 10 月。当前赛季度为 2026 年 11 月至 2027 年 1 月，未确认沿用原权重。生态增量可用外部基线、实际场景、采用或独立验证说明。

我查阅 Mooncakes 公开模块元数据与[已发布的根包](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.2.0)，对照 [MoonPolicyProof](https://github.com/hutingyu-nuist/moonpolicyproof)、[MoonCap](https://github.com/usagi-star/mooncap) 和[候选配套项目](ecosystem.md)。元数据检索不能证明生态内没有同类实现。建议先验证一个下游能独立安装、调用并复现结果，再判断第二个场景是否增加新的复用证据。两项均不单独申报。只更新交接与日志，未创建仓库、修改实现或推送。

## 2026-12-24（UTC） · Codex 主审 · M9 手动模板收口与 M10.1 离线演练

我按维护者认可的方向结束 M9 本轮评审，转到 [M10 独立评测](m10.md)。三名智能体分别只读核对样本谱系、统计反例和独立脚本的工具链兼容性。我登记[已见清单](../benchmarks/m10/seen.json)，用 MoonBit 实现[整族初筛](../benchmarks/m10/screen.mbtx)、[统计演练](../benchmarks/m10/score.mbtx)和 9 项测试。另写[过程对照](../scripts/check_m10.py)核对 Git 基线摘要并调用实际 CLI，在主仓 Linux 检查增加离线步骤，更新中英文 README、路线图、验证总览与[交接](../agent.md#m10-独立评测)。

11 份规则文件和 1 份模板按 9 个开发家族全部排除。工作台前导零例与相似的双栈管理样例保守归组。清单只登记独立文件，改名后再改动内容、内联测试和生成器派生样例还须人工追溯。用 A/C 各四包和双桥未知条件执行 9 次，模型分别给出 6 次 ACCEPT、2 次 DROP 和 1 次未判定。没有内核观测，可比数为 0，正确率和可判定比例均为空值。另用合成数据确认 100 项可比、60 项确定且正确时，确定率为 60%，已判定项正确率为 100%。

Windows RC1、WSL RC2 及固定 RC3 的独立脚本调试和发布测试各 9 项通过，三种环境均通过进程对照。Windows 全目标严格检查通过，调试和发布各通过 Wasm 405、Wasm GC 357、JS 368、Native 394 项，M9 接入回归通过。运行 `moon info`、`moon fmt`、脚本格式检查及接口对照，七份接口无变动。两个文档样例按原文复跑通过。相对 M9 本地版本，独立 MoonBit 脚本增加 13,088 字节，Python 增加 4,704 字节，沿用的语言统计未计入 `.mbtx`。

主仓和演示仓库本轮均未提交或推送。主仓基线 `510dd4b2c1c8c556c5b3bf6670f2654f1805d622` 的[运行 #65](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51557553464)不覆盖本地变更。后续先核实新来源并独立封存留出样本，真实内核对照另获授权。自动 PR 防护与 WASI 审计未启动。

## 2026-12-24（UTC） · Codex 主审 · M9 三份外审处置和固定版本复验

我核对 Sonnet、DeepSeek、Helium 的三份修订稿及首轮复核包，安排三名智能体分别复测报告兼容性、工具链与 MoonBit 边界。三方未报告 P0/P1，详细分歧、依据与保留项见[外审处置](m9-review.md)。旧版会接受的 13 份受损报告在新版均被拒绝，原件仍通过。候选仅提供规则文件，未发现候选能直接替换工具输出的证据。外审原件与首轮 ZIP 均保留。

- **修正**　我更新[门禁脚本](../examples/github-actions/run_gate.py)、[教学模板](../examples/github-actions/firewall-check.yml)和[门禁模板](../examples/github-actions/firewall-gate.yml)，增加[固定 RC3 安装脚本](../examples/github-actions/setup-moonbit.sh)。两份归档校验通过才解包，运行前再核对 Wasm。工作流配置规则路径与静态阈值，默认 `error`。脚本核对追踪与请求、分区几何、预算和报告摘要，区分解析与输入错误，记录总状态和实际退出码。已更新中英文 README、[接入说明](m9.md)、[验证总览](VERIFICATION.md)、[失败记录](ci-failures.md)和[交接](../agent.md#m9-先做什么)。
- **托管复验**　我仅推送四个示例工作流和脚本文件到已授权的私有演示仓库，可信提交 `9fbb8a4a546da5db4702db7ee8bd6c653b83d779`。[教学](https://github.com/Dieci-Faust/Moon-Fwcheck-M9-demo/actions/runs/51582817715)留存 `1/0/4/0`。[收窄版](https://github.com/Dieci-Faust/Moon-Fwcheck-M9-demo/actions/runs/51582822546)仅校验步骤按预期失败，批次 `0/4`，上传成功。[恢复版](https://github.com/Dieci-Faust/Moon-Fwcheck-M9-demo/actions/runs/51583033479)批次 `0/0`，使用同一工具链、Wasm 和要求。三份 ZIP 摘要与 GitHub 一致。按实际 Git 对象和固定 CLI 在 WSL 重建，八份报告逐字节一致，重放全部 30 条追踪，含 11 种不同记录。
- **本地验证**　Windows RC1 全目标严格检查，调试与发布各通过 Wasm 405、Wasm GC 357、JS 368、Native 394 项。WSL RC2 和 RC3 的独立副本通过全目标严格检查与 Wasm 发布 405 项。三种环境均通过[十组接入回归](../scripts/check_m9.py)、27 项报告及退出码负例和两项构建负例。另复测 57 份合法 CLI 输出，包括未选中表、空步骤和两种预算。`moon info`、`moon fmt` 和接口检查通过，七份 `.mbti` 无差异。新版 `_build/m9-acceptance/M9-review-v2.zip` 的 127 份清单文件全部匹配，在独立临时目录复跑通过。未把复核包或外审稿发送到外部。

按原 Git 文件字节口径，相对 `510dd4b` 新增 MoonBit 12,597 字节，Python 26,337 字节，另三种统计语言未变。工作区 MoonBit 约 66.08%（941,502 / 1,424,870），基线约 67.02%。规则解析、分区、裁决和关键测试保持在 MoonBit。主仓本地及远端仍为 `510dd4b2c1c8c556c5b3bf6670f2654f1805d622`，复查[运行 #65](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51557553464)三平台和 Pages 均通过，仅适用于该旧提交。本轮主仓未提交或推送，未改分支保护，未发布、审计 WASI 或执行真实内核试验。主仓后续获准推送时按新提交重新验收。

## 2026-12-24（UTC） · Codex MoonBit 回归 · M9 分区边界与证据复核

我对照三份外审意见和已有范围测试，新增[三项命令行白盒测试](../cmd/main/m9_bounds_wbtest.mbt)，更新[交接](../agent.md#m9-先做什么)。用 16 条 UDP 多端口规则将每次追踪限制在 17 步以内，单独验证分区预算。目的端口 0 至 255 全部符合时退出 0，扩到 256 时退出 3，仅最后一个分区标记 `regionLimit`，没有虚构的裁决或追踪。我也用真实 CLI 核对这两份报告。另一组四个分区恰好覆盖八个地址与端口组合，逐一回放代表包，定位到第 8 行放行的 SSH 反例。额外放行 TCP 5432 时，SSH 要求仍获证，`FW007` 保留在报告内，`error` 与 `warning` 阈值分别退出 0 和 1。

Windows 全目标严格检查及默认 Wasm 405 项通过。新增三项在 Windows Wasm 和 Native 的调试与发布模式、WSL RC2 独立副本的 Wasm 发布模式均通过。Windows 临时副本中逐项改错分区上限（255 和 257）、未裁决原因、来源上界、端口上界、代表地址、反例索引与告警阈值，Wasm 发布版八项均触发指定断言，前后正常对照各通过三项。执行 `moon info`、`moon fmt` 后七份接口未变。本次未修改业务实现或运行托管工作流。

## 2026-12-24（UTC） · Codex 主审 · M9 接入、正反评审与托管验收

我从主仓 `510dd4b2c1c8c556c5b3bf6670f2654f1805d622` 和已有文档改动接手，安排三名同平台智能体分别负责 MoonBit 回归、正向接入和反方审查。我实现[候选门禁](../examples/github-actions/firewall-gate.yml)与[运行脚本](../examples/github-actions/run_gate.py)，修正[教学模板](../examples/github-actions/firewall-check.yml)，并在[主仓 Linux 检查](../.github/workflows/stable_check.yml)增加临时 Git 仓库回归。已同步中英文 README、路线图、[M9 验收](m9.md#托管验收记录)、[验证总览](VERIFICATION.md)、[预期阻断记录](ci-failures.md)与[交接](../agent.md#m9-先做什么)。

- **评审与修正**　正向验收发现接入仓库旧文件会混入工件，要求文件缺失时还会中断另一批。我改用独立输出目录，分别记录两批结果和错误。反方发现只有汇总、丢失追踪或反例的报告仍可被初稿接受。我补入证据、汇总与退出码一致性检查，保留预算耗尽时允许的空追踪。复审用四份托管报告测试了 30 次删改或错误退出码，全部被拒绝。
- **托管验收**　仅按本轮授权创建独立私有演示仓库，推送合成示例及相关工作流和脚本。可信提交 `2a763151b787f45102f57480386cedd884c9fb97` 的[教学运行](https://github.com/Dieci-Faust/Moon-Fwcheck-M9-demo/actions/runs/51574308612)通过。[收窄版](https://github.com/Dieci-Faust/Moon-Fwcheck-M9-demo/actions/runs/51574329569)即使放宽其自身要求，仍被可信要求拦截。已核对工件摘要，按固定工具提交重放第 3 行默认 DROP，完整追踪一致。[修复版](https://github.com/Dieci-Faust/Moon-Fwcheck-M9-demo/actions/runs/51574510606)通过，两个工具构建的 Wasm 及两批要求摘要一致。上述链接仅限有权限的用户。
- **本地复核**　Windows RC1 全目标严格检查、调试和发布测试均通过，每种模式下 Wasm 402、Wasm GC 357、JS 368、Native 391 项。WSL RC2 独立副本的全目标严格检查与 Wasm 发布 402 项通过。两端均通过八组接入回归和受损证据负例。另在 Windows 核对模拟超时、符号链接、缺失路径和字节上限，通过源码调用方及发布溯源负例。已将合成输入、原始工件与正反评审说明整理为本地独立复核包，解压后复跑通过。未提交给其他厂商。

- **兼容性**　Windows 复测 M8b 变异判定单测 11 项、M8b 变异 14 项和 M8c 变异 18 项全部通过，M8c 前后正常对照各 69 项。`moon info` 和 `moon fmt` 后七份生成接口未变。核对本地链接及三个工作流的 YAML。主仓现有 [Actions #65](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51557553464) 的三平台和 Pages 均成功，该运行仅覆盖接手前的 `510dd4b`。

按 Git 文件字节估算，相对 `510dd4b`，MoonBit 增加 6,859 字节，Python 构建、报告核对与进程回归增加 15,635 字节，另三种统计语言未变。MoonBit 约 66.44%（935,764 / 1,408,430），此前约 67.02%。规则分析和裁决继续由 MoonBit 实现，保留独立对照及全部测试。主仓未提交或推送，未在主仓启用接入模板、自动 PR 保护、发布或执行内核试验。主仓下次获准推送时按新 SHA 复核三平台与 Pages。

## 2026-12-24（UTC） · Codex MoonBit 回归 · M9 命令行正向与反向验证

我在 [M9 白盒测试](../cmd/main/m9_wbtest.mbt)中加入四项回归并更新[交接](../agent.md#m9-先做什么)。测试自带精简输入，兼容 M8b 和 M8c 变异脚本只复制源码的临时目录。空行使三条 SARIF 主位置和两条关联位置同步后移，URI 保持不变，双网桥的同类诊断各保留一条。收窄 SSH 来源后逐个核对四包对比与裁决，首条范围反例在第 3 行默认 DROP，完整追踪与单包回放一致。恢复规则后具体包和范围要求均通过。

Windows 全目标严格检查和默认 Wasm 402 项通过，新增四项在 Wasm、Native 的调试与发布模式分别通过。另在独立临时源码副本中逐项注入关联行号未移动、关联 URI 错误、遗漏第二条网桥诊断、逐包分类错误、反例序号缺失、回放步骤缺失和修复后误阻断，Wasm 发布模式下七项均在指定测试失败，前后正常对照各通过四项。执行 `moon info`、`moon fmt`，七份生成接口无差异。WSL Ubuntu 24.04 RC2 的独立副本通过四项 Wasm 发布测试，该环境未找到 Native 需要的 C 编译器。

我另加[接入仓库回归](../scripts/check_m9.py)，用真实示例创建只含合成提交的临时 Git 仓库，分别在 Windows RC1 和 WSL RC2 上通过七种候选变更与一组空要求输入。各对照 15 份完整 JSON 和一次仅含 stderr 的错误，核对命令退出码、提交号及摘要。候选自带的放宽要求单独运行可使三项都获证，门禁仍使用可信版本，发现第 1 条违反并退出失败。独立枚举 16 个范围组合，按代表包回放后再验收修复。另在 WSL 临时副本逐一改用候选要求、允许任一批通过、丢掉 stderr，三次都由对应断言检出，恢复后八组通过。未改 CLI 实现，未执行托管环境验收。

## 2026-12-24（UTC） · Codex · M9 方向评审与门禁反例复现

我核对本地与远端 `main` 均为 `510dd4b2c1c8c556c5b3bf6670f2654f1805d622`，保留接手时已有的交接和日志改动。我请一名独立智能体只读反驳初稿，随后在 Windows 临时目录用教学模板固定的 `9731a8636c3e66c76e550934977cbfff4c2704dd` 工具、`510dd4b` 的示例复核。重复 HTTPS 放行规则时，四包符合但 `warning` 阈值会因 `FW002` 阻断。新增跳往未定义链的 UDP 规则时，默认阈值会漏过 `FW005`。因此[提案](m9.md#建议的开发顺序)改为单独检查候选规则，建议门禁使用 `verify --fail-on error`。同步更新[交接](../agent.md#m9-先做什么)、[路线图](../ROADMAP.md#集成与独立验证)、中英文 README 和教学模板注释，核实工作流执行内容未变。

我复跑教学命令得到 1、0、4、0。空行使三条 SARIF 主位置移到 7、8、9，两处关联位置移到 7，双网桥的两条 `FW008` 分别保留在 14、17 行。[判定表](m9.md#候选规则如何判定)七组输入的两批退出码均符合预期。将 C 第 8 行收窄至 `192.0.2.10/32` 时，静态无发现、四包对比全部相同且四项符合，范围第 1 项却违反。我逐条执行文档命令，重放得到第 3 行默认 DROP，追踪与范围反例完整一致。恢复 C 后四项符合、三项获证。另测未闭合的 NAT 表导致两批退出 2，空要求数组退出 2 且 stdout 为空。

本轮仅改文档和注释。全目标严格检查、默认 Wasm 测试 398 项、独立源码调用方及本地链接检查通过。执行 `moon info` 和 `moon fmt` 后七份接口及 MoonBit 源码无差异，根接口与 `a91052c` 一致。未实现门禁、触发托管工作流、执行内核试验、推送或发版。下一步先下载并核对托管教学报告，再独立验收候选规则被阻断和修复后的两次运行。

## 2026-12-24（UTC） · Codex · 整理接手入口与 M9 验收步骤

我将[接手状态](../agent.md#接手状态)、首次检查、代码入口和[按改动选检查](../agent.md#按改动选检查)前移，分开当前开发与历史恢复。复核远端 `main` 的 `510dd4b2c1c8c556c5b3bf6670f2654f1805d622` 和 [Actions #65](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51557553464)，三平台及 Pages 均成功。线上 HTML 的 SHA-256 与此前同一提交的 WSL RC3 构建记录一致。核实 [#15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) 与 [#16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) 均已按完成关闭，各四项已勾选，移除了过时的开放状态和跟踪提醒。

我在 Windows 临时目录用[四包模板](../examples/github-actions/firewall-check.yml)指定的 `9731a86` 工具与 `510dd4b` 输入复跑四条命令，依次退出 1、0、4、0。核对了 SARIF 相对路径与第 6–8 行、两项裁决变化、原版第 1 和第 3 项违反以及修改版四项符合。下一步是[在托管环境核实上传的报告](../agent.md#m9-先做什么)。本轮未启用示例工作流、修改 Issue、发版或执行内核试验。

仅改交接和日志。全目标严格检查、默认 Wasm 398 项测试和发布溯源测试通过。执行 `moon info`、`moon fmt` 后七份接口未变，根接口与 `a91052c` 一致。已检查交接页内的相对链接及其他文档指向交接页的锚点。

## 2026-12-24（UTC） · Codex · 核验全绿提交并清理 Actions 记录

我逐项核对了 `main` 上 `5a34eb892b5e7cd69573948ac8b649e81a3fa1a3` 的[运行 #64](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51556081029)，Windows、macOS、Linux 和 Pages 均成功。Windows 从该提交重建的 HTML 通过离线浏览器测试，WSL RC3 依次重建 `v0.1.0`、`v0.2.0` 和该提交，产物校验均通过。线上 HTML 返回 200 并包含双版诊断。

按维护者要求清理 Actions 记录，复查仓库的失败运行数为 0，保留 #64 和 Git 提交历史。已移除失效链接，更新[交接](../agent.md#接手状态)。本次仅调整文档，推送后重新核对最终提交的三平台及 Pages。

## 2026-12-24（UTC） · Codex · 修正旧标签在 MoonBit RC3 下的构建

中英文 README 与复审修正已随 `61921df` 推送。Windows 上我从该 SHA 重建发布目录，核对元数据、清单及 HTML，并用 Chrome 跑通离线测试。我与只读复核者分别在 WSL 复现了旧版根包的三处编译告警。

我在 [`07b66a3`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/07b66a3157dffa0846fffe62a52414cedf08b580) 补入构建兼容、范围回归及[发布说明](release.md#从标签构建)。从该提交的干净副本复测，Windows RC1 通过 `v0.1.0` 和 `HEAD`，WSL RC2 通过 `v0.1.0`，WSL RC3 通过两个历史标签和 `HEAD`。均复核了产物的版本、提交、清单及告警设置。未覆盖现有标签目录。

Windows 全目标严格检查、独立源码调用方、JS 与 Wasm 对照均通过，调试和发布各通过 Wasm 398、Wasm GC 357、JS 368、Native 387 项。执行 `moon info` 和 `moon fmt` 后七份生成接口无变化。相对 `61921df`，Python 增加 1,644 字节，其他统计语言未变，MoonBit 为 928,905 / 1,385,936 字节，约 67.02%。未改历史附件或发布新版本。修复与交接一起推送，按最终 SHA 复核三平台及 Pages。

## 2026-12-24（UTC） · Codex · 更新中英文 README 并提交复审修正

维护者授权提交和推送，并要求更新 README。我核对了本地与远端 `main` 的起点 `4d1388e062c9daf92a9ad22f61ee2fab87532b88`，将下方复审修正与[中文](../README.md)、[英文](../README.en.md)说明一起交付。两版都将版本差异放在下载入口旁，补充[实测截图](images/compare-diagnostics.png)、双版输入与输出限制、路径前提、[四包 CI 示例](../examples/github-actions/firewall-check.yml)的退出码和报告文件。已同步[交接](../agent.md)。[M9](m9.md)示例仍为手动使用的模板，单独跟踪托管验收。

Windows 提交前复跑全目标严格检查、调试与发布测试，两种模式各通过 Wasm 398、Wasm GC 357、JS 368、Native 387 项。溯源负例、独立源码调用方、JS 与 Wasm 单版 62 份和双版 36 份对照通过。两版 README 各 123 处相对链接及锚点通过检查，10 个示例代码块逐一相同。Wasm 复跑四包示例得到 1、0、4、0，三条范围要求均获证明，本机和转发查询分别在第 8、9 行放行。执行 `moon info`、`moon fmt` 后七份生成接口核对通过，根接口与 `a91052c` 一致。

按 Git 文件字节估算，相对 `4d1388e`，Python 增加 2,761 字节，JavaScript 增加 2,635 字节，CSS 增加 358 字节，HTML 与 MoonBit 不变。MoonBit 为 928,905 / 1,384,292 字节，约 67.10%，此前约 67.38%。本轮不发版、不改 Issue、不运行内核试验。推送后按新 SHA 核对三平台和 Pages，结果和链接随交付回复提供。

## 2026-12-24（UTC） · Codex 主审 · 复核最新审计修复并补齐验收

我从干净的 `4d1388e062c9daf92a9ad22f61ee2fab87532b88` 接手，组织三名只读复核者分别检查发布流程、词法回归与集成，再复核修正后的差异。我按 GitHub Actions 的任务 SHA 逐项核实了 `9731a8636c3e66c76e550934977cbfff4c2704dd` 的[运行 #61](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51549396555)和 `4d1388e` 的[运行 #62](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51550242622)，两次 Windows、macOS、Linux 和 Pages 均成功。

- **发布与校验。** 旧提交夹具在省略 SHA 时返回成功，新增 CLI 用例先失败。[校验脚本](../scripts/check_release_provenance.py)现要求可信完整 `--commit`，拒绝歧义元数据、异常清单分隔和额外目录。[负例](../scripts/test_release_provenance.py)补入缺摘要与命令行路径。[构建脚本](../scripts/build_release.py)原本在重建 `v0.1.0` 时调用当时不存在的 `compare`，已按版本区分命令，并检查 SARIF 相对路径、第 6–8 行及两版 `verify` 的退出码与逐项状态。标签和源码 SHA 分目录保存。按[发布说明](release.md)在当前检出使用新工具，另用旧标签的测试验收旧版页面。
- **词法回归。** 先前 `trace-path` 只测 LF，停止列只做内部对照。[共享样例](../examples/tokenization-cases.json)改用两种缩进，所有入口核对第 2 或 3 列。入站路径复用包与模板，补三行 NAT 前缀。双版词法样例并入常规 JSON、SARIF 与 JS 对照，`--reference-only` 重新只跑单包。中英文 README 还区分了 MoonBit 的 `col`、`len` 和 JSON 字段名。
- **双版诊断。** 新浏览器测试复现了未选中表含 `PARSE006` 时仍只显示「对比完成」的旧问题。[工作台](../web/compare.js)按侧显示整份文件的解析错误和静态诊断数量，点击定位该类首条诊断。按[七行样例](../web/README.md#验收双版诊断)实测默认四包路径相同，左侧第 3 行可定位，改正后提示消失。没有改动 MoonBit 裁决或报告格式。
- **四包示例。** [工作流](../examples/github-actions/firewall-check.yml)把工具固定到 `9731a86` 的完整 SHA，读取触发版本的输入，保存原策略违反报告，失败时也尝试上传已有报告。WSL 独立副本执行 YAML 的 shell 步骤，四条命令依次退出 1、0、4、0。原版第 1、3 项违反，修改版四项满足。规则首行插入空行后，三条 SARIF 定位全部后移一行，URI 不变。

Windows 全目标严格检查通过。调试和发布分别通过 Wasm 398、Wasm GC 357、JS 368、Native 387 项。Native 与 Wasm 对照双版 36 份、策略验证 28 份及另外 14 个词法用例、入站路径 92 份。每端全程重放 91 组、过滤段 52 组，16 MiB 临界与多一字节均通过。18 项 M8c 变异全部检出。JS 与 Wasm 单版 62 份、双版 36 份一致。图布局 7 项、离线 Chrome、项目子路径、工作台变异判定单测 9 项及 10 项变异通过。源码调用方、命令行示例、`moon info`、`moon fmt` 与七份接口核对通过，根接口与 `a91052c` 一致。

Windows 与 WSL Ubuntu 24.04 在独立副本通过溯源负例和 `v0.1.0`、`v0.2.0`、`4d1388e` 的发布构建。Windows 另重建 `9731a86`，确认旧版不能通过开发版 SHA 校验，并通过 `v0.2.0` 自带的源码、示例、对比、验证与浏览器测试。WSL 另通过 Wasm 发布版的 M8a、M8b 和 M8c 检查。发布构建只使用已提交的归档，当前工作台另从工作区构建。原有本地附件未覆盖。

已更新[交接](../agent.md)。本轮等待维护者验收，未提交、推送、部署、发版或操作 Issue。以上远端结果仅对应接手前的提交。本地没有运行 macOS、托管 Actions 的上传步骤、真实内核试验或完整性能基准。

## 2026-12-24（UTC） · OpenSeek · 修复增量审计 208a216 的问题

处理审计文档 `audit_20261224_208a216.md`：0 P0；P1-01（正式版与开发版同号产物差异与产物溯源）、P2-01（共享词法跨入口回归），并修正结论中再次点名的 README 行宽/列坐标口径冲突。

- **P1-01 产物溯源**　未发布新补丁版本，保留历史 `v0.2.0` 附件，按“固定修复后源码 SHA + 产物溯源”落实：新增 [scripts/check_release_provenance.py](../scripts/check_release_provenance.py) 校验 `build.json` 的完整 commit/version 与 `SHA256SUMS` 及文件集合；[scripts/test_release_provenance.py](../scripts/test_release_provenance.py) 用旧提交、错误版本、篡改文件、错误/缺失/重复摘要、缺失/额外文件夹具断言拒绝；[scripts/build_release.py](../scripts/build_release.py) 冒烟门禁扩展为 `analyze`/`trace`/`compare`/`verify` 与溯源核对；CI Linux 步骤执行溯源负例与 `build_release.py HEAD`。[docs/release.md](release.md)、[docs/m9.md](m9.md)、README 中英文版和 [Actions 示例](../examples/github-actions/firewall-check.yml) 明确不得只凭 `--version` 返回 `0.2.0` 判断修复版。
- **P2-01 共享词法回归**　新增唯一共享表 [examples/tokenization-cases.json](../examples/tokenization-cases.json) 与读取器 [scripts/tokenization_cases.py](../scripts/tokenization_cases.py)；[check_m8a.py](../scripts/check_m8a.py)（compare）、[check_m8b.py](../scripts/check_m8b.py)（verify）、[check_m8c.py](../scripts/check_m8c.py)（trace-path，删除重复字面表）、[check_web.py](../scripts/check_web.py)（JS 桥）读取同一表，在 LF/CRLF 下分别断言独立预期（裁决、outcome、停止行列、分类/状态）。
- **口径冲突**　README.md、README.en.md 与 [docs/ARCHITECTURE.md](ARCHITECTURE.md) 明确物理行正文按 UTF-8 字节、单行至多 10,238 字节（首行计入可选 BOM，行尾不计），源位置 `SourceSpan.column`/`length` 按 Unicode 码点计。

检查：`moon check --target wasm --deny-warn` 通过；`moon test` 398 项通过；`moon fmt` 无差异；全仓库 27 份 Markdown 共 1,107 处本地链接无缺失；修改的 Python 脚本 `py_compile` 通过；`test_release_provenance.py` 通过；`build_release.py HEAD` 冒烟与 `check_release_provenance.py` 核对通过；`check_m8a.py --release`（含 7 个 LF/CRLF 词法 compare 用例）、`check_m8b.py --release`（28 份报告与 14 个词法 verify 用例）、`check_m8c.py --release`（84 份报告/回放与 45 个过滤段）、`check_web.py`（62 份单版、22 份双版与 14 个词法桥接用例）通过。上轮跟踪项“web 双版诊断提示”本次审计未展开，未改动对应前端文件；未运行全目标发布测试、Playwright 浏览器验收、变异与基准脚本，未发布新的正式版附件。修复提交 `9731a8636c3e66c76e550934977cbfff4c2704dd` 已推送至 `main`（远端 `refs/heads/main` 已核对）；GitHub API 对本出口限流，尚未取得该 SHA 的精确 run 链接，缓存绕过后的 shields `main` 工作流徽章显示 passing，待限流恢复后补记。

## 2026-12-24（UTC） · OpenSeek · 修正技术贡献文档的审计链接

修正 [CONTRIBUTIONS.md](CONTRIBUTIONS.md) 第 2 节验证段落的错误引用：原写作 `[M8b 审计](m5-audit.md)`，链接文字、目标与正文均不匹配。现改为 [M5 审计](m5-audit.md) 与 [2026-12-21 功能与回归审计](audit-86319e1.md)；入口上下文丢失、自定义链误作入口和跨入口缓存隔离来自后者，M5 审计也记录了非法内置链上下文与跨入口去重问题。同步在 [agent.md](../agent.md) 状态段注明。

检查：本地链接核对无缺失；`moon check --target wasm --deny-warn` 通过；`moon test` 398 项通过；`moon fmt` 无差异。本轮仅改文档，未重跑全目标发布测试、浏览器验收、Python 进程对照、变异与基准；推送后按最终 SHA 核对三平台与 Pages。

## 2026-12-24（UTC） · OpenSeek · 清理低增量文档并补齐架构、攻关与自动化入口

按维护者要求删除剩余价值较低的两份记录：`docs/security-learning-notes.md`（695 行学习笔记，示例与 README 重叠）和 `docs/ui-exploration.md`（一次性 UI 探索记录，关键交互已在 `scripts/test_web.cjs` 回归）；同步移除 README、README.en、web/README 中的链接。新增 [架构与关键不变式](ARCHITECTURE.md)（分层、模块职责、关键不变式、阅读顺序）、[技术贡献与攻关](CONTRIBUTIONS.md)（五项攻关的问题/方案/取舍/证据）和 [GitHub Actions 示例](../examples/github-actions/firewall-check.yml)，在 README 中英文版增加“自动化与 AI 代理”说明；修正顶部“Linux 6.8 源码核对（未加载内核）/外部审计摘要”措辞，并在 [VERIFICATION](VERIFICATION.md) 注明数字对应 `518ee12` 及其后的文档提交。中英文 README 顶部都加入架构入口，英文版注明工作台界面与细节文档仍为中文。

检查：核对 11 份主要文档共 578 处本地链接，无缺失；`moon check --target wasm --deny-warn` 通过；`moon test` 398 项通过；`moon fmt` 无差异，`.mbti` 无变化。本轮仅改文档与示例 YAML，未运行全目标发布测试、浏览器验收、Python 进程对照、变异与基准，也未执行 `moon info`（未改 MoonBit 源码）；推送后按最终 SHA 核对三平台与 Pages。

## 2026-12-24（UTC） · OpenSeek · 新增英文版 README

我新增完整英文入口 [README.en.md](../README.en.md)，与中文 [README](../README.md) 顶部互链；内容同步当前功能、CLI 用法、输入限制、验证总览、路线图与复现命令，保留全部相对链接和中文文档原有锚点。同步更新 [agent.md](../agent.md) 入口说明。

本地检查：README.en.md 的 98 处相对文件链接均存在，12 处页内锚点与英文标题一致；`moon check --target wasm --deny-warn` 通过；`moon test` 398 项通过；`moon info`、`moon fmt` 成功且无源码或 `.mbti` 差异。本轮仅改文档，未重跑全目标发布测试、浏览器验收、Python 进程对照、变异与基准脚本。推送后按最终 SHA 核对三平台与 Pages，结果随交付回复提供。

## 2026-12-24（UTC） · OpenSeek · 新增一页验证与审计总览

我新增 [验证与审计总览](VERIFICATION.md)，把 398 项测试、95.3% Wasm 覆盖率、M7/M8b/M8c 变异锁定、Native 约 40× 提速、Linux 6.8 源码核对、跨厂商审计和一键复现命令汇成一页总览表与技术亮点摘要，并在 [README](../README.md) 顶部加入显眼入口与导航链接；同步在 [agent.md](../agent.md) 记录入口。数字均来自既有记录，保留统计口径与证据边界，例如 40× 只指 Native 库内 `sport-mix` 5,000 条分布，内核结论仅来自源码与离线翻译，跨厂商原报告与工具未入库。

本地检查：`moon check --target wasm --deny-warn` 通过；`moon test` 398 项通过；`moon info`、`moon fmt` 成功且未产生 `.mbti` 或源码差异；新页 19 处相对链接均存在。本轮仅改文档，未重跑全目标发布测试、浏览器验收、Python 进程对照、变异与基准脚本。推送后按最终 SHA 核对三平台与 Pages，结果随交付回复提供。

## 2026-12-23（UTC） · Codex · 提交 MoonBit 占比基线

我将语言统计口径和 M9 的分工写入交接与本日志，保留独立对照。提交前复跑 `moon test`，398 项通过。`moon info` 和 `moon fmt` 后 7 份生成接口通过检查，`.mbti` 无差异。已核对 [M8c #16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) 的四项清单均已勾选，状态为完成。此前 `5aa1812` 的[运行 #55](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51356505428)四项全绿。本次仅提交两份文档，新提交的三平台和 Pages 结果随交付回复提供。

## 2026-12-23（UTC） · Codex · 核对 MoonBit 占比与 M9 分工

维护者提醒 MoonBit 占比下降。我核对了 [GitHub 语言统计](https://api.github.com/repos/Dieci-Faust/Moon-Fwcheck/languages)与 `git ls-tree -rl` 的文件字节数。查询时 GitHub 报告 MoonBit 864,077 / 1,259,889 字节，约 68.58%。本地将 `.mbt`、`moon.pkg`、`moon.mod` 归入 MoonBit，另计 Python、JavaScript（含 `.cjs` 和 `.mjs`）、CSS 和 HTML，五项均与 `v0.2.0` 的 Git 文件统计吻合。按此口径，`m8a.1-stable` 约为 69.61%，`5aa1812` 约为 68.10%（928,905 / 1,364,101 字节）。这些是本地估算，GitHub 接口未标注统计对应的提交。

相较 `v0.2.0`，MoonBit 增加 64,828 字节，Python 增加 39,384 字节，其中 39,337 字节来自 M8c 独立对照和变异脚本。其余三种语言的字节数未变。已在[交接](../agent.md#接手状态)记录 M9 的分工，沿用现有 MoonBit 测试，保留独立验证。本轮未改源码、统计配置或 CI。

## 2026-12-23（UTC） · Codex · 提交 M9 规划与核对 M8c 关单范围

维护者同意[M9 规划](m9.md)，授权提交文档并关闭 [M8c #16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16)。我与独立复核者对照原清单、[四项验收记录](../ROADMAP.md#m8c--给多表追踪单独的入口)和 [`518ee12` 的运行 #53](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777)，确认开发版已满足离线首包追踪的四项要求。真实内核试验和正式发版另行安排。M8b #15 保持原状。

提交前在 Windows 复跑 `moon test`，398 项通过。M8c 的 5 条文档命令和 M9 的 4 条示例均符合预期。`moon info`、`moon fmt` 后 7 份生成接口通过检查，`.mbti` 无差异。本轮仅提交文档，推送后按同一 SHA 核对三平台与 Pages，再同步 #16 的验收清单和完成状态。最终 SHA、运行链接及关单结果随交付回复提供。

## 2026-12-23（UTC） · Codex · 反方复核 M9 内核验证的优先级

我请一名独立复核者专门质疑“先把八例移到内核，再接入工具”的建议，并自行复跑。固定 `198.51.100.9` 本机接收、`198.51.100.20` 转发时，[八组离线查询](m8c.md#m8c4-独立验收)只有四组符合该路由。两组 `eth1` 输入切换过滤入口后仍是默认 DROP。只看最终裁决会漏掉路径差异。我据此修订了 [README](../README.md#开发里程碑roadmap)、[路线图](../ROADMAP.md#集成与独立验证)与[交接](../agent.md#接手状态)。[M9](m9.md) 先交付无特权 CI 示例，另设三例可选试验，M10 再做独立样本评测。

我在 Windows 从 `v0.2.0` 标签和当前源码构建 Wasm。两版的四包对照一致，`analyze` 达到告警阈值退出 1，`compare` 有两项裁决改变仍退出 0，`verify` 对原版退出 4、修改版退出 0。[三个分词用例](m8c-review.md#分词对照)在标签版 `trace` 均为 ACCEPT，在开发版均为 DROP，普通空格和双反斜线对照不变。已补[已知限制](release.md)，建议优先评估修复版交付。这批差异来自输入解释，不能证明内核行为。

Native 与 Wasm 复跑只改地址的反例，原查询的 2 步预算得到 `stepLimit`，放宽至 3 步才确认 FORWARD 默认 DROP。`moon test` 通过 398 项。[M8c 进程对照](../scripts/check_m8c.py)的 85 份报告和退出码相同，每端重放 84 组查询和 45 个过滤段。复跑 M8c 的 5 条文档命令与 M9 的 4 条 CLI 示例，核对 492 处本地引用。执行 `moon info`、`moon fmt` 后，7 份生成接口均通过检查，`.mbti` 无差异。

我重新核实本轮改动前的 `7a239533d4a91babba331c2bb3b18487aab5518e` 在 [运行 #54](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51350856827) 的三平台与 Pages 均成功。本轮只修改文档，未执行内核试验、改动 CI、推送或发布。

## 2026-12-23（UTC） · Codex · M8c 技术验收 4/4

我提交并推送了 `518ee12acb0f5450b0ba99b2dfac22da41009463`，核实 `main` 上的[运行 #53](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777) 对应这一提交。Windows、macOS、Linux 三项检查及 Pages 部署均为 `success`。三个平台均执行了 Native 与 Wasm 入站路径对照，Linux 另执行了 18 项定向变异。已同步 [README](../README.md)、[路线图](../ROADMAP.md#m8c--给多表追踪单独的入口)、[使用说明](m8c.md)、[复核记录](m8c-review.md)与[交接](../agent.md#接手状态)。本次仅验收开发版，未改 Issue、发包或操作真实防火墙。

后续建议在 M9 先用隔离环境验证少量固定样例，M10 保留系统评测。八组离线基线为 2 个 ACCEPT、6 个 DROP。真实验证应单独记录规则能否加载、实际路由和过滤证据，不能凭连接超时认定 DROP。文档提交本身的最终 SHA 和运行链接随交付回复提供。

## 2026-12-23（UTC） · Codex · M8c 提交前复检

本轮获授权提交、推送和验收。提交前确认本地与远端 `main` 均为 `876c25f772bc0362fc7ca1a6282ee8e65fef3080`。复查了 [M8c 实现](m8c.md)、[外审修正](m8c-review.md#外审复测)、新增内部接口和[工作流](../.github/workflows/stable_check.yml)。桌面外审原件和本地构建产物未纳入版本库。

我在 Windows 复跑全目标严格检查、调试和发布测试。两种模式均通过 Wasm 398、Wasm GC 357、JS 368、Native 387 项。Native 与 Wasm 的 85 份报告和退出码相同，各回放 84 组完整查询及 45 个过滤段。18 项变异均由指定断言检出，前后各 65 项正常对照通过。运行 `moon info`、`moon fmt`，根接口与 `a91052c` 相同。M8c.4 等待远端同一 SHA 的三平台和 Pages 检查。此次不操作 Issue、不发布新版本，也不加载内核规则。

## 2026-12-23（UTC） · Codex 主审 · M8c 外审六项复核、修正与回归

我核对了外审附件，用 Windows Native、Wasm 复现垂直制表、换页和引号转义导致的三组错误放行，用 WSL 的 `iptables-restore-translate` 1.8.10 离线检查了参数解释及 NAT 动作。三名复核者分别对照原脚本、空表变异和跨入口行为。六个词法和路径测试在修复前失败。修改[共享词法器](../lexer.mbt)后，三组误放行均改为命中 INPUT 的 DROP，空格、水平制表、双反斜线及未加引号的对照保持预期。同步更新[旧词法变异](../benchmarks/m7/mutations_report.json)。

[路径执行](../internal/path/path.mbt)区分 NAT 规则级 DROP 与默认 DROP。前者在离线转换器中被拒绝，路径保留单表证据并停在 `unsupportedNatAction`。后者仍确定丢弃。[报告](../internal/path/report.mbt)新增 `ignoredTables`，记录双表范围外的表名和文件序号。保留闭引号缺分隔和共享子链出接口缺失时的保守判断。补全[进程对照](../scripts/check_m8c.py)与[变异](../scripts/check_m8c_mutations.py)，包括下方空表分项、目标证据、分词及报告。处置与复现范围见[外审复测](m8c-review.md#外审复测)。

- Windows RC1、WSL Ubuntu RC3 的全目标严格检查、调试及发布均通过。Wasm 398、Wasm GC 357、JS 368、Native 387 项。两系统各自对照 M8a 22、M8b 28、M8c 85 份报告和退出码，M8c 每端全程重放 84 组和过滤段 45 组，含 LF 的 16 MiB 临界样例及多一字节的拒绝路径通过。18 项定向变异全部检出，前后各 65 项正常对照通过。
- Windows 上 M7 报告组 12 项和 M8b 14 项变异、11 项判定单测通过。M6、v0.1.0 历史固定样本各 142 份相同，工作台 JS 与 Wasm CLI 对照 34 份单版、22 份双版。Wasm 隔离副本覆盖 5,597/5,873。已执行 `moon info`、`moon fmt`，隔离 Git 树核对七份生成接口和 Native 导出构建。根接口与 `a91052c` 一致。[体积复测](m8c.md#m8c4-独立验收)中 Wasm CLI 比 v0.2.0 增加 31,233 字节。
- 外审脚本以种子 `20261223` 在 Windows 抽查 Native 3,000 次及其前 384 次 Wasm 查询。原模型对新实现分别报 96、3 处差异，均为 NAT 规则级 DROP。在临时副本中只同步该项期望，复测零偏差。未更改原附件，未核实外审所列 109,800 次的原始批次。

当前仍为 `876c25f` 上的工作区改动，未提交、推送、操作 Issue 或发布。没有加载内核规则，未测 macOS、真实连接或峰值内存。M8c 保留 3/4，待授权推送后按同一 SHA 核对三平台和 Pages。

## 2026-12-23（UTC） · Codex 命令行复核分项 · M8c 空表回归 P3-4

我在 Windows 独立副本中移除 `evaluate_path` 的 `allow_empty_tables=true`，仅含 `*nat` 和 `COMMIT` 的输入从退出 3 并报告 `missingEntryChain` 变为退出 2 且无报告。修复前快照的 Wasm 发布版仍通过 `cmd/main` 与 `internal/path` 共 61 项测试及 `check_m8c.py`。补入[空表测试](../cmd/main/path_wbtest.mbt#L112)后，Wasm 和 Native 发布版均在指定断言检出该变异。还原后两端调试与发布各通过 62 项，副本中 `moon info` 和 `moon fmt` 通过。本分项未测其他平台，后续新增测试及整体验收由主审记录。

## 2026-12-23（UTC） · Codex 主审 · M8c 独立复核与修正

我在 `876c25f` 上的 M8c 工作区组织三名只读复核者独立检查路径语义、输入与报告、验收脚本与兼容性，再交换反例。主审用独立构建复现了[三组非规范输入](m8c-review.md#已修正的裁决问题)。Windows Native、Wasm 修复前均能返回 ACCEPT。原来仅在解释最后一条 DNAT 时检查选择器分隔，遗漏了已跳过的规则和普通过滤规则。三个新增 MoonBit 测试先失败，再在[路径执行](../internal/path/path.mbt)与[报告](../internal/path/report.mbt)中修正。反例现在均报 `missingSeparator`、无裁决、退出 3，未访问的行不拦截正常路径。旧入口保留原行为。用 WSL 的 `iptables-restore-translate` 1.8.10 离线对照了六种写法，记录了接受范围的差别。

复核者发现隐式表不能用旧命令等价回放，且对路由未决时的两项人工注错缺少断言。正常版本的证据正确。我分别注错确认新增[路径测试](../internal/path/path_wbtest.mbt)和[独立模型](../scripts/check_m8c.py)都能发现改写证据丢失或改写前的包错误。已扩充跳转、返回、分隔与显式空步骤的回放，并让两端各自重放。[工作流](../.github/workflows/stable_check.yml)增加 Linux 上的 Wasm 定向变异。

- Windows RC1、WSL Ubuntu 24.04 RC3 均通过全目标严格检查，调试与发布分别通过 Wasm 393、Wasm GC 353、JS 364、Native 382 项。每系统的 Native 与 Wasm 对照 M8a 22 份、M8b 28 份、M8c 73 份报告及退出码。M8c 每端回放 72 次查询和 36 个过滤段，16 MiB 及多一字节的检查通过。
- 两系统各检出 [11 项 M8c 变异](../scripts/check_m8c_mutations.py)，前后各 32 项通过。Windows 另通过 11 项判定单测与 14 项 M8b 变异。仓库外副本测得 Wasm 覆盖 5,591/5,867。重建[五项产物](m8c.md#m8c4-独立验收)，相对 `v0.2.0` 只有 Wasm CLI 增加 30,579 字节。根接口与 `a91052c` 一致。

本轮未提交、推送、操作 Issue、发布或外发源码。[审查建议](m8c-review.md#是否需要三家独立审查)为首次发布前做独立领域复核，当前无需安排三家。未实测 macOS、内核和峰值内存。M8c 保留 3/4，待授权推送后按同一 SHA 核对三平台与 Pages。

## 2026-12-23（UTC） · Codex 主任务 · M8c 跨表执行、报告与本地验收

我从 `v0.2.0`（`876c25f772bc0362fc7ca1a6282ee8e65fef3080`）的干净工作区接手。三名智能体并行负责目标证据、命令与输入、独立进程对照，见下方各自记录。另请一名智能体只读复核。我先在隔离副本中用原报告作占位，确认五个[路径用例](../internal/path/path_wbtest.mbt)均在指定断言失败，再实现[跨表执行](../internal/path/path.mbt)和[报告](../internal/path/report.mbt)。单表追踪仍负责原始事件、跳转、返回和步数。新入口只在 DNAT 证据充分时更新目的，核对路由后把剩余步数交给过滤入口。缺失、重复或隐式的表不会被当作默认放行。

首轮测试发现可选值会被序列化为单元素数组，已显式写出标量或空值。MSVC 发布构建曾因 JSON 测试模式嵌套过深触发 C1061，拆分分段断言后通过。复审发现引号或感叹号与下一选择器相连时仍可能确认改写，我先复现失败，再增加词元分隔检查与四组有无空格的成对回归。更新 [README](../README.md)、[路线图](../ROADMAP.md)、[使用与验收](m8c.md)、场景和发布说明、[工作流](../.github/workflows/stable_check.yml)与 [Native 探针共用清单](../benchmarks/m7/check_equivalence.py)。

- Windows RC1 和 WSL Ubuntu 24.04 RC3 均通过全目标严格检查，调试与发布均通过 Wasm 388、Wasm GC 348、JS 359、Native 377 项。两系统各自的 Native 和 Wasm 均通过 M8a 的 22 份、M8b 的 28 份和 M8c 的 53 份进程对照。新命令另在两个后端分别重放 52 次查询与 25 个过滤段。七项[跨表变异](../scripts/check_m8c_mutations.py)均触发指定断言，两次正常对照各 27 项。复用既有变异判定器后，Windows 的 11 项判定单测及 M8b 的 14 项变异也通过。
- Windows 两个历史基线各 142 份报告一致，双后端各 52 条参考追踪和 108 条长链追踪通过，JS 预算对照 246 份策略、2,950 组预算通过。工作台 JS 与 Wasm 的 34 份单版和 22 份双版报告一致。旧构建目录中有不可读的暂存目录，未改权限，改在仓库外独立副本测得 Wasm 覆盖 5,569/5,847。
- 已执行 `moon info`、`moon fmt` 并在隔离 Git 树核对七份生成接口，既有六份未改，根接口与 `a91052c` 一致。Native 探针和命令均可从临时导出构建。独立项目的 README 和 IP 区间入口通过。对照 `97853e7`、`v0.2.0` 重建[五项产物](m8c.md#m8c4-独立验收)，仅 Wasm CLI 增加 28,614 字节。

本轮保留源码开发版，未提交、推送、操作 Issue 或发包。未测 macOS、真实内核和峰值内存。M8c.1–3 已本地通过，M8c.4 待授权推送后核对远端同一 SHA 的三平台与 Pages。

## 2026-12-23（UTC） · Codex 独立进程对照分项 · M8c.4

我在[验收脚本](../scripts/check_m8c.py)中按[十行双表样例](../examples/path/ingress.v4)手写目的改写、给定路由和过滤条件。两种目的端口、两条路由和两个入接口共八组，核对改写前后的包、原始事件、停止位置和两表共享步数，结果为 2 个 ACCEPT、6 个 DROP。旧 `trace` 在四个不同目标输入下仍给出相同的未裁决追踪。原包、只改地址、只改端口送入 FORWARD 均在第 7 行默认 DROP。

Windows 上用发布版 Native 与 Wasm 核对 53 份报告，字节与退出码一致。两种后端分别用报告中的查询重放 52 组，另用旧入口核对 25 条过滤路径。含 BOM 的 1 MiB 查询和含末尾 LF 的 16 MiB 报告均通过，多 1 字节都退出 2 且无部分输出。在带中文和空格的临时路径下，LF 与 CRLF 两版样例的预算检查均通过。本分项未实测 macOS 或内核，三平台与 Pages 待授权推送后按同一提交核对。

## 2026-12-23（UTC） · Codex 命令与输入分项 · M8c.3

我在[命令行](../cmd/main/args.mbt)接入 `trace-path FILE QUERY`，复用规则字节检查、符号限制和退出码判定。[查询解析](../internal/path/input.mbt)在复用单包校验前分别检查三层字段，拒绝重复键、显式空值、把步数写在包内或把出接口写在本机路由等输入。只把顶层步数传给单包校验，沿用其原始数字记号检查及默认值。[输入测试](../internal/path/input_wbtest.mbt)与[命令测试](../cmd/main/path_wbtest.mbt)分别在对应占位实现上出现两项失败，接入后通过。

Windows 隔离副本通过全目标严格检查、`moon info` 与 `moon fmt`，根包和 CLI 接口未变。分项快照的调试和发布版均通过 Wasm 与 Native 的 29 项 CLI 测试，四后端各通过 21 项路径测试。另用临时脚本在两份发布版上各运行 84 组输入，检查 1 MiB 查询、4 MiB 规则、BOM、超长物理行、重复参数、接口名、非整数步数和缺项回放。退出码与 stdout 一致，stderr 统一 CRLF 与 LF 后一致。本分项未测其他系统或远端 CI，16 MiB 实际进程边界与跨表模型另由独立验收复核。

## 2026-12-23（UTC） · Codex 目标证据分项 · M8c.1

我在 `876c25f` 的 Windows 隔离副本中先用占位实现运行[四个目标用例](../internal/path/evidence_wbtest.mbt)。原单表追踪完全相同，四条新断言均失败。随后在[目标识别](../internal/path/evidence.mbt)中用已执行的规则关联原始词元，区分两个不同目的、缺值及重复参数。保留同名用户链的优先级，拒绝附加映射参数和紧跟引号、缺少空格的 `-j`。有其他未建模条件时沿用原追踪的停止原因。

另在临时副本逐项删减证据检查。第一轮移除状态检查后，追踪原因仍能阻止改写。我补测了事件漏记状态或模块的情况，复跑的 10 个 Wasm 变异均触发指定用例断言，变异前后各通过 12 项。合入分项测试时发现 MSVC 发布版编译深层 JSON 模式触发 C1061，主智能体拆分断言后复测通过。该次 `internal/path` 快照含目标证据 12 项，共 21 项，在 Wasm、Wasm GC、JS 与 Native 调试、发布版均通过。已执行 `moon info`、`moon fmt` 和全目标严格检查，根接口未变。未运行远端 CI 或内核对照，整条命令回放及交付由主任务核对。

## 2026-12-23（UTC） · Codex · v0.2.0 正式发布与验包

我从 [M8b 主线验收提交 `45f8284`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51297995833) 接手，核对发布账号与上一版记录，按路线图采用 `0.2.0`。更新[路线图](../ROADMAP.md#v020-发布验收)、交接、复测状态、工作台和用例说明。保留旧标签及开放的 [#15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15)。M8c 只含提案与离线示例。

Windows 上全目标严格检查、`moon info`、`moon fmt` 和六份接口核对通过，根接口与 `a91052c` 一致。调试及发布测试均通过 Wasm 357、Wasm GC 321、JS 332、Native 346 项。11 项判定器单测通过。Native 与 Wasm 对照了 22 份双版报告及 28 份策略验证报告。独立项目运行了新版源码和旧版发布包的 README 示例。只用 IP 区间的调用方在 Wasm 与 JS 均输出 `true`，分别为 21,901 和 48,001 字节，与 M8a.1 基线一致。

我在独立目录预演打包和 `moon publish --dry-run`。包内 6 份 `moon.pkg` 齐全，218 个文件与候选归档逐字节一致。正式发布按[验收说明](release.md)从最终提交构建，三平台和 Pages 通过后先发布 [GitHub 附件](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.2.0)，再发布 [Mooncakes 模块](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck)。本条记录覆盖提交前的验证，准确 SHA、运行链接及发布后下载与安装结果随交付回复提供。

## 2026-12-23（UTC） · Codex 发布文档分项 · v0.2.0

我更新了 [README](../README.md) 与[发布说明](release.md)，区分离线工作台、Wasm 命令行与 Mooncakes 库的用法，保留 v0.1.0 历史入口。补充了四个附件的校验方法、双版回放和单表要求的正反例。文中 [Actions #51](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51297995833) 对应 M8b 主线提交 `45f8284`。

我检查了两份文档中的 111 个本地引用，在 Windows 仓库外的隔离副本运行源码调用方与五条发布示例命令。Wasm 报告版本为 `moon-fwcheck 0.2.0`，第 6 行放行 Redis。双版对比得到 2 个裁决变化、1 个路径变化、1 个相同。修改后规则满足 4 项具体包要求和 3 项范围要求，换回原规则时两条命令均退出 4。本分项只验证候选源码，正式附件与 Mooncakes 安装结果由发布验收另行核对。

## 2026-12-23（UTC） · Codex 版本核对分项 · v0.2.0

我将模块清单、库与 CLI 共用的版本、版本测试同步为 `0.2.0`。[发布构建](../scripts/build_release.py)现在会调用暂存的 Wasm 附件核对版本，[源码](../scripts/check_source.py)和[已安装包](../scripts/check_package.py)的独立调用方都会用清单检查实际加载的库版本。

在 Windows 隔离副本中以 `45f8284` 加上述五个文件预演。全目标严格检查、`moon info`、`moon fmt`、六份接口与原提交比对、357 项默认测试及 README 调用通过。候选源码与 `v0.1.0` 归档均可构建，Redis 示例第 6 行放行。故意把库版本退回旧值后，调用方与 Wasm 附件检查各自拒绝。此处未上传产物或安装新发布包，正式构建需使用发布提交。

## 2026-12-23（UTC） · Codex · M8b 主线交付与 M8c 设计提交

我用 `git ls-remote` 和 [Actions 上次运行](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51233412251)确认，推送前远端 `main` 仍为 `b334525`，当时 `97853e7` 与 [`m8b-checkpoint`](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/m8b-checkpoint) 只在本地。按维护者授权将 README、路线图、交接、[M8c 设计](m8c.md)与[示例](../examples/README.md)单独提交，快进 `main`，随主线推送原标签。保留 [#15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) 开放，不发布新包。

我在 Windows 上执行了全目标严格检查、`moon info`、`moon fmt` 和六份接口检查。根接口与 `a91052c` 一致。发布测试通过 Wasm 357、Wasm GC 321、JS 332、Native 346 项。11 项变异判定器单测通过，Native 与 Wasm 的 28 份报告及退出码一致。M8c 仍处于设计阶段。远端验收按包含本条记录的 `main` 提交核对三平台及 Pages，准确 SHA 与运行链接随交付回复提供。

## 2026-12-23（UTC） · Codex · 同步 M8b 进度并设计 M8c

我核对了本地 `m8b-checkpoint` 和远端 `main`，分别为 `97853e7`、`b334525`。获授权后更新 [#15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) 的本地复测数据与清单，保留原验收样例。另建 [#16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) 跟踪 M8c。回读确认两项均开放，分别为 3/4 和 0/4。

我更新了 [README](../README.md)、[路线图](../ROADMAP.md)和[场景索引](../examples/README.md)，新增 [M8c 提案](m8c.md)、[双表规则](../examples/path/ingress.v4)、[本机查询](../examples/path/local.json)与[转发查询](../examples/path/forward.json)。提案聚焦声明为新连接首包的入站 IPv4 TCP/UDP 场景。首个确定 DNAT 结束 NAT 阶段，路由必须与改写后的目的地址一致，过滤阶段继续使用剩余步数。评审后补充了目标缺失时的不同停止原因，以及旧 CLI 不能接受零步预算的回放限制。

我在 Windows 发布版 Native 和 Wasm 分别运行 27 次既有单表追踪，两端输出相同。两个不同 DNAT 目标、缺值及重复参数产生相同报告。用手算目的分别回放 8 个过滤段，得到 2 个 ACCEPT、6 个 DROP。文档中的两条现有命令分别在第 3 行未裁决、在第 9 行放行。另测零步参数退出 2。全目标严格检查、357 项默认测试、六份接口检查、独立 README 调用和示例回归通过，已执行 `moon info` 与 `moon fmt`。

本轮仅更新跟踪项、设计文档和离线样例。尚未实现或验证完整多表路径。未提交本轮文档，未推送分支或标签，未触发远端 CI。后续保留 M8b.4 远端验收，M8c 从四个目标用例的失败测试开始。

## 2026-12-23（UTC） · Codex · M8b 本地提交与回滚标签

按维护者要求在 `feat/m8b-verify` 上提交 M8b 开发版和审计修复，用带注释的本地标签 `m8b-checkpoint` 固定该提交。保留开发前的稳定标签 `m8a.1-stable`。两种恢复方式见[交接记录](../agent.md#接手状态)。

我在更新交接前核对了 SHA-256 以 `e3589e91f250` 开头的源码 ZIP，217 个文件与工作区逐字节一致。本轮只补充交接和本条日志。Windows 上重新执行 `moon info`、`moon fmt`、全目标严格检查和发布测试，Wasm 357、Wasm GC 321、JS 332、Native 346 项均通过。11 项判定器单测通过，Native 与 Wasm 的 28 份报告和退出码一致。根包接口与 `a91052c` 一致。

本次仅在本地提交和打标签。未推送、发包或更改 Issue。待获授权推送后按[月赛提交验收](../agent.md#月赛提交验收)核对远端三平台与 Pages。

## 2026-12-23（UTC） · Codex 主审 · M8b 跨平台审计修复与最终本地验收

从 `feat/m8b-verify` 未提交的开发版继续。第一批三名子智能体分别修复输入、范围分区和进程验收。第二批三名只读复审者重新构造对照，发现多跳仍逐包建整表索引、内置样例会改写原始输入、Windows 上首条失败可被下一条命令覆盖，以及预算与变异判定会接受伪造证据。第三批三名子智能体负责追踪、工作台和判定器。分项依据见下方各自的日志。

我负责整合和最后验收。在[验证报告](../internal/verify/report.mbt)中复用每批的 JSON 追踪外壳，按实际命中的推定默认策略与查询接口添加可选 `assumptions`。为首跳延迟建索引，随后依据复审改用单次追踪内缓存。保留有序共享预算并记录退出码差异。更新[工作台对照](../scripts/check_web.py)以保留原始换行。补齐 README、路线图、输入与回放约定、[复测报告](m8b-retest.md)及本轮交接。

我适配了 RC1 到 RC3 的警告编号和接口首行差异。在 RC3 干净副本模拟 CI 时，发现 `moon check` 就会改写接口首行。调整[工作流](../.github/workflows/stable_check.yml)后，提交中的根包保持严格比对，重新生成的六份接口单独校验，未知首行与正文变异均拒绝。用独立临时 Git 树验证当前导出清单可构建。三处兼容声明还会抑制 99 以上的其他警告，后续应随最低 SDK 升级收窄。

- Windows RC1 与 WSL RC3 调试和发布的 Wasm 357、Wasm GC 321、JS 332、Native 346 项均通过。WSL RC2 发布 Wasm 357 项通过，三个 SDK 的全目标严格检查通过。已执行 `moon info`、`moon fmt`，根包与 `a91052c` 逐字节一致。对照稳定标签重建后，Wasm CLI 增加 47,984 字节，独立 IP 区间调用方体积不变。
- Windows 与 WSL 的 Native 和 Wasm 分别运行[进程验收](../scripts/check_m8b.py)，四端 28 份报告和退出码一致。另核对 17 组语义样本、73 项命令矩阵、24,960 个独立双栈组合、8,960 个混合路径包及 512 个前提与追踪对照。两跳 4,096 个实际分区的报告在四端逐字节相同。WSL 用离线转换器复核了物理行差异。
- 两端各通过 11 项判定单测、14 项变异及前后正常对照。独立 44 项变异在 Windows RC1 与 WSL RC2 均有明确断言检出，36 项另有 Python 值检查。旧版对照 M6 和 v0.1.0 各 1,528 份报告相同，M8a、长链、跨链预算、README 调用、JS 桥和 Windows 离线 Chrome 通过。M7 两批核心变异和浏览器变异分别检出 70、56、10 项。

范围仍按输入顺序共享预算，超过 32 个不同目标仍可能为每个代表包建立索引。未测峰值内存、macOS 或真实内核。未提交、推送、发包或同步 Issue。M8b.4 等待授权后验证远端 `main` 同一 SHA 的三平台与 Pages。

## 2026-12-23（UTC） · Codex 第三轮追踪分项 · M8b F4 多跳目标查找

接手的工作区版已延迟建索引，但第二次跳转就会遍历整表并写入所有链名。我在[单包追踪](../trace.mbt)中按名称记住本次找到的目标，最多对 32 个不同名称做逆序扫描，再需新目标时建一次全表索引。扫描上限固定，长路径查找的预期总成本仍为 O(链数 + 步数)。入口沿用首个同名项，跳转沿用最后一项。调用之间不保留缓存，也没有改动被追踪的表。

- [新增两项回归](../trace_entry_test.mbt)在正常解析后改动公开链数组。分别将逆序查找和全表索引改成同名首项获胜时，短路径裁决从 ACCEPT 变为 DROP，65 次跳转后的停止行从 3 变为 133。两项变异分别被对应测试检出，前后正常对照各 4 项通过。
- Windows MoonBit `0.1.20261126` 独立副本，默认测试从 355 项增至 357 项。发布版 Wasm 357、Wasm GC 321、JS 332、Native 346 项通过。Wasm 和 Native 发布版各通过 52 条参考追踪和 108 条长链追踪。全目标严格检查、`moon info` 和 `moon fmt` 通过，6 份生成接口与分项开始时逐字节相同。
- 用 `INPUT → A → B`，其后另声明 19,000 条未引用链。在 B 中分别匹配源、目的地址和两个端口各自的第 2、4 个值，全部 DROP，最后无条件 DROP。16 条相同要求覆盖两个 IPv4 `/30` 与两个 0–3 端口段，每条 256 个单点分区。两端修前和修后各运行三次，4,096 区全部符合，四组报告均为 9,755,548 字节，SHA-256 前缀均为 `891c63012a37`。进程耗时中位数从 Wasm 11.487 秒、Native 9.867 秒降到 0.798 秒、0.599 秒，含启动、解析、诊断与输出捕获。对照基线是接手时的首跳逆序查找版。

- 另测 113 个具体包，覆盖 0–64 层混合跳转、循环、缺失目标、扩展、接口未知和步数限制。修前修后两端完整输出逐字节相同，均退出 4，11 个符合、24 个违反、78 个未裁决。修后两端另测 4、8、32、33 和 64 个不同目标与同一空链往返 8 次的范围报告，逐组输出一致。32 和 33 跳均用 1,280 个实际分区，64 跳用 512 区，控制整批步数。

超过 32 个不同目标时仍可能逐包建立整表索引，且本机并行构建时计时波动很大。以上数据只用于本组样例，后续性能对照应独占相同环境并保留阈值两侧路径。本分项未测峰值内存、其他操作系统或远端 CI，未提交或推送。

## 2026-12-23（UTC） · Codex 工作台分项 · M8b 第三轮样例和文件导入回归

我在独立副本复现了旧构建将注释中的孤立 CR 转为 LF、删除行尾空格和制表符，并将末尾有空格的 10,239 字节行缩短到 10,238 字节。[构建脚本](../scripts/build_web.py)和 [M7 浏览器变异](../benchmarks/m7/check_web_mutations.py)现共用样例加载函数，先检查原始字节的文件大小、行数、行宽、孤立 CR、NUL 和 UTF-8，再统一 CRLF 并只去掉末尾换行。首行计入 BOM。现有 9 个样例文件生成的 10 个场景内容不变。

[样例和判定器回归](../benchmarks/m7/test_web_mutations.py)共 9 项通过。临时换回旧读取方式、去掉行尾空白或删掉 BOM，新增断言均能检出。[浏览器回归](../scripts/test_web.cjs)检查导入孤立 CR、NUL 和无效 UTF-8 后的文件名、原文、追踪裁决及导出的 JSON。Windows Chrome 159 与 Playwright 1.66.1 离线及项目子路径验收通过，M7 正常对照通过，10 项变异全部在指定断言检出，零幸存、零错误。图布局 7 项通过，JS 与 Wasm 对照 34 份单版、22 份双版报告一致。独立副本的默认 `moon test` 通过 355 项，`moon info` 和 `moon fmt` 通过，6 份生成接口与当时工作区逐字节相同。该分项未实测其他操作系统或远端 CI，最终源码仍需统一复测。未提交或推送。

## 2026-12-23（UTC） · Codex 第三轮判定器分项 · M8b 预算追踪与失败见证

我在 Windows RC1 和 WSL Ubuntu RC3 的独立副本采集了真实预算报告与 13 个单测变异的失败输出。[预算对照](../scripts/check_m8b.py)现在检查整条追踪，含包字段、入口和停止链、每一步的位置、匹配事件与动作。共享预算的两种顺序也核对一步反例或未查分区。[变异脚本](../scripts/check_m8b_mutations.py)改用完整标题过滤，并按模块、文件、标题和断言全文核实结果。[判定单测](../scripts/test_m8b_mutations.py)用完整追踪替换占位步骤，补测空步骤、错误协议或地址、首尾事件、奇数端口误跳过、同前缀用例、异文件和混入 panic 的差异行。

两端分别通过 11 项判定单测、14/14 项 Wasm 变异及还原对照、28 份发布版 Wasm 进程报告和 34 次范围回放。默认 `moon test` 各 355 项通过，`moon info` 与 `moon fmt` 成功。六份生成接口在 Windows 与工作区逐字节一致，在 WSL 使用 RC3 的新版首行，正文一致。本分项未复测 Native、macOS 或远端 CI，未提交或推送。后续 SDK 若改变断言格式，需用真实输出复核。

## 2026-12-23（UTC） · Codex 进程验收分项 · M8b 审计回归与变异判定

我在[命令行对照](../scripts/check_m8b.py)中检查单个末尾 LF、JSON 重复键、顶层键集、字段类型、空追踪位置、具体字段的空值错误和 `maxSteps` 上限。补测帮助分行与控制字符拒绝、孤立 CR 和 UTF-8 行边界、隐式策略与接口的 `assumptions`。按实际字节构造含 LF 恰好 16 MiB 和超出一字节的报告，后者须退出 2 且没有部分输出。用可命中的奇端口规则分别模拟 50,000 步前后插入一个一步反例，先查反例退出 4，后查反例退出 3。单包被整批剩余步数截断时须返回 `stepBudget` 和空追踪。

[范围模型](../scripts/check_m8b_ranges.py)新增协议取反、Goto 后 RETURN、IPv6 跨 64 位进借位等见证。小范围逐点检查，IPv6 `/63` 只核对切分出的两个完整 `/64` 区间和四个端点。[变异脚本](../scripts/check_m8b_mutations.py)要求指定测试的断言和唯一汇总一致，另对真实 CLI 预算变异逐区核对。[判定器单测](../scripts/test_m8b_mutations.py)包含编译错误、超时、异常退出、其他用例失败和畸形报告。

独立副本中，Windows MoonBit `0.1.20261126` 的 Native 与 Wasm 发布版对照 13 份具体包及 15 份范围报告和退出码通过，另有 34 次范围回放。WSL RC3 `0.1.20261218` 的 Wasm 发布版通过相同进程验收。两端分别通过 8 项判定单测、14/14 项 Wasm 变异及还原对照。Windows 副本的默认 `moon test` 通过 355 项，`moon info` 与 `moon fmt` 通过，六份生成接口与当时工作区一致。未在此分项复验另 44 项变异、macOS 或远端 CI，需按最终源码统一核对。未提交或推送。

## 2026-12-23（UTC） · Codex 分区与验证器分项 · M8b 无关切点与白盒回归

我在[分区器](../internal/verify/partition.mbt)中按完整要求检查接口、地址和端口与规则的交集。覆盖全范围且会结束当前链时停止收集，允许返回的普通跳转仍检查后续规则。未知匹配会保留自身切点，原表追踪和步数不变。五项 F3 样例在 Windows Wasm、Native 发布版均从 256 个已查分区和一个未查区变成单区 `PROVEN`。真正需要更多切点的 60000 端口样例仍保留 `regionLimit`，单点可复查违反。F2 原样例中 400 条规则的源地址与要求无交集，修复后两种顺序均检出 SSH 违反。[另用可命中的端口规则](../internal/verify/range_wbtest.mbt)固定共享预算耗尽时的顺序差异。

- 在本分项的隔离源码副本中，Windows 四个后端的验证器发布版各通过 36 项，Wasm 全量调试版通过 349 项。全目标严格检查、`moon info` 和 `moon fmt` 通过，根包与验证器接口不变。两端复跑审计双栈模型的 32 份策略、256 条要求、24,960 个组合，16,640 个分区覆盖正确，96 条符合、128 条违反、32 条未知。两份跨 64 位的 IPv6 策略共十个区间均正确。另以 Native 在 70 份策略的 280 条要求上对照 8,960 个单包与 1,284 个分区，逐包比对步骤、停止位置和裁决，覆盖接口、歧义和跳转。
- [输入](../internal/verify/input_wbtest.mbt)、[内部调用](../internal/verify/verify_wbtest.mbt)、[范围](../internal/verify/range_wbtest.mbt)及[报告](../internal/verify/report_wbtest.mbt)补测字段名、非端口协议、负预算、IPv6 端点、诊断、顶层键、上下文和预算原因。Wasm 发布版在独立副本中逐项检出 M01、02、09、16、21、23、24、26、27、29、36 至 41、44 共 17 处变异，前后各 36 项正常对照均通过。M09 按新跳转位置注入。M01 的见证需内部调用方改动已解析规则的 `unmodeled_flags` 数组，正常解析重复协议时会清除原约束。

本分项未测 macOS、Linux、远端任务或并行改动整合后的版本。下一步按整合后的追踪器和报告接口复跑。未提交或推送。

## 2026-12-23（UTC） · Codex 输入与命令分项 · M8b 物理行、帮助和限额

针对 F7，[CLI](../cmd/main/main.mbt) 和[工作台桥接](../cmd/web/bridge.mbt)共用[规则字节检查](../internal/terminal/input.mbt)，在解析前拒绝孤立 CR 和超过 10,238 字节的行。该上限取自审计中离线转换器在第 10,239 字节切开注释的现象。首行的 BOM 计入上限，LF 和 CRLF 仅作分隔。工作台读取文件时保留 BOM 交给桥接处理，并在文本框归一化前拦截导入、粘贴或拖放中可见的孤立 CR。系统若已提前转换剪贴板换行，页面无法恢复原字节。

针对 P3-02、P3-04 和 M32、M42、M43，保留十进制表号前导零与带等号的接口参数，分开处理参数解析器生成的多行用法和普通错误的控制字符转义。补测[末尾 LF、用法和输入](../cmd/main/main_wbtest.mbt)与[具体包整批步数](../cmd/main/verify_wbtest.mbt)。在独立副本中分别把限额改成 49,999 或 50,001、移除末尾 LF、转义用法换行、取消普通错误转义，五项均触发对应断言，还原后通过。

Windows MoonBit `0.1.20261126` 独立副本中，[M7 边界](../benchmarks/m7/check_boundaries.py)、离线 Chrome 与本地项目子路径通过，粘贴和拖放使用合成事件。调试和发布版分别通过 CLI Wasm、Native 各 25 项，工作台桥接 Wasm、JS 各 11 项。另用发布版在 Wasm、Native 各自运行 20 组规则的两种验证模式与 6 项参数错误，成功报告逐字节一致，拒绝时标准输出为空。

首份副本的全量测试中，一处在编写中的 IPv6 报告断言期待了压缩地址。同步其他分项修正后的工作区，默认 `moon test` 通过 353/353，全目标严格检查和 `moon info && moon fmt` 通过。本分项只更改内部 `terminal` 接口。未在此分项复跑外部转换器、Linux、macOS 或远端 CI，后续合并其他分项后统一复测。未提交或推送。

## 2026-12-23（UTC） · Codex · M8b 多厂商正反审计与跨平台复核

对照用户提供的 Claude、Gemini 两份最终报告，我核对候选 ZIP 的 SHA-256 与 212 个工作区文件，组织三个独立上下文复查语义、变异、输入及性能。用同一归档在 Windows 和 WSL 的隔离副本中重建。我补充了 73 项命令矩阵、9 份输入行边界对照、工具链切换和双端变异结果核验，整理为[审计报告](m8b-cross-audit.md)。本轮只更新审计及交接文档，保留候选实现与测试不变。

- Windows MoonBit `0.1.20261126` 发布版通过 Wasm 341、Wasm GC 309、JS 320 项。Windows 上最初尝试的 Zig CC 不受运行时支持。按用户授权安装用户级 MSVC x64 14.44 和 SDK 10.0.26100.0 后，Windows Native 调试与发布各通过 330 项、20 份进程报告与 Wasm 一致。WSL Ubuntu 24.04 的 `0.1.20261207` Native 通过 330 项。两套工具链全目标严格检查通过。双栈小范围逐点对照在 Windows 和 WSL 各自的 Wasm 与 Native 上，对相同的 24,960 个组合上一致，未发现分区错误证明。
- 用 Windows 和 WSL 各自的 Wasm 发布版复跑 44 个额外变异，逐项结果一致，9 项两层都通过。按 Gemini 明细排除仅白盒可构造和判定等价项后为 34/39，5 项漏检。M21 虽仍拒绝输入，六种空值的错误提示均改变。另核对共享步数、无关切点、接口重放和 4,096 个单步分区的耗时。
- Linux 离线转换器 `iptables-restore-translate` 1.8.10 对单独 CR、10,239 字节注释前缀的解释与候选相反。隔离安装 MoonBit `0.1.20261218` 后，Wasm 341、Native 330 项及 20 份跨后端报告通过，但严格检查出现 3 个错误，6 份生成接口仅首行有变。稳定标签复现同样的 3 个错误。

**剩余工作**　建议先修输入兼容和 RC3 检查，补齐回归后重新验收。未测 macOS、浏览器、真实内核或远端任务。本轮未提交、推送、发包或更改远端 Issue，M8b 仍为 3/4。

## 2026-12-23（UTC） · Codex · M8b 审计修复与候选复测

在 `feat/m8b-verify` 本地工作区继续，基点为 `b334525`。上一轮只读审计没有复现错误证明，但原有测试只检出 14 项定向变异中的 8 项。此次并行补齐入口链、显式选表、全文件解析诊断、符合分区的完整追踪、具体包数量和范围步数六处漏检。另有两类无关规则会过早耗尽分区预算，修复与回归见下面三条分项记录。

我负责[反向检验脚本](../scripts/check_m8b_mutations.py)、[进程级限额检查](../scripts/check_m8b.py)、整体验收和[验证说明](m8b.md)。250 个分区各用 200 步，再追加只用一步的包，精确区分 50,000 与 50,001 步。独立复核还发现 Python 接受整数地址，以及变异检查只看退出码可能误报。现要求地址字段为字符串，注入 49,999 步限额后须收到无标准错误的有效报告，前 249 个分区符合，最后一个为 `stepBudget`。临时负例中的四处整数地址替换和五种异常进程结果均被拒绝。

- Windows 和 WSL 分别在独立 Wasm 副本检出 14/14 项定向变异，正常与还原对照均通过。Wasm 与 Native 的 11 份具体包、9 份范围报告及退出码一致，另做 23 次范围回放。Linux CI 的常规进程验收覆盖新增断言，变异注入按需单跑。
- 用审计时仓库外的独立模型复测双栈 84 份策略的 1,008 条要求及额外 72 条要求。两组共 236,160 个组合，逐点核对通过，分区合计从 93,326 减至 35,232。主样本中 77 条符合、404 条违反、527 条未知，数量与裁剪前一致。该对照限于生成样本和手写用例。
- Windows MoonBit `0.1.20261126` 调试与发布版各通过 Wasm 341、Wasm GC 309、JS 320 项。独立 WSL Ubuntu 24.04 副本使用 MoonBit `0.1.20261207` 与 Zig CC 0.14.1，Native 调试与发布版各 330 项通过。两端全目标检查通过。WSL Wasm 覆盖率为 5114/5386，验证包为 387/395。标准库生成的 C 仍有未使用表达式警告。
- Wasm 和 Native 各通过示例、52 条参考追踪、108 条长链追踪和 11 组 M8a 双版对照。JS 桥通过 34 份单版和 22 份双版报告，图布局 7 项通过。另通过 M7 边界、比较器负例、跨链 246 份策略和 2,950 组预算、JS 探针构建和 README 源码调用方检查。
- `moon info` 和 `moon fmt` 后根包接口与 `a91052c` 一致。接口变化仅在内部比较包和验证包。Windows 同工具链重建的 Wasm CLI 为 734,148 字节，比稳定标签增加 42,767 字节。独立调用方与工作台的四项产物大小不变，见[体积记录](m8b.md#本地验收)。

**交付状态**　当前进度 3/4。此次为内部复核，建议多厂商以同一份源码分别审查证明边界和命令契约。未对外发送，未提交、推送、改远端 Issue 或发包。未实测 Windows Native、macOS、浏览器交互、真实内核或修复后的峰值内存。M8b.4 仍待授权推送后核实远端 `main` 同一提交的三平台与 Pages。

## 2026-12-23（UTC） · Codex（fix_oracle） · M8b 范围进程对照与回放

[进程验收](../scripts/check_m8b.py)增加 `FORWARD`、显式选中第二张表、误选 `nat` 和越界序号。两种模式均与 `analyze` 逐项核对全文件解析和静态诊断。[范围对照](../scripts/check_m8b_ranges.py)补充协议别名、连字符开头的接口、严格 JSON 类型比较和符合及未裁决路径回放。重复结果只抽查代表包，违反分区全部回放。

Windows 隔离副本中，旧脚本放行了强制 `INPUT`、忽略选表、清空解析或静态诊断、丢失符合步骤、重复未裁决步骤六项 Wasm 变异，另放行十处将整数改为布尔值的报告变异。新脚本逐项检出。合入分区和限额检查后，Wasm 调试与发布版各通过 11 份具体包、9 份范围报告及 23 次范围回放。本分项未测 Native 和远端 CI，后续随整体验收核对。

## 2026-12-23（UTC） · Codex（fix_axes） · M8b 范围分区与协议筛选

[范围回归](../internal/verify/range_wbtest.mbt)先复现两次 `Unknown != Proven`。查询 TCP 目的端口 0 至 256 时，128 条奇数端口规则即使只匹配 UDP，或全部放在未引用链中，也会耗尽分区预算。[分区器](../internal/verify/partition.mbt)现按批次建立链索引，从请求入口迭代跟随 `Jump` 和 `Goto`。协议确定不匹配的规则不提供切点或跳转边。分区和追踪使用同一规范化协议，追踪仍按原表计步。

两个用例均以一个分区证明符合。前者保留 129 步追踪，同批改查 UDP 时最后一个端口仍为 `regionLimit`。另查非默认入口、协议取反、重复协议、数字别名和循环。Windows Wasm、Wasm GC、JS 调试与发布版各通过 `internal/verify` 的 28 项测试。此分项未测 Native 和命令进程，后续随整体验收复核。

## 2026-12-23（UTC） · Codex（fix_cli） · M8b 命令回归补测

在仓库外逐次强制走 `INPUT`、忽略范围选表、清空解析诊断、删除符合分区的步骤和把具体包上限改为 255 或 257，原 19 项命令测试均未检出。补充[入口断言](../cmd/main/verify_wbtest.mbt)后，六次变异各触发一项失败。还原后 Windows Wasm 调试与发布版各通过 21 项。未改命令实现。本分项未测 Native，整批 50,000 步边界另由进程验收复核。

## 2026-12-23（UTC） · Codex · M8b 单表验证集成与本地验收

接手 `main` 的 `b334525` 和工作区中已有的五份生态规划文档，在 `feat/m8b-verify` 分支开发。动手前复核稳定标签、全目标静态检查、默认 Wasm 305 项、发布版示例和 11 组双版对照。只读核对 [Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15)。本轮由三个子智能体并行处理核心与切分、独立对照、命令入口与探针，分项实测记录见下三条。

我负责[设计与复现说明](m8b.md)、[范围判定](../internal/verify/range.mbt)、[具体包报告](../internal/verify/report.mbt)、[范围报告](../internal/verify/range_report.mbt)、样例与集成。把每个子区间的代表包交给同一追踪器。只要存在确定反例就记录首个违反分区的下标，即使其他区域未知也保留违反结论。整批步数中断的追踪不能用原始单包上限复现，报告改用 `stepBudget` 标明该区域尚未验证。补测 IPv6 取反与多端口返回、单包和整批限额、未知与反例并存、缺表及重复表。同步更新[README](../README.md)、[路线图](../ROADMAP.md#m8b-开发进度)、[交接](../agent.md#接手状态)和 [Linux CI](../.github/workflows/stable_check.yml)。

### 本轮整体验收

- Windows MoonBit `0.1.20261126` 调试与发布版均通过 Wasm 336、Wasm GC 306、JS 317 项。仓库外的 WSL Ubuntu 24.04 副本使用 MoonBit `0.1.20261207` 和 Zig CC 0.14.1，Native 调试与发布版各 325 项通过。两套工具链均通过全目标检查，格式和接口一致。WSL 默认 Wasm 覆盖率为 5090/5361，其中 `internal/verify` 为 363/370。标准库生成的 C 仍有未使用表达式警告。
- [M8b 验收](../scripts/check_m8b.py)的 11 份具体包与 7 份范围报告在 Wasm 和 Native 的 JSON 解析值、退出码一致。实跑文档中的六条验证示例，A 的第 3 条范围要求违反，反例序号 0，单包重放 `203.0.113.8:42000 → 198.51.100.20:22` 的完整追踪相同。另在隔离副本分别注入把未知判符合、把 REJECT 判作 DROP、漏右端点、丢反例等错误，见分项记录。
- 额外只读对照使用仓库外临时脚本，按 `20261223/{family}/{i}` 为 [Python 参考模型](../scripts/crosscheck.py)生成双栈各 32 份策略，每份 12 条小范围要求。768 条中 119 条证明符合、595 条违反、54 条未知。110,592 个组合落在 10,434 个分区，逐点核对结果、原因、路径、覆盖和反例，均一致。此项仅覆盖生成子集，常规回归使用仓库内的[固定范围模型](../scripts/check_m8b_ranges.py)。
- Wasm 和 Native 分别通过示例、52 条独立参考追踪、108 条长链追踪和 11 组 M8a 双版验收。JS 桥对照 34 份单版、22 份双版报告和图布局 7 项通过。M7 边界、历史比较器两项、两组各 142 份旧报告、跨链 246 份策略与 2,950 组预算、JS 探针构建及本地 README 调用方通过。
- 在 Windows 额外用同工具链对照 `m8a.1-stable` 和开发源码，243 对旧命令调用退出码全部相同，240 对标准输出和标准错误逐字节相同。另三对只有顶层帮助增加 `verify`。根包接口与 `a91052c` 一致，生成接口变动限于内部包。Wasm CLI 增加 39,452 字节，另四项产物不变，见[体积记录](m8b.md#本地验收)。

**剩余工作**　M8b.1 到 M8b.3 通过本地验收，M8b.4 尚待授权提交、推送和同一 SHA 的三平台及 Pages 验收。本轮未提交或推送，未更改远端 Issue、稳定标签或发布包。没有实测 Windows Native、macOS、浏览器交互、真实内核或峰值内存。命令缺少必填位置参数时的帮助换行转义仍是已知独立小项。

## 2026-12-23（UTC） · Codex · M8b 验证命令、范围输入与探针

[命令入口](../cmd/main/main.mbt)增加 `verify`。在原命令上，新增帮助测试失败，原 13 项通过。接入具体包后，新增模式测试失败，其余 17 项通过。随后接入 [CIDR 与端口闭区间](../internal/verify/range_input.mbt)，先检查两端的原始数字，再用下端点复用单包校验。具体包模式仍拒绝范围。临时导出曾漏掉新包，改由 [Wasm 归档](../benchmarks/m7/check_equivalence.py)与 [Native 探针](../benchmarks/m7/native.py)共用清单。

Windows Wasm 调试、发布及 WSL Ubuntu 24.04 Native 发布的命令测试各通过 19 项。临时 Git 树可构建两种 CLI 和 Native 库探针，12 组输入在 Wasm、Native 的标准输出、标准错误及退出码一致。另测具体包 50,000 步成功、50,001 步退出 2 且标准输出为空。[比较器测试](../benchmarks/m7/test_equivalence.py)两项通过。独立副本中分别放行第 17 条范围、改变违反优先级、漏算末尾换行、接受非整数、接受倒序区间和丢掉上界，[命令](../cmd/main/verify_wbtest.mbt)与[范围输入](../internal/verify/range_input_wbtest.mbt)断言均检出对应变异。恢复后两包测试 19、22 项通过。本项未测 Windows Native 或远端 CI，提交后需用新 `HEAD` 归档复测。

## 2026-12-23（UTC） · Codex · M8b 具体包回归、命令行对照与范围独立模型

先用四行规则和两条相同 TCP 22 查询检验旧版 CLI，`verify` 尚未识别，预期退出 4 的断言得到 2。[六组 MoonBit 回归](../internal/verify/verify_wbtest.mbt)在 Windows 的 Wasm、Wasm GC、JS 调试和发布构建均通过。A/B/C 分别有 2、1、0 个违反，Docker 第 12 行未裁决，保留原始包与完整调用路径。

[进程验收](../scripts/check_m8b.py)在 Windows Wasm 发布版和 WSL Ubuntu 24.04 的临时副本通过。后者使用 Zig CC，Native 与 Wasm 的 11 份具体包 JSON 和退出码一致，另查 13 项错误输入或超限。24 项检查中 23 项用单包 `trace` 回放，第二张同名表按行号与 `missingCommit` 核对。全文件诊断另与 `analyze` 对照。此项未验证 GUI 或真实内核。

范围实现前独立枚举 16 点，A 仅在 `203.0.113.8/30` 的 4 个地址访问 22 时违反，C 全部符合。只在端口上界违反的用例先在旧版 CLI 因缺少 `--mode` 退出 2，期望为 4。加入[范围对照](../scripts/check_m8b_ranges.py)后 Windows Wasm 发布版通过 7 份范围报告，逐点验证四轴覆盖与互斥，回放 4 个违反分区的代表包。1024 个单点中 256 个有追踪，768 个因分区限额保留未知。临时副本把反例序号强制输出为 `null`，端口上界用例检出 `Expected 1, got None`，还原后全部 18 份报告通过。模型只覆盖手写子集，范围模式 Native 由整体验收另查。

## 2026-12-23（UTC） · Codex · M8b 具体包判定、输入与范围划分

[四行测试](../internal/verify/minimal_wbtest.mbt)先用只保留追踪、尚未判定预期的实现运行。TCP 22 禁止放行的断言按预期失败，得到 `Undecided != Satisfied`。[验证器](../internal/verify/verify.mbt)随后接入精确裁决与禁止放行两种判定，逐项保留原始要求、表序号和完整追踪。未知条件未裁决，无效输入在追踪前报错。

Windows 默认 Wasm 的 `moon test internal/verify --deny-warn` 通过 7 项。仓库外临时副本依次让禁止放行拒绝 `REJECT`、把 `REJECT` 算成 `DROP`、忽略默认策略、把未裁决算作符合、允许禁止放行的包得到 `ACCEPT`，五次都触发对应断言。恢复后 7 项再次通过。

[输入测试](../internal/verify/input_wbtest.mbt)先用空实现复现 `[] != [NoAccept, Exact(Drop)]`。新解析器按序提取 `expect`，把其余字段传给 [M8a 内部校验函数](../internal/compare/input.mbt)，保留数字原文、重复键检查和单项错误的零基序号。`compare` 仍拒绝 `expect`。Windows 上 `internal/verify` 与 `internal/compare` 合计 22 项在 Wasm、Wasm GC、JS 的调试和发布构建均通过。本分项未验证 Native 与进程退出码，留待命令行集成复测。

[范围划分测试](../internal/verify/partition_wbtest.mbt)先复现漏掉端口 65535 的错误。随后按全表地址和端口切点[惰性生成分区](../internal/verify/partition.mbt)，不计算完整笛卡尔积。对 48 个分区逐一测试 0 至 49 的预算，检查结果与剩余范围互斥且覆盖全部 256 个组合。另测 IPv6 全地址空间的进借位和 `256⁴` 个分区只取 7 个的情形。此时 `internal/verify` 的 22 项测试在前述三个后端的调试和发布构建均通过。临时副本分别漏掉右端点、丢失剩余范围、忽略子链，得到 `Proven != Violated`、`232 != 256`、`1 != 48`，恢复后 22 项再次通过。

## 2026-12-23（UTC） · Codex · 生态路线、M8b 验收与下一位 AI 交接

根据维护者提供的 `ecosystem-reference-brief.md` 更新[路线图](../ROADMAP.md)、[README](../README.md)和[交接](../agent.md#下一位-ai-从这里开始)，新增[生态边界与外部参考](ecosystem.md)。核对本地及远端引用，`m8a.1-stable` 仍指向 `e2381b9`，[已通过检查的 `b334525`](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51233412251) 是其后的文档提交。简报中的月份、工作量与版本号保留为规划参考。

主仓先做 M8b.1，使用 MoonBit 内部实现核对具体包预期。已给 [Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) 补充四行样例、反例回放、独立穷举、变异与体积检查，回读确认原内容保留，仍开放且为 0/4。配套项目各自负责语法、语义与测试，单向复用已发布网络类型。没有开新仓、引入依赖、改动接口或发包。

**验证**　全目标静态检查、默认 Wasm 305 项测试、发布版示例、11 组双版验收和 52 条独立模型追踪通过。`check_source.py` 与 `check_package.py --version 0.1.0 --no-update` 分别验证了本地源码与已发布包的 README 示例。稳定标签的干净归档可构建 CLI、JS 桥和离线 HTML，独立区间调用方在 Wasm 和 JS 均输出 `true`，[记录了五项产物大小](ecosystem.md#体积与依赖验收)。

**边界**　用现有追踪器复核四行样例，TCP 22 在第 3 行 `REJECT`，23 由第 2 行默认 `DROP`。手工展开两个网段的 16 个组合，A 有 4 个违反预期，C 全部符合。复现了 CLI 缺参数时的帮助换行转义，留作独立小项。以上检查没有实现 M8b，也没有验证第三方工具互操作、真实内核、Native、浏览器或新一轮远端 CI。

## 2026-12-23（UTC） · Codex · 创建 M8b 跟踪 Issue 并提交规划

核对 GitHub 历史 Issue 后，按维护者要求创建 [#15 · 用 MoonBit 验证单份 filter 规则的预期裁决与有限范围](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15)。回读确认 Issue 开放，四项任务均未勾选。[README](../README.md)、[路线图](../ROADMAP.md#m8b-开发进度)和[交接](../agent.md#接手状态)均已关联该单。同步更正旧任务状态，本轮没有关闭任何 Issue。

提交前通过全目标静态检查、默认 Wasm 305 项测试、README 独立调用方与 11 组双版验收。本次只提交文档，保留 `m8a.1-stable`，未引入 M8b 代码。推送后按新 SHA 单独核对三平台检查及 Pages，结果随交付回复提供。下一步为 M8b.1 具体包预期校验。

## 2026-12-23（UTC） · Codex · 更新 README 与 M8b 开发计划

核对本地 `HEAD` 与带注释标签 `m8a.1-stable`，均指向 `e2381b9be8bb52c74738c6bdb2b8ec1825eda749`。[三平台及 Pages 验收](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51230903731)属于该稳定提交。本轮更新 [README](../README.md) 的版本选择、双版示例及命令表，区分在线工作台、稳定源码和 `v0.1.0` 下载版。同步更新[交接](../agent.md#接手状态)。

[路线图](../ROADMAP.md#m8b-开发进度)将 M8b 拆为具体包预期校验、命令行与 JSON、有限范围验证、独立复核与交付。实现进度为 0/4。下一项是用 MoonBit 实现 M8b.1，保留单包未裁决的停止原因，分别检验“禁止放行”和“必须 DROP”。

用现有命令核对规划样例。四包预期依次为 `DROP`、`ACCEPT`、`DROP`、`ACCEPT`，A、B、C 分别有 2、1、0 个包违反预期。另用临时脚本将两个 IPv4 `/30` 与目的端口 22、23 展开为 16 个组合交给 `compare`，A 有 4 个组合不符合，C 全部符合。另查显式 `REJECT` 与 Docker 未知状态。这些结果用于设计验收样例，尚未实现自动预期判定或范围验证。

本轮全目标静态检查、默认 Wasm 305 项测试、README 独立调用方、Wasm 发布版示例与 11 组双版验收均通过。仅修改文档，未复跑 Native、浏览器或远端 CI，未移动稳定标签。

## 2026-12-23（UTC） · Codex · 固定 M8a.1 稳定基线

按维护者要求，在 M8b 开始前将 M8a 与 M8a.1 一起纳入版本控制，并将[以 MoonBit 为核心的开发原则](../agent.md#开发原则--以-moonbit-为核心)写入交接。核对本地与远端 `main` 起点均为 `57b2b15`。检查 39 个待提交文件，包括 13 个新增文件，未纳入 M8b 实现或本地构建产物。

推送前复跑全目标静态检查。Windows 本地调试和发布版各通过 Wasm 305、Wasm GC 281、JS 292 项。Wasm 发布版通过 11 组批量验收，README 独立调用方通过，根包和两个命令的生成接口与 `v0.1.0` 一致。Native 与其他平台的本轮验收按本次提交的 Actions 结果核对。

仅在推送到 `main` 的准确提交通过 Windows、macOS、Linux 和 Pages 后，给该提交添加带注释的 `m8a.1-stable` 标签。最终 SHA 和运行链接记录在标签注释及交付回复中。[恢复步骤](../agent.md#接手状态)采用独立工作树，保留 M8b 后续改动。本次不更新下载包、Mooncakes 或 Issue 状态。

## 2026-12-23（UTC） · Codex · M8a.1 首轮独立审查修复与整体验收

接手 `57b2b15` 上未提交的 M8a 工作区。上一轮只读审查的五组发现由本轮处理，范围为双版对比、工作台、平台兼容与测试。下面三条分项记录保留各自的实测范围。未改变根包公开接口和单包规则匹配语义。

### 审查问题与处理

- **P2-01 回放定位。** [工作台](../web/compare.js)统一回放进度和源码高亮，区分执行步骤与停止位置。在最终离线版复现原来的两个场景，`LOG → DROP` 的第 1 步两侧都高亮第 3 行，`RETURN` 后仅默认策略不同则两侧同时指向第 2 行。
- **P2-02 验收盲区。** [批量验收](../scripts/check_m8a.py)独立核对每侧全文件诊断与首差位置。对最终源码的临时副本分别删除 SARIF 静态发现、删除显式选表时的解析诊断、将左侧或右侧停止位置误作首步。四项变异均被对应断言检出，还原后正常用例通过。
- **P2-03 回包与导出。** [离线 Chrome 验收](../scripts/test_web.cjs)拒绝端口、分类、步骤及 SARIF 路径等字段不一致的结果，第二侧渲染失败后仍可导出上一次完整报告。双版复制与下载使用紧凑格式。30000 步 SARIF 复制从 30535287 字节减至 8749987 字节。
- **P2-04 报告组装。** [分段写入](../internal/compare/report.mbt)复用根包的单包输出，直接保留序列化后的步骤和 `codeFlows`，只解码需要补充属性的 SARIF 追踪头。累计 UTF-8 字节，超限不输出部分报告。新增[多字节、转义和事件顺序回归](../internal/compare/report_wbtest.mbt)。当前仍缓存整批追踪与最终字符串，单包渲染布局改变时需同步复核。
- **P3 输入与兼容。** [命令行](../cmd/main/main.mbt)区分 POSIX 文件名和 Windows 扩展路径，16 MiB 限额包含末尾 LF。工作台查询支持一个开头的 BOM。[桥接来源校验](../cmd/web/compare.mbt)拒绝未经编码的中文和非法百分号转义，保留正确转义。补充[未建模连接状态的解释](m8a.md#如何读报告)和测试，只有未记录的条件参数值改变时，仍可能两侧都未裁决且无可观察首差。

### 相同负载下的复测

Windows 上对照审查留存的 M8a 和本轮 M8a.1 发布构建。两侧来源名为 `a`、`b`，`filter/INPUT` 默认丢弃，重复 `-A INPUT -p udp -j ACCEPT` 后到达链尾。CLI 为 99 条规则 × 250 个包，JS 桥为 299 条规则 × 50 个包。每个包都使用[样例首包](../examples/compare/packets.json)。两侧分别执行，共 50000 和 30000 步。每项交替运行修复前后版本各三次，下面为冷启动进程中位数，包含运行时。JS 使用 Node 24.24.0，未测浏览器峰值内存。四组输出在各自的修复前后逐字节一致。

| 场景 | 峰值工作集，修复前 → 后 | 耗时，修复前 → 后 |
|---|---|---|
| Wasm CLI JSON | 128.3 → 57.9 MiB | 532 → 268 ms |
| Wasm CLI SARIF | 281.1 → 97.6 MiB | 1034 → 503 ms |
| JS 桥 JSON | 323.8 → 96.1 MiB | 534 → 193 ms |
| JS 桥 SARIF | 486.2 → 148.4 MiB | 837 → 302 ms |

### 最终验证与边界

- Windows MoonBit `0.1.20261126` 的 Wasm 305、Wasm GC 281、JS 292 项，WSL Ubuntu 24.04 MoonBit `0.1.20261207` 与 Zig CC 的 Native 294 项，调试和发布版均通过。两套工具链的全目标检查、格式及接口一致。独立源码副本的覆盖率为 4695/4957。Native 的标准库生成代码仍有未使用表达式警告。
- 独立 Python 递归模型以种子 `371961` 复测 60 对双栈策略，每对 160 个包，正反向合计 19200 次比较。15242 次未裁决、2222 次相同、1048 次路径改变、688 次裁决改变，均符合模型预期。模型只覆盖生成子集，脚本在临时目录运行。
- 11 组双版请求的 22 份报告，JS 和 Native 各与 Wasm 对照通过。另加一组解析错误，12 份 SARIF 通过官方 2.1.0 Schema 和 URI 格式检查，12 组 JSON 与 SARIF 的解析值与审查前一致。工作台单版 34 份、图布局 7 项、断网 Chrome、项目子路径均通过。
- Wasm 与 `d73a0ac`、`a91052c` 各 1528 份单版报告逐字节一致。两后端示例、52 条参考追踪、108 条长链追踪、246 份策略与 2950 组预算、M7 边界、归档检查、比较器负例、源码调用方、JS 和 Native 探针构建通过。既有变异 70 + 56 + 10 项全部检出，发布版测试对照 205 项通过。
- 未修改主机防火墙。未验证 Windows Native、macOS、真实网络共享、远端 Actions 与 Pages。尚未提交、推送或发布。下一步在获授权推送后按最终 SHA 验收三平台和 Pages，后续再评估具体包的预期裁决。

## 2026-12-23（UTC） · Codex · M8a.1 双版报告验收补强

[命令行验收](../scripts/check_m8a.py)改用每侧同名文件的单版 `analyze` 逐项核对 JSON 解析与静态诊断、SARIF 非追踪结果及规则目录，显式选表时仍核对整份文件。另查 `TRACE001` 关联属性、源码行列、步骤顺序和事件。新增跳转目标缺失与正常跳转的正反两组样例，要求首次不同发生在序号 1，缺目标侧停在第 3 行，另侧执行第 5 行。[工作台对照](../scripts/check_web.py)先校验 Wasm 结果，再与 JS 比较。

Windows 实测 Wasm 发布版 11 组、单包参考模式、JS 与 Wasm 的 34 份单版和 22 份双版报告通过。在仓库外对审查时的源码副本分别注入丢失 SARIF 静态诊断、丢失显式选表解析诊断、左侧或右侧停止位置误作首步共 4 项变异，均被新增断言检出。恢复原版后对应样例通过。本项未单独执行 Native，合并后需用最终源码重跑跨后端检查。

## 2026-12-23（UTC） · Codex · M8a.1 工作台回放和报告校验

修复[双侧回放](../web/compare.js)的步骤与源码高亮错位。无差异从首步开始，默认策略不同且最后一步为 `RETURN` 时，两侧同时定位入口链声明。更新视图失败时恢复原表选择、播放位置和报告。显示结果前核对原查询、分类和首差，导出时比对诊断、来源、停止位置和每一步 `codeFlows`。支持带一个 BOM 的查询文本。双版复制和下载均改为紧凑 JSON，单版格式保留。

[浏览器测试](../scripts/test_web.cjs)在旧版复现缺步骤回包仍显示成功，修复后 Windows 离线 Chrome 和项目子路径通过。涵盖五种异常 JSON、六种异常 SARIF、第二侧渲染异常、同路径和停止位置、IPv6 点分尾部与协议别名。另用 50 个包、每侧 299 次跳过及链尾共 30000 步测试，复制和下载分别得到 3613544 字节 JSON、8749987 字节 SARIF，均在 12 MiB 内。未验证其他浏览器或线上部署。

## 2026-12-23（UTC） · Codex · M8a.1 命令行来源路径与输出限额

修复 [CLI 来源 URI](../cmd/main/main.mbt)误将 POSIX 的反斜线识别为路径分隔符、误将 Windows 扩展长度路径中的问号识别为 UNC 主机名的问题。按 `@path.sep` 选择主机语义，对保留字符按 UTF-8 百分号编码。`compare` 为标准输出的末尾换行预留 1 字节。补充[跨平台路径](../cmd/main/main_wbtest.mbt)和[含多字节字符的输出限额](../cmd/main/compare_wbtest.mbt)回归。

Windows Wasm 和 WSL Ubuntu 的 Wasm、Native 各通过 13 项命令行调试及发布测试。在临时目录中用实际文件核对两种报告，Windows 扩展盘符与普通盘符得到相同 URI，Linux 的 `a\b.v4` 与 `a/b.v4` 分别得到 `a%5Cb.v4` 和 `a/b.v4`。SARIF 含换行恰好 16,777,216 字节时成功，原先会输出 16,777,217 字节的请求改为退出 2 且标准输出为空。UNC 仅做路径转换单测，未访问网络共享，未测试 Windows Native 或 macOS。

## 2026-12-23（UTC） · Codex · M8a 集成与 filter 规则验收

从 `57b2b15` 接手，先复跑原有单包参考样例，再把[批量比较](../internal/compare/compare.mbt)、CLI、[工作台桥](../cmd/web/compare.mbt)和双侧回放接起来。下面三条分项记录保留各自验证范围。本条记录集成后的结果。

### 改动与实测

- 共用[整批输入校验](../internal/compare/input.mbt)和[双侧报告](../internal/compare/report.mbt)。先检验查询再追踪，每侧只解析和分析一次。实测小数可能被 JSON 浮点转换舍入成合法端口，现按数字原文检查端口、步数与桥接对比表序号。补测字段误拼、重复键、同 URI 不同表、空步骤、接口前缀与否定网段。
- 新增[修改后规则](../examples/compare/after.v4)和[四包查询](../examples/compare/packets.json)。A → C 只改第 6 行。外部 Redis 改为第 7 行丢弃，外部 SSH 改为第 3 行默认丢弃，HTTPS 仍由第 6 行放行，管理网 SSH 由第 6 行改为第 8 行放行。A 的 `FW007`、`FW001`、`FW002` 在 C 中均未出现。Docker 状态未知仍为未裁决。
- [验收脚本](../scripts/check_m8a.py)保留独立单包模式，默认用 Python 复核分类与首次不同，再检查 JSON 和 SARIF 两侧的来源、步骤和停止位置。9 组输入共 18 份报告，Native 与 Wasm、JS 与 Wasm 均一致。Linux CI 加入 Native 检查。更新 [README](../README.md)、[路线图](../ROADMAP.md)、[M8a 说明](m8a.md)和[交接](../agent.md)。
- 在 Wasm CLI 上每侧每包 100 步，250 个包合计 50000 步时 JSON 和 SARIF 均成功，251 个包整批拒绝。JS 桥每侧每包 300 步，50 个包成功，51 个包拒绝。两端另测长链、超出包数上限和长链名使 SARIF 超出字节上限，失败均未返回部分报告。

### 回归与边界

- `moon check --target all --deny-warn` 通过。调试版和发布版各通过 Wasm 300、Wasm GC 280、JS 289、Native 291 项。Windows 使用 MoonBit `0.1.20261126`，Native 在 WSL Ubuntu 24.04 的独立源码副本使用 MoonBit `0.1.20261207` 和已有 Zig CC。C 编译器对 MoonBit 标准库生成代码有未使用表达式警告。旧构建目录有一处不可读，在仓库外用同一份源码测得覆盖率 4580/4841，未修改目录权限。
- Wasm 和 Native 的 A/B/C 共 12 条追踪、52 条参考追踪、108 条长链追踪均通过。Wasm 与 `d73a0ac`、`a91052c` 各 1528 份单版报告逐字节一致。跨链对照 246 份策略、2950 组预算通过。M7 边界、比较器负例、归档核验、README 源码调用方和 JS 探针构建通过。
- [源码导出](../benchmarks/m7/check_equivalence.py)纳入新内部包。用临时源码树验证 Native CLI 和库探针均能独立构建。两套工具链复核新增接口与格式，根包及命令入口接口保持不变。工作台单版对照 34 份、图布局 7 项、离线 Chrome、项目子路径和工作台分组变异 10/10 通过。
- 仅使用离线规则与模拟包。未操作主机防火墙，未跑完整基准计时或重新发布。没有提交、推送或新 Actions 运行。后续建议先为具体测试包定义预期裁决，保持未知状态独立，再评估有限范围验证。

## 2026-12-23（UTC） · Codex · M8a 比较核心

在 [internal/compare](../internal/compare/compare.mbt) 复用单包追踪，按序保留重复包和两侧的完整结果。按表序号查询时仅在同步追踪期间临时调整顺序，以保留原解析标记和静态诊断顺序。比较结构化事件及结束原因，忽略源码位置。单侧耗尽步数归入未裁决，整批超限则不返回部分结果。

[6 项专项测试](../internal/compare/compare_wbtest.mbt)在 Wasm、Wasm GC、JS 的调试和发布版均通过。覆盖 A 与 C 逐包对照、左右互换、行号移动、跳过的动作、未知状态、同名表、空路径和 IPv6 预算边界。此项未单独运行 Native 或端到端导出，集成时需复核两端报告中的首次不同与停止位置。

## 2026-12-23（UTC） · Codex · M8a 命令行

在 [命令行](../cmd/main/main.mbt) 接入 `compare LEFT RIGHT PACKETS`，先校验整批查询，再各解析一次规则。三份输入至多一份从标准输入读取。为保留另一侧的追踪，显式空表按缺入口处理，空文件仍拒绝。新增[四项测试](../cmd/main/compare_wbtest.mbt)，覆盖查询文件字节限制、表序号、来源 URI 和两侧退出码优先级。

`moon check cmd/main --target wasm,native --deny-warn` 通过。Wasm 调试版和发布版各通过 11 项命令行测试。另用发布版运行 15 个临时场景，每侧 99 条跳过规则加链尾，250 个重复包合计 50,000 步可输出 JSON，251 个包返回 2 且标准输出为空。本项未单独执行 Native，后续按整体验收复核。

## 2026-12-23（UTC） · Codex · M8a 双侧回放

在[离线工作台](../web/compare.js)增加双版视图，复用单版编辑器、Worker 和导出逻辑。默认演示 A → C，允许两侧独立选表，按测试包定位首次不同和停止位置。先在页面外构建两条路径，再同时更新结果，避免一侧渲染中断后导出混合报告。查询原文交给 MoonBit 检查重复字段。[工作台说明](../web/README.md)补充了使用方法和桥接协议。

在 Windows 构建单文件 HTML 并运行[断网 Chrome 验收](../scripts/test_web.cjs)，单版、双版与项目子路径均通过。核对了管理网 SSH 的第 6、8 行、左右同名表的不同序号、缺表、超时、取消、渲染和导出失败恢复、320 像素宽的长路径定位。图布局 7 项、变异判定 5 项通过，原工作台分组变异检出 10/10，零错误。收紧 SARIF 校验和调整长路径居中后重新运行了浏览器验收。未测试其他浏览器或线上 Pages，发布后需另行核对。

## 2026-12-23（UTC） · Codex · 工作台异常恢复、基准核验与 M8a 方案

从 `c09b818` 接手。用户要求修复增量审查发现的三项问题，分组验证并规划下一阶段。本轮同时建立开发日志，在 [AGENTS.md](../AGENTS.md) 和[交接约定](../agent.md#每位接手者都要亲自写交接和开发日志)中明确每位接手者的记录责任和只读例外。

### 做了什么

- `3002c63` 修复工作台收到结果后渲染失败仍显示忙碌的问题。先校验回包，再更新视图。失败时保留上一次完整报告和播放位置，异步导出失败单独提示。
- `682e575` 让 Native 基准在相同输入和预算下检查不同版本的流分析步数，同时允许优化改变候选访问量。新增归档校验和负例。
- `2c3813a` 将 M7 CLI 边界、M8a 参考样例、比较器单测和归档核验接入 Linux CI。长时间基准保持单独运行。
- `1ec3539` 归档[修复证据](audit-c09b818.md)，制定 [M8a 方案](m8a.md#后续实现与验收)。本轮未改 MoonBit 分析器或公开接口。

### 实际核验

- 旧版离线浏览器可复现按钮卡住及页面与导出不同步。修复后，离线 Chrome、项目子路径、34 份桥接报告、10 项工作台变异通过。另用临时副本注入 5 种恢复逻辑错误，均被对应断言检出。
- 调试和发布版均通过 Wasm 285、Wasm GC 271、JS 278、Native 278 项。跨链对照 246 份策略、2,950 组预算通过。与 M6、v0.1.0 的扩展报告对照各 1,528 份一致。
- 比较器单测 7 项通过。原始归档和本轮重测均通过 10 组 Native 跨版本步数检查和 18 对 JS/Native 同版计数检查。未覆盖原始归档。
- [`1ec35391cd29c556bc2f1fcd0c9ae3a84bce02fd` 的 Actions](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51215698802) 中 Windows、macOS、Linux 和 Pages 均成功，在线工作台已核对回包校验及渲染恢复代码。

### 边界与下一步

本次使用模拟包和离线故障注入，没有操作主机防火墙。M8a 已有验收样例，尚无正式批量入口。建议先在 MoonBit 内部比较两份追踪，验证未裁决优先、左右互换和首次不同的位置，再分步接入 CLI 与 JSON、工作台双侧回放和 SARIF。
