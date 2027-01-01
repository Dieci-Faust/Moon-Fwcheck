# Moon-Fwcheck 总路线图

## 2027 年第五轮目标

**从一条可复算的变化，走到整个端口域的结论。** 第四轮以四仓同名注释标签 `checkpoint-2027-01-01-r4` 保存，见[十二人复审](docs/development-log.md#2027-01-01utc--codex--第四轮四仓复审与第五轮目标)。第五轮优先让使用者能回答三个问题：哪一包改变了，证据能否独立核对，大报告超出输出上限时还能知道什么？

| 仓库 | 第五轮交付 | 验收重点 |
|---|---|---|
| Moon-Fwcheck | M25.1 独立小域证据检查器，在另一进程读取两版原文、查询和报告，从限定语法独立推导结果 | 先做 07、08、09 同一 32 包样例，核对 96 次归属，46 个已判和 50 个未知。独立检查覆盖、互斥、首条命中、默认策略、预算与双侧停止行。漏格、重复、换方向、伪造行号或越预算一律拒绝。明确不支持的语法，禁止回调被测求值器或用手算填补未知 |
| Moon-Fwcheck-Playgrounds | P20 在已核对的具体包上显式复制复核信息，保留格号、端口、双侧结果与定位。补上收起详情后重建的焦点回归 | 09 格 5 的所选 `.3:22` 与代表包 `.2:22` 必须可区分。过期、未知、尚未复核和固定状态只读时不得冒充已核验。复制须主动触发，默认不带本地绝对路径或整份规则。可见折叠项恢复到标题，隐藏项不抢焦点 |
| Moon-Netpol | M2.6.4 在 `--compare-all` 上提供显式的仅摘要模式。复用整批校验与精确统计，保留默认完整报告 | 在 4 MiB 恰好与多 1 字节的原例上验证。完整模式仍通过或整体拒绝；摘要模式只在所有计算成功后输出清楚标识的统计和省略的区间数。代表、证据、区间三类上限不变。复核 green 的增撤和仅证据变化，禁止默认静默降级 |
| Moon-Nftcheck | M4.4 固定 IPv4 TCP 源、目的和源端口，按闭区间比较两版单链规则的全部目的端口，先做独立 MoonBit 消费端原型 | 从已有 M4.1、M4.2 的规则端点分段，覆盖 0–65,535 共 65,536 点。两组换序均仅 8001 改判，另列动作相同但命中位置有变的区间。独立逐点核对，补 0、65535、空命中及未知输入。保留 M4.3 固定来源与模拟记录，推导结果不计为内核实测 |

**共同约定。** 每位负责人先更新本仓路线图，补独立预期与反例，再实现、验证和交叉复审。本人更新专项交接、`agent.md`、开发日志及使用说明。保留原始证据和已发布版本，不改生产默认分区或既有限额。第五轮仅做本地开发，不提交、推送、操作议题或发布。新一轮 Linux 采集、M9 发包、真实集群和留出集另行安排。

## 2027 年第四轮目标

**让每条变化结论能从固定输入独立复算，并说明哪些地方证据不足。** 第三轮源码以四仓同名注释标签 `checkpoint-2027-01-01-r3` 为回溯点，不改变已发布版本。先核对各仓标签与通过检查的主线提交一致，再从干净的新会话接手。第三轮结论见[复审记录](docs/development-log.md#2027-01-01utc--codex--第三轮四仓复审与第四轮目标)。

| 负责人 | 交付 | 可以独立判定成败的例子 |
|---|---|---|
| Moon-Fwcheck | 原生 Linux 证据复验与 M22.3。固定探针、输入和核验脚本的版本，单仓取回只需对应仓库。对已归档的两批原生 Linux 与 WSL2 结果做离线对照。扩展无环用户链的生成和同因缩减 | 四轮原生 Linux 与两轮 WSL2 每轮 240 个查询、8 个校准。逐 ID 比裁决、停止行、命中集合，严格区分旧记录的读表限制。混批、被改计数器、当前检出与固定脚本不一致应能检出。图测试至少覆盖两种不同可达拓扑，验证相同首差但不同中断或轨迹不能相互替代 |
| Moon-Fwcheck-Playgrounds | P19 从打开报告到首次选点的键盘与筛选连续性。用真实 HTML 默认状态校准测试桩，保留报告过期和替换时的隔离 | 09 首次选点前调整「动作未变」，矩阵 0 → 1 后重建仍保留入口。选 13 后返回、移至 14、再到筛选控件，重建不得抢回焦点。220 与 481 像素宽、键鼠、过期及三档 46 个已判和 50 个未知都回归。分别报告合成事件、真实宿主和未完成的人工验证 |
| Moon-Netpol | M2.6.3 固化三空间全域反例和预算边界，提供可重复的规模与覆盖统计，优先判断现有限制在哪里截断真实用例 | 加入同属 west 的 green/p，两版各五个 Pod，20 对 × 65,535 = 1,310,700。local、west、split 三个变体新增和收回分别为 1/1、2/1、2/0。独立逐点或位集对照，逐侧核对隔离与证据。4 MiB 两边分别完整输出和整批拒绝，不改默认上限 |
| Moon-Nftcheck | M4.3 为区间与匿名集合创建独立的 Linux 对照清单及离线核验器。分列工具语法、模型裁决、实际观测，保留原 M2.4 的 28 项及摘要 | 两种规则顺序分别覆盖 22、7999–8003，只有 8001 改判。补端点、无命中、拒绝输入及缺少计数的负例。固定规则、查询和来源摘要，验证前后计数变化，模拟记录不可计入实测。实际发包或部署新探针另行安排 |

**交付约定。** 各仓先更新本仓路线图，再开发和独立复验。负责人亲自更新专项交接、`agent.md`、开发日志及使用说明，写清基线、复跑命令、实测和缺口。第四轮仅在各自仓库开发，不自动提交、推送、改议题或发版。保留现有原件、旧包、实验目录与历史证据。先使用已取回的材料，不改测试机、宿主防火墙或真实集群，不读取独立留出集。M9 三例、正式词法复用和 M26 仍需各自的验收。

### 主仓第四轮验收细则

基线 `checkpoint-2027-01-01-r3` 解引用为 `a58669292459fe0774f3916fcc6ab2c805fa4b87`，与本地 main 相同。保留旧包和构建。只在本地验证，干净副本另建。

1. **单包复核。** 取回与离线入口共用校验。在受信版本表中区分两批安装清单，按任务只导出相应 Git 提交的探针、输入、核验脚本与必要依赖。禁止从回包或当前配套工作树加载代码。检查摘要、任务身份、成员和路径边界，保留失败日志与部分记录。验证重复取回、旧版、错版、脚本被改、缺件和越界。
2. **历史对照。** 逐一复验 06:25:10、06:27:28 UTC 两批四项原件，缺失则该项未验。M10 四轮原生 Linux 与两轮 WSL2 按固定顺序和 ID 核对每轮 240 项与 8 个校准的裁决、停止行、命中集合。拒绝混批、计数篡改、重排和缺读表状态，单列历史原件只能依赖固定摘要的字段。区分复测次数和独立样本数。
3. **M22.3。** 固定种子，至少两种可达无环图，含共享后缀。固定入口可达源码、位置与来源，在不可达区域改变边与规则。两分区各对照自身，保留手算及可达阳性。构造首差与费用相同、后续中断位置或轨迹不同的缩减候选，重放原例和保因缩减例，逐一删除剩余编辑检查局部最小性。按实际拓扑、预算与后端列覆盖。
4. **交付。** 独立复审，副本跑离线正反例、四端调试及发布测试、接口和格式检查。生产 API、格式、预算、默认分区不变。M21 词法复用、M26 不进生产。

**主仓本地验收。** [独立入口](scripts/linux_lab/README.md#只复核本地归档)复验八份原包。[M10 六轮](docs/m10-pilot.md#六轮离线对照)的 240+8 项逐 ID 一致，WSL2 的 1,488 次读表状态仍未知。[M22.3](benchmarks/m22/README.md#m223-共享后缀)以 B、S、T 为三个合流点，每端每模式 4,608 次对照，52 与 60 步的等费反例都缩至第 1、3 条。见[复审、命令及限制](docs/VERIFICATION.md#第四轮离线复验)。下一步待另行安排新环境采集，补齐带读表状态的 WSL2 对照，并扩展多层无环图。

## 2027 年第三轮目标

**用可回放的证据回答两个问题。哪些连接发生了变化？为确认这些变化，哪些工作可以省掉？** 主仓先验证重复扫描的实际代价，Playgrounds 保留用户正在核对的包。Netpol 扩展到所有 TCP 目的端口，Nftcheck 分析同一规则中多个不连续的端口段。各自的观察点和端口域分开计算。

### 四仓本地验收

| 仓库 | 本轮交付 | 完成条件 |
|---|---|---|
| Moon-Fwcheck | [M21.3 隔离试验](benchmarks/m213/README.md)与 [M22.2 用户链性质](benchmarks/m22/README.md#m222-用户链)已本地通过 | [万条取反组](benchmarks/m212/README.md)全局模式下，Native 和 Wasm 再次扫描各耗 35.89、38.32 ms。对同输入交替运行原版及候选，比较完整进程、峰值、解析与准入。核对原始报告字节、诊断位置、退出码和预算。保留无收益和退化组。用合法无环调用、返回和不可达链验证两种分区，缩减后必须复现同类故障 |
| Moon-Fwcheck-Playgrounds | P18 在双栏定位后恢复所选包，并核对打包的宿主、worker 与引擎是否配套 | 09 样例选 `.3:22`，原格 5 代表包仍为 `.2:22`。核对两侧后切回同一报告，恢复选点和筛选，从矩阵索引 13 右移到 14，只有一个 Tab 入口。报告过期、替换或切换时不得串用状态。用 P16/P17 混搭作为打包负例，保留三档 46 个已判与 50 个未知 |
| Moon-Netpol | 复核 [M2.6.1](https://github.com/Dieci-Faust/Moon-Netpol/issues/3) 的两个不同变体，实施 [M2.6.2](https://github.com/Dieci-Faust/Moon-Netpol/issues/4) 全 TCP 目的端口比较 | 固定对象与有效标签，四个 Pod 的 12 个有向对 × 1–65,535 共 786,420 项。基线允许 458,746 项。只把文档 8 的 east 改为 west，新增 1、收回 1、相同 786,418。另向原入站规则追加 80，最终许可不变，单侧变化 1 项。独立 MoonBit 逐点核对，超预算整批返回 `UNSUPPORTED` |
| Moon-Nftcheck | M4.2 匿名 TCP 目的端口集合，区分注册表旧版和本地候选 | 先限定规范数值单点和不相交闭区间。默认允许，`tcp dport { 22, 8000-8002 } drop` 与 `tcp dport 8001 accept` 调换顺序，核对 22、7999–8003，仅 8001 改判。保留原规则坐标、单链与同级路径。一条集合规则只算一次候选检查，单列元素上限，用独立模型核对 0 与 65,535 等边界 |

### 主仓第三轮验收细则

1. **M21.3 先做隔离对照。** 从同一组源码生成原版、一次扫描版及各自的计时副本。根包与准入包之间的试验桥接仅留在副本。复跑 M21.2 全部 14 组，再加 IPv4、IPv6、M19 及显式表头、符号、链、取反和词法错误等短输入。逐次核对报告原字节、诊断坐标、退出码、两方向、预算和未知，复用既有逐包手算。对每一端、每种分区交替运行两个未插桩发布版，轮换先后，单列峰值、波动、无收益和退化组。内部阶段在各自进程内计量。保留可独立复核的原始流和构建摘要。
2. **M22.2 再验用户链图。** 用合法无环图覆盖普通调用、goto、显式与隐式返回、共享目标、终止和预算中断。固定可达源码、来源和位置，只变不可达部分。每种分区对照自身基线，另用手算路径和可达变更校验。重放保留种子、原例、缩减例、原因、侧别与位置，不接受同格换因。

**主仓本地结果。** [2,080 次串行进程](benchmarks/m213/archive.json)的两侧扫描从四次降至两次。每侧万条取反、全局分区的普通版进程中位数从 258.64 降至 197.60 ms（Native），从 293.38 降至 257.85 ms（Wasm）。但 48 个短输入组合中有 25 个配对耗时比未降低，万条共享链局部 Wasm 工作集中位数上升 6.66 MiB。独立复核 1,820 次归属及 26 条非法诊断。用户链 1,728 次对照通过，合成中断差异从四条编辑缩至一条。见[验收及限制](docs/VERIFICATION.md#m213-词法复用与-m222-用户链)。试验桥接未进入主仓生产源码。

### 第二轮审查与交接

十位审查者分仓核对。主仓 [M21.2](benchmarks/m212/README.md) 归档及 [M22](benchmarks/m22/README.md) 既有费用反例通过。P17 实包的三档查询和 M19 复算通过。Netpol 指定查询和 Nftcheck 单区间的本地结果符合[第二轮预期](#netpol-与-nftcheck-并行任务)。发布版本均保持原样。

- 主仓已补[历史计时表校验](benchmarks/m212/README.md#复跑)和[同格异因缩减回归](benchmarks/m22/README.md#同因缩减和阳性对照)。P17 已加宿主与后台线程混用旧构建的打包和接收检查。页面重建可能丢失选择，交 P18 复现并修复。
- Netpol 的仅保留 Pod 条件和改为 west 在两空间得到相同计数。加入同属 west 的第三空间后，前者不新增 `green/p → blue/q:443`，后者新增。两组都要保留。Nftcheck 补同级链恰好用完预算的成功对照及旧包拒绝新区间的回归。
- 每仓负责人先更新本仓路线图，再实现和交叉复验。交付前亲自更新专项交接说明、`agent.md`、开发日志及相关使用说明，写明命令、结果和未验证范围。只做本地开发，保留原始材料和未提交成果，不改 GitHub 议题或发布。主仓公开接口、默认分区、报告格式与预算上限不变。M26 仍限后续离线研究。

## 2027 年第二轮目标

**让开发者知道预算花在哪一步，让使用者能复算矩阵中自己选中的包。** [第一轮](#2027-年第一轮目标)已在 Windows 本地交叉复验。万条稀疏规则在同样的 10,014 步内分别判完 6/16 和 16/16 个包，但端到端计时无法说明差距来自哪一阶段。P16 可以从 `.3:22` 找到格 5，目前按钮复算的是该格的代表包 `.2:22`。

**先补审查发现。** 主仓离线复核须拒绝同轮换序、构建或环境记录缺失、独立真值乱序。配套仓须在产出前拒绝同版号旧扩展，在接收时逐项核对三档矩阵共 96 个组合，并保持鼠标和键盘混用时只有一个矩阵 Tab 入口。保留首轮原始材料和旧版公开附件。

| 分工 | 第二轮要回答的问题 | 本地验收条件 |
|---|---|---|
| 主仓 M21.2 · [本地通过](benchmarks/m212/README.md) | 密集、通配、取反、共享子链和预算中断时，成本在哪里？ | Native、Wasm 各对照两种分区，分别给出同预算覆盖和同覆盖成本。保留[完整进程基线](benchmarks/m21/README.md)，单独测解析、准入、分区、追踪、整格复核、快照和写出，注明嵌套、计量开销与未拆开的部分。子链独立核对调用、返回、默认动作和中断。逐包、退出码、报告字节与未插桩版本一致 |
| 主仓 M22 首批 · [本地通过](benchmarks/m22/README.md) | 改动从所选入口不可达的合法规则，能否改变结果或预算？ | 从 [M18 三链](#m181-三链样例)出发，固定可达路径、行号和来源，覆盖三个入口、两种分区及零、部分、充足预算。每种分区对照自身基线。保留种子、原例、缩减例和同因重放命令，用可达变化和故意出错的测试替身检验测试有效性 |
| Playgrounds P17 · 本地候选已复核 | 在已核实的两版规则上，选中包的两侧路径是否支持原格结论？ | 明示所选包、代表包和原格号。用报告及有序原件绑定，在宿主或引擎内校验所选行列并重建包。格 5 的 `.3:22` 必须按自身复算，旧版第 3 行放行、新版第 2 行丢弃，`.2:24` 两侧仍丢弃。保留原格证据。原件过期、坐标越界、未知、固定状态或复算不符时不得声称核实成功 |

**主仓本地实测。** [M21.2](benchmarks/m212/README.md) 完成 672 次串行进程调用。万条取反同给 8,020 步，全局判完 36/64，局部判完 64/64。给足预算后局部节省 4,012 步，整进程中位数未降低。共享链万条时局部出现内轴回退，完整报告的生成成本最高。[M22](benchmarks/m22/README.md) 通过 2,688 次对照，合成费用错误从四条编辑缩至一条，仍为 5→6 步。见[复核记录](docs/VERIFICATION.md#m212-阶段成本与-m22-链隔离)。

**交付边界。** 主仓与 Playgrounds 沿用[三档共用样例](#共用验收样例)，只做本地候选。各负责人亲自更新本仓路线图、专项验收或交接说明、`agent.md` 及开发日志，列出复跑命令、实测与未验证项。主仓保持现有 CLI、报告顺序、默认分区和预算上限，配套仓沿用已发布依赖。M26 仍待[离线评估](#独立验证与算法优化)。暂不更新 GitHub 议题或发布。

### Netpol 与 Nftcheck 并行任务

2027-01-01（UTC），两个配套仓已在本地完成下表的指定样例。两仓通过主仓已发布的公开根包复用能力，互不依赖。新增验收项见[第三轮目标](#2027-年第三轮目标)。

| 项目与基线 | 本轮交付 | 可复验的完成条件 |
|---|---|---|
| [Moon-Netpol 0.2.0](https://github.com/Dieci-Faust/Moon-Netpol/tree/cda10000e78398e63789b60a4cd20d4d8e8a609e) | M2.6.1 固定快照下的双版策略比较，提供 MoonBit 接口和离线 CLI | 用 [cross.yaml](https://github.com/Dieci-Faust/Moon-Netpol/blob/cda10000e78398e63789b60a4cd20d4d8e8a609e/fixtures/cross.yaml) 显式列出 12 个有向查询。第 8 份文档的对端仅保留 Pod 条件后，TCP 443 两版均允许 8 项，须定位 `red/p → blue/q` 收回、`blue/p → blue/q` 新增。分列最终许可、单侧许可、隔离和证据变化。对象或有效标签变化时停止纯策略归因，批末出错无部分结果 |
| [Moon-Nftcheck 0.1.0](https://github.com/Dieci-Faust/Moon-Nftcheck/tree/93f2d96a88e1390951c3a6df82bae71cd0a964b3) | M3.4 核对独立安装和已有[联合回放](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/7aa8bc95173bd6e963d9383a08d5141113ef16f1/bridges/nftcheck)，M4.1 增加单个数值型 TCP 目的端口闭区间 | 分开记录注册表依赖与消费端证据。默认放行，先丢弃 8000–8002、再放行 8001，查询 7999–8003。调换两条规则后仅 8001 由丢弃转为放行。无需逐端口展开，单链与多链均须保留来源、顺序、同级可能路径及预算，独立线性模型复核 |

只验证离线模型，不接入集群或主机规则。Netpol 的位集优化和 Nftcheck 的 IPv6 后续评估。当前阶段保留两个已发布版本，新增功能以本地源码的实测为准。

## 2027 年第一轮目标

**在给定预算下，说明两版规则对哪些包新增放行、收回放行，哪些仍无法判断，并让第三方能逐包核对。** 主仓先测现有算法，Playgrounds 用同一组报告解释变化。只有主仓参加月赛。下表是本地工作安排，里程碑编号与 GitHub 议题编号分开管理。

**起点。** [M19](docs/m19.md) 的本地 Wasm 候选和 Playgrounds 离线包已经联合复算，四份报告和两侧轨迹一致。发布回放的严格 JSON 检查和 Windows CI 失败传播已[本地复验](docs/development-log.md#2027-01-01utc--codex--两仓交叉审查与首轮目标)。以下两项并行开展，沿用现有报告、默认分区和已发布包。

| 工作 | 本轮交付 | 可复验的完成条件 |
|---|---|---|
| 主仓 M21.1 · [本地验收通过](benchmarks/m21/README.md) | 为 [M21](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/21) 加入可重建的端到端对照，带 M23 首批独立样本 | 对照每侧 1,000、5,000、10,000 条规则，至少包含稀疏命中和长路径失配。分别报告 Native、Wasm 的 `global`、`local`，保留未知、超限、回退和无收益组。见[基准与逐包对照](#基准与逐包对照) |
| Playgrounds P16 · 本地候选通过 | 已给出两个方向各自首次确认的格号、累计步数与原始证据。小域矩阵保留来源和目的端口的对应关系 | [三档排除样例](examples/range-demo/README.md#同一个首差两个变化方向)共 96 项与下表一致。只从完整格确认变化。保留未知原因、原格号、紧凑格式、IPv6 大数及 M19 状态只读约束。候选仍为 0.12.0，按独立摘要识别 |

### 共用验收样例

固定 `filter/INPUT`、`eth1`、TCP。来源为 `192.0.2.0/29`，目的端口为 21–24，其余两轴固定。下列数字按报文组合数计算。格号从 0 开始，累计步数按报告原序加上已经消耗的两侧步数，筛选后不重新编号或计费。

| 共享步数 | 新增放行 | 收回放行 | 动作未变 | 未知 | 首次确认新增 | 首次确认收回 |
|---:|---:|---:|---:|---:|---|---|
| [12](examples/range-demo/reports/ports-12.json) | 0 | 0 | 6 | 26 | 尚未确认 | 尚未确认 |
| [13](examples/range-demo/reports/ports-13.json) | 2 | 0 | 6 | 24 | 格 3，第 13 步 | 尚未确认 |
| [41](examples/range-demo/reports/ports-41.json) | 6 | 2 | 24 | 0 | 格 3，第 13 步 | 格 5，第 20 步 |

完整报告中 `.2:22` 收回放行，`.2:24` 仍丢弃。合并两个轴再取笛卡尔积会误报。已证实差异时仍可能存在未知区域。只有完整覆盖且所有动作一致才允许判等价。拒绝方式变化和单纯路径变化另行保留。

### 基准与逐包对照

1. **[M21.1 完整进程基准](benchmarks/m21/README.md)已在 Windows 本地验收。** 两端两种分区共 360 次串行调用。每侧万条稀疏规则、共享 10,014 步时，全局判完 6/16 个包，局部判完 16/16 个包。见[实测摘要](benchmarks/m21/reference.json)。 记录固定种子或确定性规则、输入和二进制摘要、工具链、预算、预热与重复次数。分列耗时中位数、峰值内存、输出字节、格数、实际步数、已判与未知组合、两种变化的首次确认位置。区分同预算覆盖和相同覆盖下的代价。每侧 10,000 条均失配时，另测每侧上限 10,000 与 10,001 步，共享预算须足以执行两侧默认策略。单列报告超限，保留退出码和标准输出长度。
2. **[M23 首批样本](benchmarks/m21/README.md#m23-逐包归属)已本地复验。** 4,384 个独立点按预算与分区共核对 8,896 次归属。三档排除样例的两个方向与上表相符。 从手写条件独立生成逐包预期，按两版完整规则的真假向量分组。把预期和各次分区、预算、结果分开保存。核对上表的 32 包、[SSH 的 256 个来源](examples/range-demo/README.md)和 [M16.5 的 4,096 个组合](benchmarks/m165/README.md)。分别有 4、2、3 个非空组。同一组可不连续，保留逐点归属、原始矩形和路径差别。预算耗尽时不得据此填补未知。
3. **[第二轮 M21.2 与 M22](#2027-年第二轮目标)。** [阶段成本](benchmarks/m212/README.md)和[链隔离首批性质](benchmarks/m22/README.md)已本地复验。保留原始样本、预算和证据，供后续算法对照。
4. **有了基准后再试 M26。** 离线比较固定轴序、区间决策图子树复用和回退成本。用[轴序试验](docs/development-log.md#2027-01-01utc--codex--原子谓词与切分顺序试验)的有收益与无收益组复测，单列两个方向发现时间。生产切换前需同时验证[主仓覆盖检查](internal/verify/comparison.mbt#L517-L556)与[配套读取器](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/0d9341fd2029d4b822ca149dc87d8d41e8e94869/bridges/vscode/engine/range.mbt#L86-L120)的顺序、未知尾块、首差和版本兼容。保留[前序规则整格失配复核](internal/verify/comparison_uniform.mbt#L81-L111)。

**后续与边界。** [M24、M25](#独立验证与算法优化)分别验证区间性质和独立证据，NetKAT 先限无状态、无改写的等价问题。另两仓已纳入[第二轮并行任务](#netpol-与-nftcheck-并行任务)。每仓交付时更新对应验收或交接文档、`agent.md` 和开发日志，列明复跑命令、实测与未验证项。

## 已有发布与阶段基线

**[v0.3.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0) 收录[入站首包追踪](docs/m8c.md)、[手动 CI 模板](docs/m9.md)与[离线评测准备](docs/m10.md)。** 阶段一到 M10.1 为止。[双版比较](docs/m8a.md)和[策略验证](docs/m8b.md)仍按单表工作，多表路径由 `trace-path` 单独处理。

[使用与安装](README.md) · [开发交接](agent.md) · [生态与外部参考](docs/ecosystem.md) · [验证与算法研究](#独立验证与算法优化) · [开放的 Issue](https://github.com/Dieci-Faust/Moon-Fwcheck/issues?q=is%3Aissue%20is%3Aopen)

**2026-12-30 · [预发布版 v0.3.7](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.7) 以双栈范围比较为主。** 相比 `v0.3.5`，新增 IPv6、内置链选择、局部切分、[范围变化演示](examples/range-demo/README.md)和[追踪步骤无损去重 #25](benchmarks/compact/README.md)。仅在显式指定 `--format compact-json` 时去重。保留默认 JSON 和两种格式各自的 16 MiB 上限。长路径可缩小，单格无重复时可能变大。

**2026-12-29 · [范围变化演示 #26](examples/range-demo/README.md)已通过[三平台与 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52556945695)。** 对照 SSH 四包抽样与整段收窄，再用三档预算复现新增放行、收回放行和未知区域。见[复验与兼容性](docs/VERIFICATION.md#范围变化演示复验)。

**2026-12-29 · [M16.5 源地址取反](#m165-源地址取反)已通过四项本地验收和独立复审。** [#24](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/24) 的取反样例在局部模式下判完全部 4,096 个组合，定位唯一差异。见[复现与限制](benchmarks/m165/README.md)。

**[M18 内置链入口选择](#m18-内置链入口选择)已交付。** 见[转发示例与回放](docs/m18.md)、[三链样例](#m181-三链样例)、[自审记录](docs/VERIFICATION.md#自审中的两个反例)和[交付记录 #18](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/18)。[#23](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/23) 已完成并关闭。其余任务见[赛前与赛后安排](#赛前与赛后安排)。

**2026-12-29 · `main` 已完成 M16.2 至 M16.4.4。** [双栈 TCP/UDP 范围比较](docs/m16-ipv6.md)、[范围证据复核](docs/m16-evidence.md)和[分区评估](#m164-分区算法评估)已合入 [`126fcbd`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/126fcbdc0c501ceeee273eef8a10acb490670681)。[Actions #95](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52483036090) 的 Windows、macOS、Linux 和 Pages 部署均通过。

**2026-12-28 · [预发布版 v0.3.5](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.5) 固定 M16.1 回滚点。** `compare-range` 每次固定 IPv4 TCP 或 UDP，允许两类规则混用，见[示例](docs/m16.md)与[本地复验](docs/VERIFICATION.md#m161-udp-范围比较复验)。后续源码已接入 [IPv6 范围比较](docs/m16-ipv6.md)。正式版 `v0.3.0` 尚未包含该命令。

[M8b #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) 的[四项验收](#m8b-开发进度)均已完成。[M8c #16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) 聚焦入站首包的多表追踪，[四项技术验收](#m8c--给多表追踪单独的入口)均已通过。[M11 #17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17) 已完成逐格比较。

| 顺序 | 发展方向 | 何时推进 |
|---|---|---|
| 已验收 | M8b.4 独立复核与交付 | [`45f8284` 的 Windows、macOS、Linux 和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51297995833)均通过。保留跨后端对照、范围独立模型与 M8a.1 回归 |
| 历史版 | [`v0.2.0` 兼容与验包](#v020-发布验收) | 从同一提交构建附件和 Mooncakes 模块，复核根包接口、体积、独立调用方与 CLI |
| 已验收 | [M8c 入站首包追踪](#m8c--给多表追踪单独的入口) | 用 `v0.3.0` 的 CLI 回放[本机与转发路径](docs/m8c.md#两条手写预期)。[`518ee12` 的三平台和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777)均已通过 |
| 正式版 | [`v0.3.0` 发布与验收](#v030-发布验收) | 同一提交构建 GitHub 四件附件和 Mooncakes 模块，独立下载、安装并回放 |
| 主仓进展 | [M9 集成与 M10 评测](#集成与独立验证) | M9 无特权 CI 已完成托管验收，覆盖候选规则阻断、反例回放和修复。M10.1 已演练样本初筛和统计，M10.2 已完成合成回环内核对照。独立留出集的封存与评测由保管方另行确认 |
| 已实现 | [M11 双策略比较的语义基础](#m116-外审整改与验收) | 三项 P1 与两项 P2 均已完成。已复验逐格追踪、输入诊断、11 项变异与安装兼容性 |
| 已验收 | [M12 整域判定与回放](#m12-与-m13) | 三平台均通过 Native 与 Wasm 的范围报告对照，首个已证实差异包可按原预算回放 |
| 已实现 | [M13.1 独立小域样本](docs/m13.md) | 8 组手算、32 组固定种子，独立保留左右动作和差异包集合 |
| 已实现 | [M13.2 覆盖与预算](docs/m13.md#m132-覆盖与预算) | 6,021 格逐点核对，验证预算中断、剩余范围、差异包回放与充足预算下的左右交换 |
| 已实现 | [M13.3 结果与扩展评估](docs/m13.md#m133-结果与扩展评估) | 按包、格子与报告复算，保留两包注入反例，验证跳转、返回及额外切点的预算影响 |
| 已实现 | [IPv4 TCP 用户链独立验证](docs/m13.md#用户链与切分成本) | 已用独立控制流样本验证 M8b，减少子链与同链遮蔽产生的额外切点，追踪不再交换原始表 |
| 已实现 | [M14 双版用户链比较](docs/m14.md) | 独立收集两侧边界，复核调用与返回，保留条件不支持或预算耗尽的区域 |
| 预发布版 v0.3.5 | [M15.1 固定入站网卡](docs/m15.md) | 同一个包分别从 `eth0` 和 `eth1` 进入，对照两版裁决、来源行与回放 |
| 预发布版 v0.3.5 | [M15.2 地址与端口排除](docs/m15.md#m152-地址与端口排除) | 核对排除子网和离散端口产生的双向变化、判断所需的预算及对应追踪 |
| 预发布版 v0.3.5 | [M16.1 UDP 范围比较](docs/m16.md) | 用两份 DNS 规则核对 UDP 53 新增放行、TCP 53 裁决不变 |
| 已验收 | [M16.2 IPv6 范围比较](docs/m16-ipv6.md) | [四项验收](docs/VERIFICATION.md#m1624-交付复验)通过，含 128 位覆盖、地址族、双侧证据和独立复核。见 [SSH 原包回放](docs/m16-ipv6.md#回放-ipv6-ssh-变化) |
| 已验收 | [M16.3 范围证据复核](docs/m16-evidence.md) | [复验](docs/VERIFICATION.md#m163-范围证据复验)覆盖整格路径、入口身份、中断、写出和两版历史报告对照 |
| 已测量 | [M16.4.1 分区基准](benchmarks/m164/README.md) | 24 组固定输入，记录未知报文占比、CLI 时间和峰值内存。另测 MoonBit 切点收集与分区耗时 |
| 已实现原型 | [M16.4.2 局部切分](benchmarks/m164/local.md) | 保留默认全局网格。相同预算下，四轴样例用 17 格和 96 步覆盖全部 4,096 个包，交替端口仍保留必要边界 |
| 已复验 | [M16.4.3 新旧算法独立差分](benchmarks/m164/differential.md) | 外审与仓内样本分别核对逐包预期、完整路径、预算中断和首差回放，未见已判包退回未知 |
| 已验收 | [M16.4.4 分区选择](benchmarks/m164/selection.md) | `compare-range --partition local` 可按递增地址和源端口筛选内轴切点。保留原命令的全局网格与预算规则 |
| 已实现 | [M16.5 源地址取反](#m165-源地址取反) | 局部模式按调用范围内的单段补集筛选，保留默认全局网格和整格复核 |
| 已实现 | [M19 固定连接状态](docs/m19.md) | `compare-range` 和 `trace` 共用 `NEW`、`ESTABLISHED` 或 `RELATED`，不推断连接历史 |
| 已实现 | [M18 内置链入口选择](#m18-内置链入口选择) | JSON 查询可选 `chain` 和 `outIface`。两种分区均通过三链隔离与[逐包复验](docs/VERIFICATION.md#m18-入口选择复验) |

主仓保留唯一的浏览器工作台。配套项目通过已发布的公共接口复用主仓。见[生态边界](docs/ecosystem.md#依赖与职责)和[配套仓进度](agent.md#季度赛与配套项目)。

## M11 · 双策略范围比较的语义基础

先回答限定 IPv4 TCP 流量在两份 `filter/INPUT` 策略下的最终裁决能否逐包复验。[六包对照](docs/m11.md#六包基线)覆盖裁决变化、仅路径变化和相同三种情形。现有命令和根包接口保持不变。

- [x] M11.1　核对解析、追踪、双版比较和范围分区的[复用边界](docs/m11.md#m111-架构与复用审查)，选用 `internal/verify` 包内实现。
- [x] M11.2　明确[输入和裁决规范](docs/m11.md#m112-输入与裁决规范)、预算优先级及手写预期。用 `moon test internal/verify/m11_baseline_wbtest.mbt` 复测现有行为。
- [x] M11.3　用 MoonBit 定义[内部有序规则](internal/verify/ordered_input.mbt)、显式默认动作和来源位置，逐侧对单包求值。
- [x] M11.4　实现两侧独立的 [iptables 适配](internal/verify/iptables_adapter.mbt)，完整检查输入与未支持条件。用 `moon test internal/verify/m11_adapter_wbtest.mbt` 复测。
- [x] M11.5　按[转换一致性验收](docs/m11.md#m115-转换一致性)逐包验证转换前后的动作、停止原因、位置和步数。用 `moon test internal/verify/m11_consistency_wbtest.mbt` 复测。
- [x] M11.6　[交叉复审和本地验收](docs/VERIFICATION.md#m116-复验)覆盖既有入口、兼容性、独立安装和覆盖率。集成结果按同一提交核对三平台和 Pages，记录在 [#17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17)。

### M11.6 外审整改与验收

P1 基线 [`1ea1f55`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/1ea1f5524fab06400fa4cc9ff2ea1b47a973d5ae) 已通过[三平台与 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/52259623641)。P2 的复测命令与实测范围见[验证总览](docs/VERIFICATION.md#m116-复验)。

| 进度 | 范围 | 验收依据 |
|---|---|---|
| P1 已完成 | 扩大[独立参考](internal/verify/m11_reference_wbtest.mbt)的输入范围 | [新增 2,574 次单侧对照](internal/verify/m11_ipv4_wbtest.mbt)，涵盖 /0 至 /32、高位地址、跨八位组、离散端口和四次插入。逐条核对转换后的匹配区间、协议、动作与原文位置 |
| P1 已完成 | 修正[共同分区](docs/m11.md#双侧判定与预算) | 先完整预检，再按侧筛选切点。无关规则造成的 257 格缩为两格。真正需要 257 格时，[测试](internal/verify/m11_regions_wbtest.mbt)要求最后一格保留分区限制 |
| P1 已完成 | 明确[逐格执行](internal/verify/comparison_regions.mbt)职责 | 用原始引擎先左后右追踪，保留跳过规则的步数。先分配名额，再区分单包限制和共享步数耗尽。IR 单包求值用于转换对照 |
| P2-1 已完成 | [11 项变异回归](scripts/check_m11_mutations.py) | 逐项核对指定用例与精确断言。原版和还原版各通过 11 项对照。[判定器单测](scripts/test_m11_mutations.py)覆盖超时、编译失败、错选、无关断言和还原 |
| P2-2 已完成 | [输入诊断](docs/m11.md#名称与分词) | 交换左右核对 128/129 字符、控制字符、紧接的取反与闭引号。两侧错误优先于未支持，保留原表、位置与来源。旧命令不变 |
| 本地验收通过 | [S1–S5](docs/m11.md#后续验收表)、逐格预算和兼容性 | 四后端调试及发布、旧命令、工作台和根接口通过。Wasm 覆盖率 95.34%。独立调用当前源码，并另验 Mooncakes 0.3.0 和同标签下载附件 |

### M12 与 M13

首版限于 IPv4 TCP、单表 `filter/INPUT` 和[已支持的正向规则](docs/m11.md#内部表示与单包语义)。`compare` 回放指定包，`verify` 检查给定预期，`compare-range` 对两版规则在指定范围内的最终动作作比较。

#### M12　给出整域结论

- [x] **M12.1　归纳三态。** [MoonBit 内部入口](internal/verify/comparison.mbt)单独报告输入错误，遇到未支持条件则将整域记为未知。预检通过后按[判定表](docs/m12.md#如何读取结果)归纳逐格证据。发现动作差异时保留首个差异包及全部未知区域。只有覆盖完整且每格两侧最终动作相同才判等价。见[本地复验与评审](docs/VERIFICATION.md#m121-本地复验)。
- [x] **M12.2　验证结论与反例。** [D1–D3 判定测试](internal/verify/m12_comparison_wbtest.mbt)从两份原始字节重新解析，用[回放测试](internal/verify/m12_replay_wbtest.mbt)核对首个差异包的双侧动作、停止位置、完整步骤和步数。已复查 20/21 步分界、提前发现差异后的未查范围、A/C 四格等价、端口 65535 及最高 IPv4 地址。见[回放范围与限制](docs/m12.md#m122-首个差异包回放)。
- [x] **M12.3　接入命令行和 JSON。** [`compare-range`](docs/m12.md#m123-命令行与-json) 读取[一个范围对象](examples/compare/range.json)，报告规范化范围、双方来源、预算与实耗、各格追踪或未知原因。首个已证实的差异优先。[本地复验](docs/VERIFICATION.md#m123-本地复验)已核对 Native 与 Wasm、报告超限和断管，复测旧命令及根包接口。
- [x] **M12.4　交叉复审。** [内部复审](docs/VERIFICATION.md#m124-本地复验)未发现正常 CLI 输入误判等价。已补[专项回归](internal/verify/m12_review_wbtest.mbt)，覆盖离散端口切点、双方未知、末步耗尽和损坏的追踪。已按原单包预算[回放差异包](docs/m12.md#回放报告中的差异包)。[外审整改](docs/VERIFICATION.md#m124-外审整改)已补齐源、目的子网切点回归，控制字符可见转义与报告检查。

#### M13　独立核对每个包

**本批逐包对照和扩展评估已完成。** [D4](docs/m11.md#后续验收表)要验证同一格内每个包的动作是否都与该格证据一致。[M12 的回放](docs/m12.md#m122-首个差异包回放)与比较共用追踪引擎，跨后端一致只说明结果可复现。M13 使用可公开的合成小域，独立于 M10 仓外留出集。

- [x] **M13.1　建立独立小域样本。** [40 组输入与复现](docs/m13.md)包含两侧原文、查询范围和逐包预期。模型仅用有序整数条件求值，4,552 包次左右动作不同。已复核[原文、坐标、动作与故障注入](docs/VERIFICATION.md#m131-独立小域复验)，另有[同批求值基准](docs/m13.md#模型性能)。
- [x] **M13.2　检验覆盖和预算。** [逐包核对](docs/m13.md#m132-覆盖与预算)通过，充足预算下 38 组不同、2 组域内等价。三种限额分别降低，另测组合预算、剩余区域与首个已证实反例。充分时交换左右，证据对调，结论一致。[受限时](docs/m12.md#m124-交叉复审)两种顺序可能查到不同的差异。见[复审与变异](docs/VERIFICATION.md#m132-覆盖与预算复验)。
- [x] **M13.3　记录结果并选择下一项扩展。** [分组统计](docs/m13.md#整份报告)区分 118 份完整差异、238 份仍有未知的差异、6 份等价和 275 份未知。输入错误另测。已保存[两包最小注入反例](docs/m13.md#两包最小反例)与[复审记录](docs/VERIFICATION.md#m133-结果复验)。

**M13 后续修正。** 已在 M8b [`cut_spaces`](internal/verify/partition.mbt) 中按入口范围过滤子链切点。用[递归参考](internal/verify/chain_oracle_wbtest.mbt)和[专项输入](internal/verify/chain_cuts_wbtest.mbt)检查覆盖、动作、路径与预算。历史提交、并行进程及旧选表路径复核见[验证记录](docs/VERIFICATION.md#用户链切分与选表复验)。

### M14 比较含用户链的两版规则

- [x] **先查两份规则。** [支持范围](docs/m14.md#支持范围)包含正向 IPv4 TCP 条件和无环用户链。语法错误保留位置，不能解释的动作、缺失目标与循环引用保守处理。
- [x] **对照结果与证据。** [多链复核](internal/verify/comparison_chains.mbt)按执行次序核对跳转、返回和停止位置。已做[独立小域与命令行复验](docs/VERIFICATION.md#m14-双版用户链复验)，包含只在子链内发生的差异、步数不足和最终动作相同的不同路径。

### M15 入站网卡与排除条件

- [x] **M15.1 固定入站网卡。** [SSH 示例](docs/m15.md)对照 `eth0`、`eth1` 和 `lo`，缺少网卡名时保留未知。[本地复验](docs/VERIFICATION.md#m151-入站网卡复验)覆盖精确和前缀匹配、跳转与返回、预算中断、双侧行号和原包回放。
- [x] **M15.2 排除条件。** [示例](docs/m15.md#m152-地址与端口排除)在同一次比较中发现 TCP 22 收回放行和 TCP 24 新增放行。[本地复验](docs/VERIFICATION.md#m152-排除条件复验)覆盖四轴排除、全域端点、入站网卡、链间返回、预算中断和双侧回放。协议与网卡取反仍保守未知。

### M16 协议与地址族

- [x] **M16.1 UDP 范围比较。** [DNS 示例](docs/m16.md)只改 UDP 放行来源。已核对同号端口、两种协议的规则顺序、用户链、端口排除、三类预算和原包回放。
- [x] **IPv6 可行性评估。** [三例单表实测](docs/m16-ipv6.md)覆盖跨 `/64` 进位、最大地址和子链返回，列出双版手算预期。
- [x] **M16.2.1 128 位覆盖校验。** [四项测试](internal/verify/m162_coverage_wbtest.mbt)验证跨 `/64` 进位、最大地址、合并的未知后缀和非法分区。见[复验记录](docs/VERIFICATION.md#m1621-ipv6-覆盖校验复验)。
- [x] **[M16.2.2 双版 IPv6 接入 #23](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/23)。** `--family ipv6` 统一查询、两侧规则、追踪与报告的地址族。默认 IPv4，见[三例复验](docs/m16-ipv6.md)。
- [x] **[M16.2.3 独立复核](docs/m16-ipv6.md#m1623-独立复核)。** 逐包核对 4 组各 256 个 IPv6 包，交换两版规则共检查 516 份预算报告。Native 与 Wasm 的 71 对 IPv4、17 对 IPv6 报告及退出码一致，每端回放 78 条单侧追踪。
- [x] **[M16.2.4 文档与交付](docs/VERIFICATION.md#m1624-交付复验)。** 已验证 [IPv6 SSH 示例](docs/m16-ipv6.md#回放-ipv6-ssh-变化)、双侧回放和 [#23](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/23) 三组手算例。加固了平面路径、证据范围和预算校验。

- [x] **M16.3.1 整格一致性。** [平面与用户链](internal/verify/comparison_uniform.mbt)逐步核对命中、跳过和取反条件，保留合法的子范围和合并后缀。
- [x] **M16.3.2 准入与报告证据。** 固定入口身份，复核中断侧、实际步数和待执行位置，写出前[核对快照](internal/verify/comparison_snapshot.mbt)并重算结论。
- [x] **M16.3.3 独立对照。** 加入[双栈逐包差分](scripts/check_m163.py)、[预算组合](internal/verify/m163_budget_wbtest.mbt)和 [11 项定向变异](scripts/check_m163_mutations.py)。Linux 工作流已加入逐包差分和变异检查。
- [x] **M16.3.4 本地验收。** [复验记录](docs/VERIFICATION.md#m163-范围证据复验)列出四后端测试、89 份历史报告、原包回放和成本对照。

### M16.4 分区算法评估

此项与 M18 的入口选择分别验收。CLI 默认保留全局网格，按需选择局部切分。现有库调用与单表 `verify` 沿用原网格。

- [x] **M16.4.1 基准。** [两条规则的四轴样例](benchmarks/m164/README.md)在默认预算下只判定 1,042/4,096 个包。记录 [24 组 CLI 原始数据](benchmarks/m164/reference.json)和[独立分区计时](benchmarks/m164/partition.txt)。
- [x] **M16.4.2 优化原型。** [按外轴筛选内层切点](benchmarks/m164/local.md)。24 组中有 12 组增加已判报文，257 个动作交替的端口仍有最后一个未知。保留[候选数据](benchmarks/m164/local.json)及[单独构建方法](benchmarks/m164/stage.py)。
- [x] **M16.4.3 新旧算法独立差分。** [独立复验](benchmarks/m164/differential.md)分别核对两版覆盖、完整路径、差异见证与中断费用。外审小域新增 57,865 个已判包次，含 7 个差异包次。未见退回未知或共同已判动作冲突，收益主要集中在同一四轴样例。
- [x] **M16.4.4 回归与验收。** [15 组同机对照与报告上限](benchmarks/m164/selection.md)。采用显式局部模式。密集样例的已判覆盖从原型的 65,175 提至 143,535 包，单轴和高度重叠样例持平。有限预算下的结论、首差位置和报告大小可能变化，保留默认全局入口。

### M16.5 源地址取反

M18 之后复测 [#24](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/24)。本轮限定在来源排除后只剩一个连续段的情形。多段补集、离散端口取反的局部索引和动态选轴留待另行评估。

- [x] **独立预期。** 先用 [MoonBit 小域逐包检查](internal/verify/m165_oracle_wbtest.mbt)复现旧版的 1,015 个未知包。确认其中包含唯一差异，保留三项预算的临界值。
- [x] **局部筛选。** 按原规则和每次用户链调用的保守来源范围求补集。只对筛选候选使用单段结果，保留原始切点与回退路径。
- [x] **端点与证据。** 默认局部 16 格、90 步找到唯一差异，两侧原规则回放均停在第 4 行。[边界测试](internal/verify/m165_edges_wbtest.mbt)覆盖空集、整域、分裂、共享调用、IPv6 最高地址、扫描中断与损坏证据。
- [x] **兼容与测量。** 默认全局、查询和报告约定不变。见 [Native 与 Wasm 同机结果](benchmarks/m165/README.md#同机结果)、[历史回归和独立复审](docs/VERIFICATION.md#m165-取反来源复验)。

### M18 内置链入口选择

[议题 #18](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/18) 每次只比较 `filter` 中一条内置链的最终裁决。调用方给出到达过滤表时的包和网卡。两侧共用入口、地址族、协议和网卡条件。路由推导、内置链串联、NAT 和连接状态均在本项范围外。

- [x] **M18.1 选择入口。** 先用 MoonBit 复现[三链样例](#m181-三链样例)，再接入查询字段 `chain`。省略入口时沿用 `INPUT`，显式选择允许 `INPUT`、`OUTPUT` 或 `FORWARD`。允许三条链同时有规则。区分非法入口、所选链缺少显式声明或默认策略、暂不支持的条件，诊断要能定位。错误入口不得回退到 `INPUT`。
- [x] **M18.2 验证入口隔离。** 轮换唯一改动的链，按下表在 `global` 和 `local` 下各验证九组比较。另查省略入口与显式 `INPUT` 一致。保留整份策略的预检，只从所选入口收集可达切点和追踪路径。
- [x] **M18.3 核对网卡和用户链。** `INPUT` 使用入接口，`OUTPUT` 使用出接口，`FORWARD` 可同时使用两者。覆盖条件所需的接口缺失、方向不适用和名称不匹配。让两个入口调用同一条用户链，分别检查显式 `RETURN`、链尾返回和不同入口的默认动作。
- [x] **M18.4 复核证据与兼容性。** 报告的 `model.chain` 标明入口。用相同入口、地址族、协议、网卡和 `budget.maxSteps` 在两侧各执行一次 `trace`，核对首个差异包的动作、停止链、行号及步数。用独立 MoonBit 小域预期逐包核对 IPv4/IPv6 × TCP/UDP，分别压低 `maxRegions`、`maxTotalSteps`、`maxSteps`，复测旧 `INPUT` 查询、报告与退出码。

#### M18.1 三链样例

旧版固定如下。每次从旧版重新复制，只把指定规则行末的 `DROP` 改成 `ACCEPT`，保留三条链的默认策略。先改第 7 行，再分别改第 6 和第 5 行。

```text
*filter
:INPUT DROP
:OUTPUT DROP
:FORWARD DROP
-A INPUT -p tcp -d 198.51.100.20 --dport 8080 -j DROP
-A OUTPUT -p tcp -d 198.51.100.20 --dport 8080 -j DROP
-A FORWARD -p tcp -d 198.51.100.20 --dport 8080 -j DROP
COMMIT
```

三种入口共用以下范围。省略 `chain` 或加 `"chain":"INPUT"` 结果相同。查其他入口时在同一对象内加 `"chain":"OUTPUT"` 或 `"chain":"FORWARD"`。

```json
{"src":"192.0.2.1","dst":"198.51.100.20","proto":"tcp","sport":42000,"dport":[8079,8081]}
```

**M18 本地复验结果**　预算充足时，只有改动链的 TCP 8080 从 `DROP` 变为 `ACCEPT`。表头是本次查询选择的入口。

| 新版唯一改动 | `INPUT` | `OUTPUT` | `FORWARD` |
|---|---|---|---|
| 第 7 行 `FORWARD` | `EQUIVALENT` | `EQUIVALENT` | `DIFFERENT` |
| 第 6 行 `OUTPUT` | `EQUIVALENT` | `DIFFERENT` | `EQUIVALENT` |
| 第 5 行 `INPUT` | `DIFFERENT` | `EQUIVALENT` | `EQUIVALENT` |

**更新前的基线 `126fcbd`**　单包 `trace --chain` 已能区分三个入口。8080 用 1 步停在所选链的规则行，8079 和 8081 用 2 步停在对应的默认策略行。该版 `compare-range` 省略入口时因其他内置链有规则而返回 `UNKNOWN`，诊断为 `chain`，追踪耗费 0 步。见[实测记录](docs/development-log.md#2026-12-29utc--codex--m18-入口选择交接)与[代码入口](agent.md#下一步建议)。

### 赛前与赛后安排

本轮按[第三轮目标](#2027-年第三轮目标)执行。下表保留既有议题及[早期实验](docs/development-log.md#2026-12-29utc--codex--范围比较优化评估)的验收边界。

| 优先级 | 议题 | 验收重点 |
|---|---|---|
| 已实现 | [M18 三条内置链 #18](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/18) | [四项验收](#m18-内置链入口选择)和[定向复审](docs/development-log.md#2026-12-29utc--codex--m18-定向复审)均通过 |
| 已实现 | [M16.5 取反下的局部切分 #24](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/24) | [四项验收](#m165-源地址取反)和[独立复审](docs/VERIFICATION.md#m165-独立复审)均通过 |
| 已实现 | [追踪步骤无损去重 #25](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/25) | [逐字节还原、损坏检测、16 MiB 边界和双端实测](benchmarks/compact/README.md)。保留默认 JSON |
| 已实现 | [范围变化演示 #26](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/26) | [输入、原始报告与预期](examples/range-demo/README.md)在 Native、Wasm 和两种分区下通过，含双向回放与 IPv6 大数计数 |
| 已实现 | [M19 显式连接状态 #19](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/19) | [UFW 三状态示例](docs/m19.md)和[四项复验](docs/VERIFICATION.md#m19-固定连接状态复验)已完成。仅接受调用方给定的单个状态 |
| 赛后维护 | [M17 ICMP 与 ICMPv6 #22](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/22) | 单独定义消息类型和代码的切分与回放 |
| 赛后维护 | [M20 NAT 范围验证 #20](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/20) | 先验证单目标 DNAT 的原包覆盖与多对一映射，另评估 SNAT |
| M21.3 本地试验通过 | [M21 千至万条规则性能 #21](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/21) | [整条命令基线与独立样本](#基准与逐包对照)与[隔离分阶段测量](benchmarks/m212/README.md)已实测，[词法复用对照](benchmarks/m213/README.md)保留时间波动与内存退化 |

### 下一步建议

**后续修改分区时复测 [M16.5 的预算边界](docs/VERIFICATION.md#m165-取反来源复验)。** 保留 [M18 的两个回归用例](docs/VERIFICATION.md#自审中的两个反例)，检查未选入口的网卡条件、平面规则遮蔽与预算。见[开发交接](agent.md#下一步建议)。

**范围报告兼容性。** 主仓提供[离线示例和逐包预期](examples/range-demo/README.md#复验与导出)。[Playgrounds v0.12.0](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.12.0) 已支持普通、紧凑和 M19 固定状态报告，状态复算仍需对应 CLI。旧读取工具应使用默认输出，或先[展开紧凑报告](benchmarks/compact/README.md#生成与展开)。编辑器交互由配套仓维护。

**并行与暂缓。** [M10 独立留出集](#集成与独立验证)由独立保管方负责，排除已见家族。M9 内核试验另行授权。配套仓按[本轮分工](#2027-年第三轮目标)维护。跨仓共享字段和工作台展示另行评估。

## 独立验证与算法优化

**M23 的首批小域样本已随 M21.1 完成本地验收。** M22 首批与 M21.2 已在 Windows 本地复验。[第三轮](#2027-年第三轮目标)已在隔离副本复测词法复用，并把隔离性质扩展到用户链。M26 后续离线评估，M24、M25 仍为研究提案。

目标是让使用者拿到两版规则、查询和报告后，能独立检查裁决及其适用范围。新算法可以改变切分方式，但给出等价结论时，仍须证明整个查询范围内两侧动作一致。分析和复核优先使用 MoonBit，保持 Wasm 可运行，证明工具和搜索实验不进入运行时依赖。

| 提案 | 建议时机 | 首次验收目标 |
|---|---|---|
| **M22 属性测试与反例缩减** | [平面三链](benchmarks/m22/README.md)及[用户链](benchmarks/m22/README.md#m222-用户链)本地通过 | 在[三链手算样例](#m181-三链样例)上用 `moonbitlang/core/quickcheck` 生成变体。修改未选入口的独立合法规则，核对所选入口的动作和预算消耗。保存种子、原始输入与缩减样例，重放须复现同一失败原因 |
| **M23 独立回归样本（Challenge）** | [首批本地通过](benchmarks/m21/README.md#m23-逐包归属) | 沿用 [M13 的逐包记录](docs/m13.md#复现与导出)，分开保存手算或独立模型的预期、引擎在指定分区和预算下的实际输出。用 [M16.5 取反样例](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/24)核对 4,096 个组合。唯一差异落在未知区域时，不能判为等价 |
| **M24 基础区间的形式化证明** | 赛后小规模试验 | 先尝试用 `moon prove` 证明闭区间求交、域内补集的成员关系及端点安全，再评估端口归并与 IPv6 进位。记录函数、前提、工具版本、证明结果和未覆盖部分 |
| **M25 可携带证据与独立检查器** | 中期，先选单表小域 | 在 [M16.3 内部复核](docs/m16-evidence.md#从准入到写出)基础上，设计可在另一进程中核验的证据。检查器从原始输入独立核对覆盖、前序规则失配、命中、链返回、预算和差异包。篡改入口、遗漏格子或伪造停止行时必须拒绝 |
| **M26 以实测结果选择切分策略** | [M21 性能基准](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/21)建立后 | 用 MoonBit 离线搜索切分轴序和回退阈值，按规则家族分开调参与复测。候选算法通过独立正确性检查后，再对照[现有两种分区](benchmarks/m164/selection.md#同机对照)，比较同预算下的已判覆盖、差异检出和同覆盖下的耗时、内存、报告大小。记录退化及无收益样例 |

### 贯穿测试与证据复核的两端口反例

旧版先丢弃 TCP 81，再放行全部 TCP。新版直接放行全部 TCP。两侧都在 80 上命中覆盖整段的放行规则，但旧版的前一条规则会先截住 81。预算充足时应找出这个差异。只查完 80 时，检查器应拒绝整段等价的结论。见[整格判断](docs/m16-evidence.md#为什么要检查整格)和[四后端试验记录](docs/development-log.md#2026-12-29utc--codex--数学工具调研复核)。

| 目的端口 | 当前分区上限 `maxRegions` | 已确认的结果 | 未判定的端口 |
|---|---:|---|---|
| 80–81 | 1 | 80 动作相同，整域 `UNKNOWN` | 81 |
| 80–81 | 2 | 81 从丢弃变为放行，`DIFFERENT` | 无 |
| 81–82 | 1 | 81 从丢弃变为放行，`DIFFERENT` | 82 |

表中是当前 `global` 与 `local` 在其余条件固定、步数充足时的结果。复测新算法时按包核对，允许分区顺序和覆盖量改变。报告应分别记录裁决与覆盖完整性，保留未知原因。已证实一个差异就能判定 `DIFFERENT`，同时仍可能有其他区域尚未判定。

## 已经交付了什么

| 阶段 | 用户可以做什么 | 复现入口 |
|---|---|---|
| M1–M4 | 解析 IPv4 / IPv6 规则，定位遮蔽、冲突和跳转问题，在一张表内追踪模拟包，导出 Text、JSON 和 SARIF | [快速开始](README.md#快速开始) · [公开接口](pkg.generated.mbti) |
| M5、M5.1 | 用 Python 参考实现交叉检查支持的规则子集，回放 Docker、UFW、双栈和规则顺序案例 | [审计记录](docs/m5-audit.md) · [场景集](examples/README.md) |
| M6、M6.1 | 在浏览器编辑规则、定位诊断、查看拓扑和逐步回放，也可下载单文件 HTML 与 Wasm | [在线工作台](https://dieci-faust.github.io/Moon-Fwcheck/) · [v0.1.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0) · [验收方法](docs/release.md) |
| M6.5 与工作台分组 | 继续使用原有根包接口。页面可以折叠同类 `FW008`，展开后分别定位，导出保留每条证据 | [拆分与兼容性验证](docs/adr-001-architecture-split.md) · [工作台 #14](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/14) |
| [M7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7) | 使用优化后的长链索引，按空前缀处理单独的 `+`，识别新增协议名及 IPv6 点分尾部，区分已知与未知端口的放行证据 | [修复与复测](benchmarks/m7/review.md#跨厂商复核与修复) · [`38538ef` 三平台和 Pages 验收](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51109650997) |
| M8a、M8a.1 | 比较两版 `filter` 规则对同一批包的影响，在工作台同步回放两侧路径，导出 JSON 和 SARIF | [四包示例](README.md#批量比较两版-filter-规则) · [`e2381b9` 三平台和 Pages 验收](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51230903731) |
| M8b | 声明要求，检查具体包和有限范围，并按报告重放违反预期的包 | [使用示例](README.md#验证具体包和有限范围) · [复测记录](docs/m8b-retest.md) · [三平台与 Pages 验收](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51297995833) |

在线工作台随通过检查的 `main` 更新。复现实验请固定[正式版附件](docs/release.md)或源码标签。早期 `v0.1.0` 对应 `a91052c`，用于兼容性回归。

[M8a.1 基线](docs/m8a.md#后续实现与验收)保留 11 组双版输入、22 份 JSON 和 SARIF 报告的跨后端对照。[Linux CI](.github/workflows/stable_check.yml)还会检查 M7 边界、历史报告、预算计数和离线工作台。后续版本继续保留这些回归。

### M7 后续建议

[三版本复测](benchmarks/m7/review.md#三版本复测)显示，双轴索引的收益会随规模变化。目的地址各异时，Native 在 1,000 条规则上比 M6 慢，在 5,000 条上则快。混合链预算回退仍会重扫未切换的链。在 `n = 5,000`（另有 15 条固定规则）的样本中，相对发布版的耗时变化在两个后端都不到 2%。

建议暂时保留选轴门槛。若继续优化，优先验证能否只为切换过的链重算候选计数。用不同重复率和宽端口区间的样本复测，同时核对 `FW008` 原文、预算计数和诊断顺序。[M10.2](docs/m10-pilot.md) 在回环接口实测了 `l+`、`lan+` 与取反，单独的 `+` 和其他接口仍需单验。

## M8 · 从对比规则到验证策略

### M8a · 先回答这次改动影响了谁

用 [ai-order.v4](examples/ai-order.v4#L6-L8) 做第一组验收。只改第 6 行的通用放行端口，保留第 7 行的 Redis 拒绝和第 8 行的管理网段 SSH 放行。表中数字是实际作出裁决的行号。

| 固定 TCP 测试包 | A 原始 22、443、6379 | B 保留 22、443 | C 只保留 443 |
|---|---|---|---|
| 网段外访问 Redis 6379 | 放行 6 | 丢弃 7 | 丢弃 7 |
| 网段外访问 HTTPS 443 | 放行 6 | 放行 6 | 放行 6 |
| 网段外访问 SSH 22 | 放行 6 | 放行 6 | 默认丢弃 3 |
| 管理网段访问 SSH 22 | 放行 6 | 放行 6 | 放行 8 |

从 A 到 B，Redis 已被挡住，外部 SSH 仍能通过。从 B 到 C，外部 SSH 改为默认丢弃。管理网段的 SSH 三次都放行，只有在 C 中才由第 8 行决定。

[示例脚本](scripts/check_examples.py)可回放三版共 12 条追踪。[M8a 验收脚本](scripts/check_m8a.py)复跑 A → C 的四个包，得到两项裁决改变、一项仅路径改变、一项相同。另用 Docker 状态未知、同名表和缺少 `COMMIT` 的样例验证未裁决。详见[使用说明与验收](docs/m8a.md)。

#### 已实现的功能与验收

管理网段的 SSH 在 A 和 C 中第一次出现差异的位置是第 6 行，A 命中并放行，C 跳过。最终决定 C 放行的是第 8 行。在工作台选择第 4 个包，点击「首次不同」与「最终裁决」可分别定位。

| 功能 | 源码中的行为 | 怎样验收 |
|---|---|---|
| 1. 批量追踪与分类 | 用 MoonBit 共享比较逻辑，每版只解析一次，按输入顺序返回每个包的两份追踪 | 逐包与 `trace_packet` 对照。调换左右版本后，分类不变，方向和来源互换。任一侧未裁决就保留双方原因 |
| 2. CLI 与 JSON | [`compare`](README.md#批量比较两版-filter-规则) 读取两份规则和有序查询，输出两侧来源、分类、首次不同和停止位置 | 四类合计等于输入包数，保留重复包。Wasm 和 Native 结果一致。区分单包未裁决和整批输入错误 |
| 3. 工作台双侧回放 | 从四类汇总进入某个包，分别定位首次不同和最终裁决 | 只增注释不改变分类。管理网 SSH 能看到第 6 行命中与跳过的区别。第二侧渲染中断时仍能重试，不混用两次结果 |
| 4. SARIF 与跨端核验 | 两侧各保留自己的来源、所选表和事件，用包序号关联记录 | 即使文件同名、两侧 `tableIndex` 不同，页面和两种导出仍各自定位正确。重复表保持未裁决 |

在 A → C 的例子里，Redis 从放行改为丢弃正是预期修复。`compare` 允许确定的裁决变化返回 0。用 [`verify`](README.md#验证具体包和有限范围) 逐版检查是否符合业务要求。

### M8b 开发进度

**2026-12-23 · 技术验收 4/4 · [跟踪 Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15)**

[用法与限制](docs/m8b.md) · [本轮交接](agent.md#接手状态) · [验证记录](docs/development-log.md)。[回滚标签 `m8b-checkpoint`](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/m8b-checkpoint) 固定审计修复提交 `97853e7`。随后补充文档与 M8c 示例，[`45f8284` 的 Windows、macOS、Linux 和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51297995833)全部成功。[M8a.1](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/m8a.1-stable) 保留为 M8b 开发前的基线。

| 阶段 | 进度 | 交付内容 | 验收证据或剩余条件 |
|---|---|---|---|
| M8b.1 具体包预期校验 | 本地通过 | [MoonBit 判定](internal/verify/verify.mbt)区分符合、违反、未裁决，保留完整单包追踪 | [最小失败用例](internal/verify/minimal_wbtest.mbt)先失败再通过。[回归](internal/verify/verify_wbtest.mbt)验证 A、B、C 分别有 2、1、0 个违反，覆盖默认策略、`REJECT`、未裁决和无效输入 |
| M8b.2 命令行与 JSON | 本地通过 | [`verify`](cmd/main/args.mbt) 保留重复包、预期、实际裁决、路径、停止原因和位置，整批输入错误单报 | [13 份具体包报告](scripts/check_m8b.py)在 Wasm 与 Native 一致，覆盖退出码、单包回放和全文件诊断。各命令共享更新后的规则文件限制 |
| M8b.3 有限范围验证 | 本地通过 | [范围划分](internal/verify/partition.mbt)与[逐条判定](internal/verify/range.mbt)保留覆盖范围、未知区域和可回放反例 | [独立模型](scripts/check_m8b_ranges.py)先穷举 16 个组合。15 份范围报告覆盖指定入口与选表、双栈、闭区间、取反、跨链返回、分区预算和反例优先级。[步数回归](internal/verify/range_wbtest.mbt)保留未验证部分 |
| M8b.4 独立复核与交付 | 已通过 | 已做独立对照、[14 项定向变异](scripts/check_m8b_mutations.py)、根包接口及[体积复测](docs/m8b.md#本地验收) | [修复复测](docs/m8b-retest.md)后，三个平台均完成 Native 与 Wasm 对照。[运行 #51](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51297995833) 的三个检查和 Pages 部署全绿 |

按[项目开发原则](agent.md#开发原则--以-moonbit-为核心)，预期判定、范围计算、证据与关键测试都放在 MoonBit。Python 用于独立对照。首轮沿用现有工作台与报告能力，新的界面、SARIF 扩展和多表追踪另行评估。

#### 第一轮验收

先固定一个能区分“必须丢弃”和“禁止放行”的例子。对下面的 IPv4 `filter/INPUT`，用 `203.0.113.9:42000` 到 `198.51.100.20:22` 的 TCP 模拟包。现有追踪应在第 3 行返回 `REJECT`。校验器应判“禁止放行”符合、“必须 `DROP`”违反，两次都保留同一条追踪。把目的端口改为 23，应命中第 2 行默认 `DROP`，两项都符合。

```text
*filter
:INPUT DROP [0:0]
-A INPUT -p tcp --dport 22 -j REJECT
COMMIT
```

复用 [`packets.json`](examples/compare/packets.json) 的四个包，[要求文件](examples/verify/requirements.json)按数组顺序分别指定 `DROP`、`ACCEPT`、`DROP`、`ACCEPT`。用 [`check_examples.py`](scripts/check_examples.py) 复核三版的实际裁决，再用 [`check_m8b.py`](scripts/check_m8b.py) 自动核对预期与反例。

| 被验证的单份规则 | 违反预期的包 | 需要保留的证据 |
|---|---|---|
| [A 原始版](examples/ai-order.v4#L6) | 第 1 个 Redis、第 3 个外部 SSH | 两个包都在第 6 行意外放行 |
| B 中间版，由脚本在内存中生成 | 第 3 个外部 SSH | Redis 已在第 7 行丢弃，外部 SSH 仍在第 6 行放行 |
| [C 修改后](examples/compare/after.v4#L6-L8) | 无 | 外部 SSH 在第 3 行默认丢弃，管理网 SSH 在第 8 行放行。四项符合只覆盖这四个包 |

另用 [Docker 双桥第 12 行](examples/docker-bridges.v4#L12)复核未知状态。给定 `FORWARD`、`eth0 → br-app`、外部 TCP 8080 时，保留 `uncertainMatch`、停止位置和未建模条件，不能默认连接处于 `NEW`。同名表、不完整表、缺失入口或单包步数耗尽也须保留各自原因。

`compare` 继续读取原始查询文件并拒绝 `expect`。`verify` 单独读取带预期的要求数组。确定违反退出 4，未裁决且无违反退出 3，解析错误优先退出 2。详见[退出码](docs/m8b.md#报告与退出码)。

#### 范围验证的判定规则

每条要求固定地址族、单张表、入口链、具体协议、地址和适用的端口范围，并说明接口条件。第一组可穷举样例沿用 IPv4 `filter/INPUT`、目的地址 `198.51.100.20` 和 TCP 源端口 42000。分别取 `192.0.2.0/30` 和 `203.0.113.8/30` 的全部地址，每个地址测试目的端口 22、23，共 16 个组合。要求前一网段的 22 放行，其余组合均丢弃。A 应有 4 个违反要求的组合，C 应全部符合。

| 范围结果 | 单条要求的判定依据 |
|---|---|
| `VIOLATED` | 至少有一个确定违反要求的包。保留该包与可回放路径，即使其他区域未知也能确认违反 |
| `PROVEN` | 声明范围已完整覆盖，每个部分都有确定裁决且满足要求。只对声明范围和支持的模型成立 |
| `UNKNOWN` | 没有确定反例，仍有未建模条件、缺失信息或预算耗尽导致的未覆盖区域 |

无效输入单独报错。抽样通过、未发现 `FW007` 或两版路径相同都不足以证明整个范围满足要求。批量结果须保留各条要求的独立结论。首轮只要求反例可复现，暂不定义最小反例。

每条反例都能从报告读取可重建的包、地址族、所选表及序号、入口链、接口假设、步数上限和实际停止位置。[统一划分](docs/m8b.md#为什么可以追踪代表包)保证同一分区内可能执行的规则匹配结果恒定。分区或步数超限时保留未知区域，已确认的违反优先。

### v0.2.0 发布验收

1. `verify` 通过内部包实现。现有 [CI](.github/workflows/stable_check.yml) 对根包接口逐字比对 `a91052c`。若后续确有公共 API 需求，单独评审兼容性、旧调用方和对照基线，保留已有检查的覆盖范围。
2. 对比 [M8a.1 体积基线](docs/ecosystem.md#体积与依赖验收)，核对版本清单、CLI 版本、测试和 README。发布源码先跑 [`check_source.py`](scripts/check_source.py) 和[本地发布构建](scripts/build_release.py)，记录产物、校验值与对应提交。
3. 在仓库根目录运行 `python3 scripts/check_package.py --version 0.2.0`。脚本在无工作区覆盖的空项目中从 [Mooncakes](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck) 安装指定版本，核对库版本并执行随包提供的 README 示例。另用[网络类型的小型调用方](docs/ecosystem.md#体积与依赖验收)和[正式版 CLI](docs/release.md)分别验收。

### v0.3.0 发布验收

1. 复核 [`v0.3.0` 版本、附件及来源](docs/release.md)。按发布提交核对 Windows、macOS、Linux 和 Pages。保留历史标签及 M9 经独立复验的工具版本。
2. 用下载的 `main.wasm` 验证范围要求和[两条首包路径](docs/m8c.md#两条手写预期)，再按[学习笔记](docs/security-learning-notes.md)回放 SSH 反例。离线 HTML 验证双版回放和[诊断提示](web/README.md#验收双版诊断)。
3. 运行 `python3 scripts/check_package.py --version 0.3.0`，在独立项目从 Mooncakes 安装并执行随包 README 中的库调用示例。根包接口仍与 `a91052c` 一致。

### M8c · 给多表追踪单独的入口

**[Issue #16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) · 技术验收 4/4**　`v0.3.0` 的 [`trace-path FILE QUERY`](docs/m8c.md) 只处理一个显式声明为新连接首包的入站 IPv4 TCP/UDP 包。保留 `trace_packet` 的单表语义。调用方提供改写后的路由。下表对应 Issue 的四项验收。内核运行时对照另见 [M9 试验计划](docs/m9.md#内核试验先选三例)。

| 阶段 | 交付与验收 |
|---|---|
| M8c.1 目标与证据 · 已通过 | [词元关联](internal/path/evidence.mbt)区分两个目的、缺值和重复参数。保留计数器、插入顺序与同名用户链优先级。缺少分隔或有其他不确定条件时不确认改写 |
| M8c.2 跨表执行 · 已通过 | [路径执行](internal/path/path.mbt)核对改写后目的，按给定路由选择过滤入口。NAT 默认 DROP 与规则级 DROP 分开处理。[本机](examples/path/local.json) 3 步、[转发](examples/path/forward.json) 2 步，少一步均停在过滤入口 |
| M8c.3 命令与回放 · 已通过 | [JSON 报告](internal/path/report.mbt)列出 `ignoredTables`，可用 `query` 重放全程。每个后端验证了 84 次全程及 45 次过滤段回放、1 MiB 输入与含末尾 LF 的 16 MiB 输出边界 |
| M8c.4 独立复核与交付 · 已通过 | [独立模型](scripts/check_m8c.py)的 8 组得到 2 个 ACCEPT、6 个 DROP。Native 和 Wasm 逐字节对照 85 份报告，另完成[外审复测](docs/m8c-review.md#外审复测)、[18 项变异](scripts/check_m8c_mutations.py)及[接口与体积复测](docs/m8c.md#m8c4-独立验收)。[`518ee12`](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/518ee12acb0f5450b0ba99b2dfac22da41009463) 的三平台与 Pages 均通过，见[运行 #53](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777) |

## 集成与独立验证

**2027-01-01 · [原生 Linux 测试机](scripts/linux_lab/README.md)已启用。** 普通账户串行执行、独立归档、取回复核已通过[两批验收](docs/development-log.md#2027-01-01utc--codex--原生-linux-测试机部署与复核)。主仓复跑 M10.2，Playgrounds 复跑公开查询，Nftcheck 复跑 M2.4 工具检查。Netpol 只验证了 Docker 隔离运行能力。下一步单独设计 nftables 逐包对照与 NetworkPolicy 实测环境。保留 WSL2 原件，M9 三例及独立留出集沿用下表的单独安排。

| 方向 | 可以提前做 | 扩大范围的条件 |
|---|---|---|
| M9 · [CI 主线已验收](docs/m9.md#托管验收记录) | [教学模板](examples/github-actions/firewall-check.yml)与[手动门禁](examples/github-actions/firewall-gate.yml)在独立接入仓库实测。已拦住[四包全部相同的 SSH 回归](docs/m9.md#四个包都通过时还会漏掉什么)，从失败报告回放反例，修复后通过 | [v0.3.0](docs/release.md) 包含分词修复。用脱敏的[离线流量样例](docs/ecosystem.md#离线流量联动)验证查询复用。输入、超时、错误和版本约定稳定后再评估只读 MCP 与 `SKILL.md` |
| M9 · [可选内核试验](docs/m9.md#内核试验先选三例) | 在另获授权的隔离环境中，固定一套路由，分别核对本机接收、DNAT 转发和只改地址的反例 | 三例的实测证据均与模型逐段一致，且重建环境后可复现，才判定本批通过。独立手动运行，不阻塞工具接入、三平台检查或 Pages |
| M10.1 · [已见样本与统计演练](docs/m10.md) | 首批登记 12 份开发文件，M16.2 后共 18 份，按 10 个已见家族排除。9 次离线演练无可比内核证据，正确率未计算 | 新家族需逐项复核来源、许可、脱敏和历史接触情况。初筛未命中只进入复核 |
| M10.2 · [双栈回环试评](docs/m10-pilot.md) | 10 个合成家族，120 个主样本查询及 120 个配对查询。原 WSL2 两轮与[原生 Linux 复测](docs/development-log.md#2027-01-01utc--codex--原生-linux-测试机部署与复核)的裁决和终止行一致 | 样本已用于回归并从未来留出集排除。结论仅覆盖本批回环 INPUT，不外推到生产配置 |
| M10 · 独立留出评测 | 按家族去重，预先固定代表样本、查询、环境及记录方式，封存独立留出集。先在受控环境评估 `iptables-restore --test` 的规则接受情况 | 在获授权的隔离环境扩大逐包对照，记录系统、后端与模块。保留失败样例，分列总数、可判定数、正确数、错误数、未知、超时和缺少可比证据的原因 |

评测时先列出尝试总数和取得可比内核证据的数量，再计算模型表现。例如，100 例都有可比证据，模型只对 60 例给出确定裁决且全部正确，则确定率为 60%，已判定结果的正确率为 60/60。其余 40 例列明未裁决原因。没有可比结果时不计算正确率。

## 暂缓与取舍

- **完整 NAT、动态连接状态和全空间证明** 先等有限模型的独立对照通过。当前缺少足够的参考数据来支撑这些承诺。
- **编辑器与教学功能**　VS Code 回放由 [Playgrounds](agent.md#季度赛与配套项目)维护。主仓暂缓新增编辑器插件、教学关卡和对抗竞赛。
- **奖项预测、代码语言占比、固定拆包数量** 不作为验收指标。后续发版看接口兼容、独立安装、离线复现和已知限制，版本号随实际改动决定。
