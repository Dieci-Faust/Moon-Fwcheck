# Moon-Fwcheck 总路线图

## 最新进展

**2027-01-02 UTC · 第十一、十二轮隔离试验与首页更新。** 仅主仓参赛。[Mooncakes 0.3.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0) 和 [GitHub 稳定版](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0) 仍是安装入口。[v0.4.0 预发布](docs/pre040.md) 提供范围比较 CLI 和固定连接状态。第十轮新增子包随开发源码提供。后续分区试验未改生产路径，[范围演示](https://dieci-faust.github.io/Moon-Fwcheck/#range)已上线。

## 第十二轮计划

**2027-01-02 UTC · [M26.4 自适应分区](benchmarks/m264/README.md)保留隔离试验。** 在展开来源片段前证明哪些端口切点对所有来源都必需，或按权重合并重复条件。Windows Native、Wasm 每端 63 组均与 M26.3 报告及退出码相同。原重叠长链的耗时已接近生产版，峰值仍高。33 组分散条件耗尽查找预算，耗时比生产高约 28% 和 25%。

**下一步与采用条件。** 优先验证能否将重复条件的查找成本与首次出现顺序解耦，避免失败后重新展开全部片段。保持四轴 135/136 步、24/25 格、扫描额度与已判前缀不变。复测只缺一个切点、热键排末尾、分散长链和无重复输入。完成跨平台时间与峰值复核后再评估生产接入。

## 第十一轮计划

**2027-01-02 UTC · 本地验证。** 中英文首页可直接进入线上范围演示。本轮不改生产分区、公共接口或已发布依赖。

**四轴分区保留隔离试验。** [M26.3](benchmarks/m263/README.md) 将 [M16.5 四轴样例](internal/verify/m165_oracle_wbtest.mbt)第一条来源换为 `! -s 192.0.2.2/31`。生产默认未知 2,030 个。候选在第 25 格、第 136 步找到唯一收回，35 格、192 步判完 4,096 个组合。但重叠长链的报告不变，Native 和 Wasm 耗时与峰值均上升。

**迁移审核已在团队内试用。** [Playgrounds P23](docs/ecosystem.md#moon-fwcheck-playgrounds) 用主仓 [range](docs/m12.md#独立调用) 和 [Moon-Nftcheck 单链切点](https://github.com/Dieci-Faust/Moon-Nftcheck/blob/d1db8146421a8c51d69653f9a03a4aea8e5b61dc/docs/m46.md) 对照固定 IPv4 TCP 查询。全域样例在 22 新增放行、8001 收回。限两格仍有 65,513 个未知。下一步观察实际调用者是否需要旧侧命中位置，再决定是否扩展接口。

## 第十轮计划

从[入口整理基线](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53151806114) `8d7b0eb` 出发，先写独立调用方，再确定最小子包。保留默认全局分区和稳定包调用方式。[按任务复现](docs/README.md#复现脚本)。

| 优先顺序 | 本轮结果 | 下一步与采用条件 |
|---|---|---|
| 1 · 复用 | [独立审核程序](docs/m12.md#独立调用)通过公开子包复核两种分区，13 步要求复核，20 步阻止收回放行 | 让实际调用方独立接入，记录缺失信息和兼容成本，再决定稳定接口。五个自有下游包仍用 0.3.0 |
| 1 · 外部证据 | [公开回放](docs/m10.md)计划 14 个包，12 个可比，9 个已判且一致，3 个未知 | 首个独立盲测候选固定为 [5467c55](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/5467c55c053c13cd432ff738557df199c69763ac)（[四项通过](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53227028906)）。按[预登记口径](docs/m10.md#独立保管方的预登记检查)由保管方在仓外核实来源与封存，开发侧只接收获准披露的汇总 |
| 2 · 展示 | [离线工作台](web/README.md#评委-3-分钟验收捷径)可从四个样本切到整个网段，定位丢失放行的代表包。另例未知数为 26、24、0 | 用陌生读者首用观察核对能否解释为何 13 步已证差异却不能排除后续收回 |
| 2 · 原生算法 | [双段来源补集模拟](benchmarks/m26/README.md#m262-双段来源补集)在一个 60 步小域中多判 24 个组合，重叠例只有额外开销 | 保留[生产回退](docs/CONTRIBUTIONS.md)。扩至多轴后先比较同预算覆盖、首差、耗时、峰值和退化输入 |
| 3 · 独立复核 | [固定状态检查器](docs/m25.md#复算-ufw-固定状态)可验六份 UFW 报告，含缺少状态和预算中断 | 限 IPv4 TCP INPUT 小域和一层用户链。IPv6、UDP、多层调用按实际需求扩展 |

**验收边界。** 团队消费端、外部采用、独立留出评测分别记录。先看独立使用反馈，再考虑增量分析。开发源码不代表已发布版本。Mooncakes 只有在明确授权、发布并验证独立安装后才更新推荐版本。新内核实测单独安排。

## 历史路线与验收

- [一月贡献与验收](docs/m216.md) · [独立检查器](docs/m25.md) · [生产扫描](docs/m215.md) · [历史性能复建](benchmarks/m216/focus.md)
- [第一至九轮目标、手算和取舍](docs/history/roadmap.md) · [历次交接](docs/history/handoffs.md) · [开发日志](docs/development-log.md)
- [当前交接](agent.md) · [配套仓职责](docs/ecosystem.md) · [CI 复核要求](agent.md#月赛提交验收)
