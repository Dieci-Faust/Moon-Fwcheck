# Moon-Fwcheck 总路线图

## 最新进展

**2027-01-01 UTC · 稳定版优先，先把主仓讲清楚。** [Mooncakes 0.3.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0) 和 [GitHub 稳定版](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0) 是安装入口。[v0.4.0](docs/pre040.md) 为预发布，提供范围比较和固定连接状态。同一提交 [f79632b](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/f79632bed1d18ec5b3da72a9da2bb6a1a4ccf5d2) 的 [三平台与 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53144585918) 已通过。仅主仓参赛。

## 第十轮计划

**先整理入口。** [首页](README.md)让评委看懂四个样本全相同却有 255 个来源失去放行的例子。[文档与复现](docs/README.md)按目标列出命令、依赖、预期结果和限制。稳定包、预发布和源码分别验证。历史决策归档保存，已用的脚本、链接、回归检查和原始证据保留。

| 优先顺序 | 要解决的问题 | 验收依据 |
|---|---|---|
| 1 · 复用 | 外部 MoonBit 调用方还不能直接使用内部范围比较器 | 先用独立消费端验证最小接口设计。覆盖等价、差异、未知及预算中断，与 CLI 对照，检查旧调用兼容性，再决定是否公开 |
| 2 · 展示 | 工作台只能直接演示部分核心能力 | 在同一组策略中对照抽样与范围结论，能定位代表包。另用 12、13、41 步展示未知数 26、24、0。让首次使用者独立复核 |
| 3 · 外部证据 | 既有外部抽测规模有限，下游五包仍依赖 0.3.0 | 固定可比范围和工具版本，保存可复跑的输入与原始输出。区分本团队复用、外部反馈与独立留出评测，逐项披露不可比和未知结果 |
| 4 · 算法说明 | 分区依据、预算和历史取舍分散 | 在[技术贡献](docs/CONTRIBUTIONS.md)集中说明区域内行为一致的条件、成本、退化样例与外部基线。以[同预算对照](benchmarks/m164/selection.md)说明局部切分何时有用 |
| 5 · 独立复核 | [检查器](docs/m25.md)暂不支持本版 UFW 示例 | 优先评估固定状态的小域复核，验证缺失状态、预算不足和错误证据。IPv6、UDP、多层用户链按实际需求排期 |

**交付顺序。** 表中五项是后续计划，尚未派单。每轮先更新本页，再分工。先看独立使用反馈，再考虑增量分析实验。后续版本由兼容性和复现结果决定。Mooncakes 只有在明确授权、发布并验证独立安装后才更新推荐版本。新内核实测单独安排。

## 历史路线与验收

- [一月贡献与验收](docs/m216.md) · [独立检查器](docs/m25.md) · [生产扫描](docs/m215.md) · [历史性能复建](benchmarks/m216/focus.md)
- [第一至九轮目标、手算和取舍](docs/history/roadmap.md) · [历次交接](docs/history/handoffs.md) · [开发日志](docs/development-log.md)
- [当前交接](agent.md) · [配套仓职责](docs/ecosystem.md) · [CI 复核要求](agent.md#月赛提交验收)
