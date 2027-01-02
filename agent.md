# Moon-Fwcheck 开发交接

## 接手状态

**2027-01-02 UTC · 第十一、十二轮与首页一并交付。** 先看 [AGENTS.md](AGENTS.md)、[最新开发日志](docs/development-log.md)和[路线与下一步](ROADMAP.md#第十二轮计划)。[首页](README.md)保留稳定安装和三分钟验收。[文档与复现](docs/README.md)按任务找脚本。旧轮次见[历次交接](docs/history/handoffs.md)和[历史路线](docs/history/roadmap.md)。

| 要核对的对象 | 当前依据 |
|---|---|
| 推荐安装 | [Mooncakes 0.3.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0) 和 [GitHub 稳定版 v0.3.0](docs/release.md)。下游五个包仍依赖这个版本 |
| 评委复核 | [v0.4.0 预发布](docs/pre040.md) · [f79632bed1d18ec5b3da72a9da2bb6a1a4ccf5d2](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/f79632bed1d18ec5b3da72a9da2bb6a1a4ccf5d2) · [Actions #109 四项通过](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53144585918)。Pages 部署 9005811943，非 Latest。发布交接在本机 `_build/pre040-20270101/handoff.md` |
| 入口整理基线 | [8d7b0eb](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/8d7b0ebff1860d7b28755e23044fd6e354b280be) 的 [Actions #110](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53151806114) 四项通过，Pages 9006589279。见本机 `_build/docs-20270101/push/handoff.md` |
| 开发源码 | [审核子包与独立调用方](docs/m12.md#独立调用)、[工作台范围演示](web/README.md#评委-3-分钟验收捷径)、[固定状态独立复算](docs/m25.md#复算-ufw-固定状态)均在 v0.4.0 标签之后新增。模块版本仍为 0.4.0，不能只凭版本号识别这些能力 |
| 第十轮主线 | 10 位独立审查者复核后交付 [5467c55](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/5467c55c053c13cd432ff738557df199c69763ac)。[Actions #111](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53227028906) 三平台及 [Pages](https://dieci-faust.github.io/Moon-Fwcheck/#range) 通过，部署 9015527946。推送授权已执行。本机记录见 `_build/r10-20270102/push/handoff.md` |
| 首个盲测候选 | 固定上述提交和 Wasm 发布构建，按 [M10.3](docs/m10.md#独立保管方的预登记检查)登记，勿用后续 main 或同版本发行包替代。本机交接与指纹见 `_build/r10-20270102/baseline-5467c55/handoff.md`。开发侧仅准备候选，评测进度由保管方确认 |
| 第十一轮 | [M26.3 隔离试验](benchmarks/m263/README.md)验证第 136 步确认收回。长链耗时和峰值回退，生产分区不变。[P23 迁移审核](docs/ecosystem.md#moon-fwcheck-playgrounds)限固定 IPv4 TCP 的单链对照。11 位独立审查者完成复核。配套仓 [4ba172b](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/commit/4ba172b5741f13449956902fb6688811342d4189) 已补齐公开规则清单，[Actions #45](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/actions/runs/53241064891) 检查清单，完整 P23 另做本机复验 |
| 第十二轮 | [M26.4 自适应分区](benchmarks/m264/README.md)与 M26.3 在 Windows Native、Wasm 各 63 组报告和退出码一致。原长链耗时接近生产，但 33 组分散条件仍退化，保留隔离试验。10 位独立审查者完成复核 |
| 首页补充 | 中英文各 82 行，共用[在线演示截图](docs/images/range-ssh.png)。CI 徽章跟随远端 main，另两枚标示推荐包和覆盖率门槛。当前 Wasm 行覆盖率复测 95.84%。首页记录见 `_build/homepage-20270102/handoff.md` |
| 结论边界 | [公开回放](docs/m10.md)仍用已见家族。维护者另行保管独立留出集，开发侧不接触样本或预期。真实外部采用仍待验证。P23 属团队复用，依赖固定开发源码 |

## 下一位 AI 从这里开始

1. 先核对 `git status --short --branch`、`git log -1 --oneline` 和独立会话进度。主仓是唯一参赛仓。配套仓见[生态职责](docs/ecosystem.md)。保留原始资料、历史测试证据和构建产物。
2. 先看[第十二轮计划](ROADMAP.md#第十二轮计划)与本机 `_build/r12-20270102/handoff.md`。正式计量目录为 `pooled/`，`release/` 是固定 16 组的中间版本。优先处理查找顺序与分散条件下的退化，再评估跨平台成本。第十一轮见 `_build/r11-20270102/handoff.md`。本次主线、三平台、Pages 和源码标签 `v0.4.1-pre` 的验收记录见本机 `_build/push-20270102-pre041/handoff.md`。该标签仅作回溯，未发布新包。Playgrounds 另见该仓同名交接。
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

- 文档与安装要分别验证 `python -B scripts/check_package.py --version 0.3.0` 和 `python -B scripts/check_source.py`。后者读取根 README 的「库调用示例」下首个 MoonBit 代码块。
- 代码收尾运行 `moon info`、`moon fmt`，检查接口和格式差异，再跑 `moon test` 与对应专项。不要把归档中的测试数量当作当前结果。

## 提交与复测注意事项

每步保留可独立回退的改动，写清触发场景、对照提交、实际跑过的检查和未验证项。原始大日志放在 `_build/`。**测覆盖率时，把不同版本的源码副本放到仓库外**，否则嵌套的 `.trace.source` 可能导致 `conflicting trace metadata`；`scripts/check_coverage.py` 在全新检出（CI）中先清理覆盖率数据再测量，本地请在仓库外干净副本运行。若旧构建目录不可读，可在仓库外的干净副本测同一 SHA，避免改动原目录权限。推送、关单和发布分别按当次授权执行。
