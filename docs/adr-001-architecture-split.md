# ADR 001 · 在根包内拆分规则解析与分析

M6.5 采用此方案。[总任务 #9](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/9) 的兼容基线是已发布的 v0.1.0（`a91052c`），M7 优化前的 `d73a0ac` 继续用于历史比较。调用方无需更新导入路径。

## 依赖和边界

箭头表示左侧使用右侧。图中各层都是根包内的职责，CLI 和浏览器桥接层各自有独立包。

```mermaid
flowchart TD
  clients["CLI / 浏览器桥接 / 外部调用方"] --> parse["词法和规则行解析"]
  clients --> analyze["拓扑、链内冲突、跨链暴露分析"]
  clients --> trace["单包追踪"]
  clients --> report["Text / JSON / SARIF 渲染"]
  parse --> policy["策略数据 PolicyFile / Table / Chain / Rule"]
  parse --> positions["源码位置和诊断"]
  analyze --> policy
  analyze --> positions
  analyze --> index["私有候选索引"]
  index --> policy
  index --> net["地址、端口、协议、匹配空间和前缀树"]
  trace --> policy
  policy --> net
  policy --> positions
  report --> positions
  report --> results["TraceResult 和追踪步骤"]
  trace --> results
```

- 调用方通过 `parse_iptables_v4/v6` 获得策略和解析诊断，分别调用 `analyze_policy` 和 `trace_packet`。两者共享策略事实和表完整性判断。报告层只消费解析诊断、分析诊断和追踪结果。公开类型和其他入口以 [根包接口](../pkg.generated.mbti) 为准。
- 解析一行时先收集选项和位置，校验完成后再写入链。链内冲突根据执行下标选择证据。候选筛选只缩小搜索范围，完整匹配和截断次序由冲突检测负责。
- 同一张表的入口、子链和各敏感服务通道共享分析预算和缓存。特定的预算兜底提示会输出索引计数，切换过索引轴时须用原轴重算。接口条件、原因和证据位置随流量一起传递。
- `FlowEvalBudget`、`RuleCandidateIndex`、`analyze_table_rules_with_budget` 等只在实现、白盒测试及临时注入的 [JS 探针](../benchmarks/m7/probe.mbt) 中使用。探针只复制根包非测试源码、清单、README 和指定的 `internal/terminal` 文件。

同包拆文件可以保留私有类型和现有白盒测试，避免为了跨包调用而公开索引或预算。等到子模块有独立调用方、依赖单向且接口足够稳定，再评估分包。届时须同时验证根包兼容转发、白盒测试归属以及探针、CLI、浏览器和独立项目的构建成本。

## 如何复核

在仓库根目录运行。两条对照分别从本地 Git 历史导出固定提交，使用同一工具链构建 Wasm release。相同输入经 stdin 传入，逐字节比较 stdout，同时检查 stderr 为空、退出码符合用例预期。`--extended` 可以和任一基线组合。

```sh
python3 benchmarks/m7/check_equivalence.py
python3 benchmarks/m7/check_equivalence.py --baseline v0.1.0
python3 benchmarks/m7/test_equivalence.py
python3 benchmarks/m7/preflight.py --current --build-only
python3 scripts/check_source.py
python3 scripts/check_package.py --version 0.1.0
moon info
git diff --exit-code a91052c -- pkg.generated.mbti
moon coverage analyze -- -f full_summary
```

覆盖率基线在空临时目录中复测。以下命令使用 Bash，临时目录放在忽略的 `_build/` 下。

```sh
mkdir -p _build
base=$(mktemp -d _build/m65.XXXXXXXX)
git archive a91052c | tar -xf - -C "$base"
(cd "$base" && moon coverage analyze -- -f full_summary)
```

### 拆分前的结果

Windows、MoonBit `0.1.20261126`、Python `3.12.14`。源码为 `d9ff87f`，根包接口与发布版一致。默认 Wasm 测试 190 项通过。发布版和工作树覆盖率均为 **3929/4435**。外部脚本的运行结果单列，不计入 MoonBit 覆盖率。

| 对照 | JSON | Text | SARIF | 结果 |
|---|---:|---:|---:|---|
| `d73a0ac` | 110 | 16 | 16 | 142 份一致 |
| `a91052c` | 110 | 16 | 16 | 142 份一致 |

负例只修改发布版临时副本中 SARIF 工具名的最后一个字母。输入为 `-A INPUT -j ACCEPT\n`，参数为 `analyze - --format sarif`。两侧退出码均为 0，`changed-driver` 在偏移 159 报告首个差异（`k` 变为 `X`）。测试在捕获预期差异后通过。

独立调用方通过临时 `moon.work` 引用工作树，并用 `moon tree --json` 核对依赖边的本地来源与路径。单独执行的发布包检查使用 `moon add` 安装 Mooncakes v0.1.0。两次运行 README 示例均得到 SARIF 2.1.0 的一条 `TRACE001`，TCP 443 在 `filter/INPUT` 第 3 行 `ACCEPT`。Linux CI 检查源码调用方和当前 JS 探针的编译，性能测量另行运行。
