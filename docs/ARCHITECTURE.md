# 架构与关键不变式

本页用一页说明 Moon-Fwcheck 的系统边界、模块职责、数据流和失败语义。根包拆分的决策记录见 [ADR 001](adr-001-architecture-split.md)，验证证据见 [验证与审计总览](VERIFICATION.md)，技术难点见 [技术贡献与攻关](CONTRIBUTIONS.md)。

## 定位与边界

- 输入：UTF-8 的 `iptables-save` / `ip6tables-save` 文本，可带一个 BOM；也接受裸规则片段。
- 输出：静态诊断（`FW001`–`FW008`）、单包追踪、双版对比、逐包/范围验证和入站路径报告；报告支持 Text、JSON、SARIF（`trace-path` 仅 JSON）。
- 非目标：不发包、不读写主机防火墙，不推断真实路由、连接跟踪、服务监听或 NAT 状态。
- 单表命令（`trace` / `compare` / `verify`）每次只选一张表；重复表保持未裁决。`trace-path` 只处理 IPv4 TCP/UDP 入站首包和单目标 DNAT，并把模型之外的表列在 `ignoredTables`。

## 数据流

```mermaid
flowchart TD
  CLI["cmd/main (CLI)"] --> parse
  WEB["cmd/web (JS/Wasm 桥接)"] --> parse
  LIB["外部 MoonBit 调用方"] --> parse
  LIB --> RANGE["range：范围比较子包"]
  RANGE --> VER
  subgraph ROOT["根包 Dieci-Faust/moon_fwcheck"]
    parse["lexer + parser：文本 → PolicyFile"] --> policy["PolicyFile / Table / Chain / Rule"]
    policy --> analyze["analyze_policy：规则冲突、拓扑、跨链暴露"]
    policy --> trace["trace_packet：单表逐步追踪"]
    analyze --> report["render_report：Text / JSON / SARIF"]
    trace --> report
  end
  TERM["internal/terminal：输入与名称校验"] -.-> parse
  CMP["internal/compare"] --> trace
  VER["internal/verify：逐包 / 范围分区"] --> trace
  VER --> CMP
  PATH["internal/path：nat → route → filter"] --> trace
  CLI --> TERM
  CLI --> CMP
  CLI --> VER
  CLI --> PATH
  WEB --> CMP
  WEB --> VER
```

`internal/compare`、`internal/verify`、`internal/path` 使用根包公开接口和 `internal/terminal`。其中 `verify`、`path` 复用 `internal/compare`。工作台桥接与[0.5.0 范围子包](m12.md#独立调用)都使用现有验证器。根包不依赖两者。

## 模块职责

| 范围 | 关键文件 | 职责 |
|---|---|---|
| 网络基元 | `ipv4.mbt`、`ipv6.mbt`、`trie.mbt`、`match_space.mbt` | 地址/CIDR/区间、前缀树、端口集合、协议和匹配空间 |
| 词法与解析 | `lexer.mbt`、`parser*.mbt`、`policy.mbt` | 行列定位、错误恢复、表/链/规则数据模型与 `PolicyAction` |
| 链内分析 | `candidate_*.mbt`、`rule_conflicts.mbt` | 候选索引筛选，按执行顺序比较完整条件，产出 `FW001`–`FW003` |
| 拓扑 | `topology.mbt` | 环路、无效跳转目标、不可达链（`FW004`–`FW006`） |
| 跨链暴露 | `analyzer.mbt`、`flow_*.mbt`、`entry_audit.mbt` | 带接口/地址/端口约束的流传播、入口审计、预算与缓存（`FW007`/`FW008`） |
| 追踪与报告 | `trace.mbt`、`report.mbt`、`diagnostic.mbt` | 单表逐步追踪、未裁决原因、Text/JSON/SARIF 渲染 |
| 共享输入安全 | `internal/terminal` | 行数/行宽/孤立 CR/NUL/控制字符与符号名校验 |
| 双版对比 | [`internal/compare`](../internal/compare/compare.mbt) | 选表保留原序号，追踪不重排来源列表。比较同一包的裁决、路径与 `firstDifference` |
| 策略验证 | [单表分区](../internal/verify/partition.mbt)与[范围验证](../internal/verify/range.mbt) | 按各链可能到达的范围选取切点，保留未查区域。追踪仍使用完整原表 |
| 双策略范围比较 | [准入](../internal/verify/iptables_adapter.mbt)、[逐格追踪](../internal/verify/comparison_regions.mbt)、[判定](../internal/verify/comparison.mbt) | [`compare-range`](m12.md) 为两版规则固定[同一条内置链](m18.md)、[IPv4 或 IPv6](m16-ipv6.md) 和 [TCP 或 UDP](m16.md)，合并两侧切点，按最终动作判定。含[无环用户链或返回](m14.md)、[网卡条件](m15.md)或[地址与端口排除](m15.md#m152-地址与端口排除)的一侧保留原始规则，按可达范围切分，使用[独立的执行栈](../internal/verify/comparison_chains.mbt)逐步复核。平面规则的[有序求值器](../internal/verify/ordered_input.mbt)同时用于单包检查与逐步复核。两条路径共用侧别、入口、步骤与停止位置校验。两侧代表包、路径复核和报告共用查询的地址族、协议、适用网卡和[显式连接状态](m19.md)。状态不匹配的规则跳过并计步，不参与切分。未建模的状态条件使整域未知 |
| 入站路径 | `internal/path` | 目标证据、两表执行、路由核对与路径 JSON |

## 关键不变式

1. **解析位置可追溯**：每个 token、规则和诊断保留 `SourceSpan`；解析失败时保留原始行列，后续行继续恢复。
2. **索引只缩小候选，不代替判定**：候选索引只用于筛选可能重叠的规则；遮蔽、冗余和冲突的最终结论仍按链内执行顺序比较完整匹配条件。索引轴切换（源端口或目的地址）只是成本优化。
3. **先确定路径，再处理可能路径**：跨链流分析保留来源行、接口条件、地址/端口范围和未知条件；子链结果可缓存复用。预算耗尽、区域分裂超限或未知条件不会伪装成确定结论，而是产生 `FW008` 或未裁决。
4. **追踪宁可不判**：缺失接口、未建模扩展/条件、缺失 `COMMIT`、解析错误或步骤耗尽，分别落到 `TraceOutcome` 的明确原因；不会猜测 `ACCEPT`/`DROP`。
5. **比较与验证复用同一追踪语义**：`compare` 用同一查询分别追踪左右两侧，给出 `verdictChanged` / `pathChanged` / `same` / `undecided` 和 `firstDifference`；任一侧未裁决时保留双方原因。`verify` 的范围模式按规则边界分区后只追踪代表包，确定反例优先于未知区域，只有整个范围都确定满足才返回 `PROVEN`。
6. **入站路径证据充分才改写**：`trace-path` 只在单目标 DNAT 证据充分时改写，并把路由绑定到改写后的目的地址；NAT 与 filter 两阶段共享 `maxSteps`；模型外的表通过 `ignoredTables` 暴露，遇到缺分隔等不确定输入会在对应行前停止。
7. **输入与报告有硬边界**：CLI 规则 4 MiB / 20,000 行 / 单行正文 10,238 UTF-8 字节（首行计入可选 BOM，行尾 LF/CRLF 不计；源位置 `column`/`length` 按 Unicode 码点计）；工作台 256 KiB / 2,000 行；拒绝 NUL、孤立 CR、无效 UTF-8；报告 16 MiB、步数 50,000 等由入口和查询约束。退出码优先级为 `2`（输入/解析）→ `4`（`verify` 确定违反）→ `3`（未裁决/未知）→ `1`（`--fail-on`）→ `0`。
8. **根包接口变更须显式登记**　保留 `v0.1.0` 的导入路径。Linux CI 按 `a91052c` 的接口正文加上[已登记的 M19 和 M21.5 变更](../scripts/check_interfaces.py#L26-L44)核对根包。三平台再用 `moon info` 重新生成所有包的接口，逐一与当前提交核对。新功能优先放在 `internal/` 或 CLI，同包内按文件拆分共享私有实现。
9. **筛选切点保留原始执行顺序**　[M11](m11.md#双侧判定与预算) 的每侧规则都必须通过预检。域外规则不产生切点，平面策略中覆盖全域的终结规则只截断本侧后续切点。多链策略要保留跳转后仍可继续执行的规则。执行仍使用完整原表，跳过的规则照常计步。只有两侧都获得确定动作时才返回成对追踪。
10. **用整格证据归纳范围结论**　`compare-range` 按执行顺序[检查选择条件](../internal/verify/comparison_uniform.mbt)。每侧完整路径上，命中须对四轴全成立，跳过须有条件排除整格。中断只复核已执行前缀和待执行位置。未分配的后缀只检查覆盖和预算。写出前对照[只读快照](../internal/verify/comparison_snapshot.mbt)，复算首个动作差异和总步数。见[成立条件与限制](m16-evidence.md)。
11. **按需缩小内轴切点集合**　[局部切分](../internal/verify/comparison_local.mbt)按源地址、目的地址和源端口递增扫描，只为切点来源排序，原始规则顺序不变。多端口先查外包区间，再核对离散集合。[源地址取反](../benchmarks/m165/README.md)按每次调用的来源范围减去原规则的排除段，仅把连续的剩余部分用于筛选。来源分裂、目的地址或源端口取反的切点使整对输入回退全局。筛选额度中途不足时保留已生成的前缀，后续内轴使用全局切点。[两种模式](../benchmarks/m164/selection.md)共用前缀遍历、尾块生成和整格证据检查。

## 阅读顺序

1. [pkg.generated.mbti](../pkg.generated.mbti)：公开类型与入口。
2. [lexer.mbt](../lexer.mbt) → [parser.mbt](../parser.mbt) → [policy.mbt](../policy.mbt)：输入如何变成 `PolicyFile`。
3. [trace.mbt](../trace.mbt)：单包追踪与未裁决原因。
4. [rule_conflicts.mbt](../rule_conflicts.mbt) → [topology.mbt](../topology.mbt) → [analyzer.mbt](../analyzer.mbt)：静态诊断来源。
5. [internal/compare](../internal/compare/compare.mbt) → [internal/verify](../internal/verify/verify.mbt) → [internal/path](../internal/path/path.mbt)：三个功能子包。
6. [cmd/main/args.mbt](../cmd/main/args.mbt)、[cmd/web/bridge.mbt](../cmd/web/bridge.mbt)、[web/README.md](../web/README.md)：入口与桥接协议。
