# M5 审计记录

审计基线为 `9e10c18`，范围覆盖 M1–M4 库、M5 命令行、测试脚本、样例与 CI。核验依据是仓库的离线模型、[M5 任务单](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/5) 和可重复运行的测试。没有读取或修改主机防火墙，也没有向外部地址发包。

**结论**　M5 与 M5.1 的验收样例和随机交叉验证均已通过。最值得关注的兼容性变化是解析器收紧了正式表的要求。曾被视为默认放行的缺声明表现在会提示补全，追踪返回 `incompletePolicy`。根包和命令行原有 `.mbti` 无签名变化，新增的终端字符处理包仅在模块内部使用。

## 已修复的发现

优先级按本项目的使用后果划分。高优先级表示可能产生错误的确定裁决、遗漏风险或中断整次分析。中优先级表示会影响复核证据、兼容性或资源使用。

| 优先级 | 发现与影响 | 修复及回归依据 |
|---|---|---|
| 高 | 同名表只取首张，显式表的内置链缺声明时可能凭空得到默认 ACCEPT。非法链声明尾项和动作同名链也会造成歧义。 | [解析器](../parser.mbt) 标记不完整表，重复表保留两份位置，拒绝冲突声明。见 [解析回归](../parser_test.mbt)。 |
| 高 | 裸片段前的坏行、负插入位次、重复接口、动作否定和紧贴动作的参数可能被忽略或错归为计数规则。 | 按物理行恢复，拒绝非法写法并保留后续合法行。数千个连续否定符只产生一条该行语法错误。 |
| 高 | 重复选择器可能让最后一个值错误地缩窄整条规则。独立的明确端口约束也可能被不透明的 `--ports` 掩盖。 | 只将有歧义的字段标为未知。独立字段能证明不匹配时继续追踪。见 [追踪回归](../trace_test.mbt)。 |
| 高 | 跳到非法内置链仍可能污染子链入站上下文。取反来源的调用边可能放回已排除的地址。 | 统一可调用目标索引，传播时减去排除的源地址区域。见 [暴露与入口测试](../analyzer_test.mbt)。 |
| 高 | INPUT 与 FORWARD 共享子链时跨入口去重可能吞掉独立证据。区域分裂超限可能遗漏最后的风险。 | 按入口、行号、协议和端口去重。分裂溢出保留 `FW008` 人工复核提示。 |
| 高 | 递归遍历过深或部分重叠成对增长可能耗尽栈或报告容量。 | [拓扑](../topology.mbt) 使用显式 DFS 栈。流求值和冲突输出设独立预算，计数饱和。见 [一万层链、深度和冲突上限测试](../analyzer_wbtest.mbt)。 |
| 中 | 带端口限制的 Any 与无端口协议可能被误判为相交。 | [匹配空间](../match_space.mbt) 先检查共同协议。端口集合改为按有序区间扫描，使用 [3969 组位图对照](../match_space_test.mbt) 和 [全部双栈前缀长度](../trie_test.mbt) 回归。 |
| 中 | IPv4 映射的 IPv6 选择器可能让调用方误认为已审计 IPv4。 | 对完全落入 `::ffff:0:0/96` 的源或目的选择器报 Info 级 `FW008`。不把两种地址族合并。 |
| 中 | 文本字段可包含控制符或伪造换行。重复路径、标识符和条件说明可能放大输出。 | [报告](../report.mbt) 分字段转义，CLI 验证输入并编码 URI。限制流内说明数量。见 [报告测试](../report_test.mbt) 与 [CLI 测试](../cmd/main/main_wbtest.mbt)。 |

## 验证记录

本次使用 `moon 0.1.20261126`、`moonc v1.0.0-rc1`。Windows 上运行 Wasm、Wasm GC、JS。由于 Windows 环境缺少 MSVC，Native 在 WSL Ubuntu 24.04 的隔离副本使用同版本 MoonBit 和 Zig 0.14.1 的 C 编译器验证。C 编译器在生成的标准库异步文件和标准流代码中报告两条未使用表达式警告。MoonBit 各目标均通过 `--deny-warn`。

| 目标 | 调试 | 发布 | 说明 |
|---|---:|---:|---|
| Wasm | 175/175 | 175/175 | 含 7 项 CLI 单测，另用空构建目录重跑通过 |
| Linux Native | 175/175 | 175/175 | 含 CLI，文件读写和进程退出码另行检查 |
| Wasm GC | 168/168 | 168/168 | 库 |
| JS | 168/168 | 168/168 | 库 |

- `moon coverage analyze -- -f full_summary` 统计为 3777/4321（约 87.4%）。主要缺口在复杂流求值、语法恢复和 CLI 的进程 I/O。独立 Python 进程检查不计入该覆盖率。
- [五份样例](../examples/README.md) 的七条追踪在 Wasm 与 Native 的调试、发布模式均通过。另检查 UTF-8 BOM、无效编码、NUL、空输入、输入越界、文件不存在、参数错误、错误流与 0/1/2/3 退出码。
- 用 [OASIS SARIF 2.1.0 Schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json) 校验了 Wasm 输出的 12 份 SARIF。五份样例和一份带坏行的标准输入各跑 INPUT、FORWARD 两个入口。Schema 与 YAML 校验工具仅用于这次审计，日常脚本只使用 Python 标准库。
- [CI](../.github/workflows/stable_check.yml) 已限制仓库权限为只读，加入各目标静态检查、生成接口差异、Linux 上的双后端样例与交叉验证。已解析工作流 YAML，未在 GitHub 托管环境实际触发。

### 交叉验证如何复现

```sh
moon check --target all --deny-warn
moon test --target wasm,wasm-gc,js --deny-warn
moon test --target wasm,wasm-gc,js --deny-warn --release
moon test --target native --deny-warn
moon test --target native --deny-warn --release
python3 scripts/check_examples.py
python3 scripts/check_examples.py --target native --release
python3 scripts/crosscheck.py
python3 scripts/crosscheck.py --target native
python3 scripts/crosscheck.py --release --seed 1234567 --cases 80 --packets 6
python3 scripts/crosscheck.py --target native --release --seed 1234567 --cases 80 --packets 6
```

[Python 参考实现](../scripts/crosscheck.py) 先在内存生成多链策略，序列化后由 CLI 解析。参考端独立使用 `ipaddress`、逐对包含与相交、图可达性和递归调用栈。逐项对照诊断编号、严重级别、表、链、行与关联行，并比较规范化数据包、每一步的链、行号、事件、动作、目标以及最后的停止位置和裁决。

| 种子 | 每个后端的策略数 | 每个后端的追踪数 | 结果 |
|---|---:|---:|---|
| 20261219 | 8 | 52 | Wasm、Native 均匹配 |
| 1234567 | 160 | 1386 | Wasm、Native 发布版均匹配，覆盖 FW001–FW008 |

扩展集的 1386 条查询包含 613 次规则裁决、503 次默认裁决、94 次环路、96 次缺失目标和 80 次不确定匹配。两个后端使用同一批查询。失败时脚本输出种子、地址族、案例编号、数据包和完整规则，返回非零状态。

## 保留的边界与后续工作

1. **策略语义**。默认只追踪一张表。`FW007` 表示规则模型中的放行范围，不能推断服务监听、路由或上游设备状态。真实 conntrack、NAT 改写和未建模扩展仍需人工判断。使用裸片段时自动创建的内置链默认 ACCEPT。
2. **参考模型范围**。随机集覆盖 filter 表中的双栈 TCP/UDP、端口集合、调用与返回、孤链、自环和缺失目标。敏感端口仅对照互斥的直接放行与带 limit 的放行。跨链聚合、取反、接口互补、格式错误和资源上限主要依靠定向测试。未与真实内核做逐包对照。
3. **资源上限**。每表或单链分析最多保留 4096 对 `FW003`，递归流求值最多 64 层活动链，每桶最多 32 个区域。截断时需查阅 `FW008`。流内解释最多保留 64 条并显示省略标记。长环只展示端点和最后 64 个活动节点。CLI 另有 [输入与 SARIF 限制](../README.md#快速开始)，直接调用库的程序要自行约束输入和资源。
4. **性能与环境**。共享目的端口桶、源端口互斥的大型规则集仍可能产生大量候选访问。该项留给 M7 基准测试。Windows 原生二进制、macOS 运行时与远端 CI 未在本次环境中验证。
