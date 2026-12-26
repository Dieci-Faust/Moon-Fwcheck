# Moon-Fwcheck 生态边界与外部参考

本页记录架构取舍和验证方法。开发顺序、状态及验收清单见[路线图](../ROADMAP.md#m8b-开发进度)和 [Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15)。以下游调用方为例，使用 `moon add Dieci-Faust/moon_fwcheck@0.3.0` 固定依赖。体积对照保留 M8a.1 基线。以下配套项目和联动示例均为提案。

## 依赖与职责

**主仓维护 iptables 语义和公共网络类型。** 继续用 MoonBit 实现解析、静态分析、单包追踪、双版对比与单表策略验证。主仓维护一个离线浏览器工作台。配套项目通过 `moon add` 引用已发布的确定版本，各自维护 MoonBit 库、轻量 CLI、测试和外部对照。主仓不反向依赖配套仓，配套仓也不互相导入。

| 边界 | 复用内容 | 需要各自负责的部分 |
|---|---|---|
| 地址与区间 | [根包公开接口](../pkg.generated.mbti)中的 `IpAddr`、IPv4 / IPv6 地址、CIDR、区间与 `IpRange` | 所属地址族、接口含义、地址在转发前还是改写后观察 |
| 匹配与索引 | `Protocol`、`PortRange`、`PortSet`、`MatchSpace`、`Ipv4Trie`、`Ipv6Trie` | 规则求值顺序、跳转和默认行为。前缀覆盖不能代替规则裁决 |
| 迁移对照 | 按需调用已发布的 `parse_iptables_v4/v6` 和 `trace_packet`，或使用固定版本的命令行 | nftables 与 Kubernetes 的语法树、策略语义及诊断归各自项目。不得依赖主仓 `internal/` |

先在现有包内验证复用需求，避免为转发少数函数拆新包。共享网络类型只做向后兼容的扩展。尤其注意，给公开枚举增加变体也可能破坏穷举匹配。[当前 CI](../.github/workflows/stable_check.yml) 对根包接口与 `a91052c` 逐字比对，M8b 的策略验证使用内部包。确有新增公开接口需求时，列明受影响的调用方、迁移方法和旧行为回归，单独评审接口与 CI 变更。

配套仓按月顺序评估。简报给出的单仓 MoonBit 源码约 100–150 KB、语言占比约 85%–90% 只用于初估工作量。立项时先说明独立使用场景，核对现有项目、许可与维护成本。保留必要的独立测试，不按源码字节或语言比例决定是否交付。

### moon-nftcheck

候选首期只处理 `nft list ruleset` 文本中的 `ip`、`ip6`、`inet` 过滤子集。先定义基础链的 hook、优先级和策略，再加入命名集合、L3/L4 条件、终结和链间控制流。仓库自有解析器、执行模型、诊断、追踪与固定样例。无法处理的条件或链顺序须显式标明，避免忽略规则后给出确定结论。

立项前选一组相同意图的 iptables 和 nftables 脱敏样例。分别记录文本是否被目标工具接受、迁移后对相同包的裁决、未建模原因。独立处理 nftables 语义并能定位差异，才有单独维护的价值。只有格式转换需求时先保留为联动示例。

### moon-netpol

待前一项目完成维护成本复盘后再决定是否立项。首期用固定的 Pod、Namespace 标签和 Kubernetes NetworkPolicy 清单，独立处理 YAML、选择器、`policyTypes`、隔离方向、策略并集和 `ipBlock.except`。对每个源与目的组合同时检查源端出站和目的端入站。区分未选择、已隔离但没有允许规则、显式允许和信息不足。

验收先用小型清单逐格核对连通性矩阵，记录 Kubernetes、CNI 版本与假设。静态预期不能代替具体集群实测。不把 Kubernetes 标签和隔离语义转换成按行首匹配的 iptables 规则。

### 离线流量联动

候选示例用 [mooncap](https://github.com/usagi-star/mooncap) 从合成或经授权脱敏的 PCAP / PCAPNG 中提取五元组，在主仓外生成[有序查询](m8a.md#准备自己的输入)。按地址族分组，保留记录序号与重复包，分批满足 [CLI 和工作台上限](m8a.md#退出码与资源限制)。另行给定观察点、入口链和已知接口，记录无法解码或缺少必要字段的包。五元组不能确定路由和连接状态，不推断 `NEW`。

第一组先用合成记录还原[现有四包样例](../examples/compare/packets.json)，对照分类、顺序和停止位置。仅将脱敏后的查询交给固定版本的 `compare`，避免将原始抓包、载荷、真实地址或凭据纳入仓库和报告。

## 什么才算独立验证

| 要核对的结论 | 对照方法 | 证据边界 |
|---|---|---|
| M8b 具体包预期 | 先手写[最小用例与四包预期](../ROADMAP.md#第一轮验收)，固定预期、裁决和停止原因。用 `trace` 回放反例 | [`check_m8a.py`](../scripts/check_m8a.py) 比较两版追踪，无法单独验证范围是否完整 |
| M8b 有限范围 | 先用独立数据模型逐点枚举[16 个组合](../ROADMAP.md#范围验证的判定规则)，预期由声明的要求直接计算。再对照 MoonBit 的分区、覆盖和反例 | [`crosscheck.py`](../scripts/crosscheck.py) 的模型只覆盖其生成子集。跨后端一致也不能排除共享实现的错误 |
| 外部规则工具 | 在受控测试环境核对 [`nft --check`](https://netfilter.org/projects/nftables/manpage.html)、[`iptables-restore --test`](https://man7.org/linux/man-pages/man8/iptables-restore.8.html) 的接受情况，另用 [`iptables-translate`](https://manpages.debian.org/stable/iptables/iptables-translate.8.en.html) 观察翻译结果 | 区分输入错误、工具或权限不可用、未支持的条件与真实裁决。通过检查或成功翻译都不能证明逐包等价 |
| [M9 三例试验](m9.md#内核试验先选三例)（拟议） | 另获授权后，在隔离环境固定内核、后端、模块和路由。逐例核对首包、改写结果、实际入口和裁决依据 | 两条链都可能默认 DROP。最终裁决相同无法证明路径正确，连接超时也不能认定 DROP |
| [M10 独立评测](../ROADMAP.md#集成与独立验证) | 排除已见配置家族，对留出样本在获授权的隔离环境做跨环境对照 | 报告总数和可比数，保留失败、未知和超时，分开报告确定率与已确定结果的正确率 |

每轮先跑正常对照，再在隔离源码副本中分别注入“未知变通过”“把 REJECT 当成 DROP”“漏掉闭区间右端点”“返回违反但丢失反例”。只有预定断言失败才记为检出。构建失败、超时和其他断言失败单独记录。恢复后重跑正常对照。

## 体积与依赖验收

从 [`m8a.1-stable`](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/m8a.1-stable) 的干净归档实测。环境为 Windows、MoonBit `0.1.20261126`、`moonc v1.0.0-rc1`，用发布构建记录未压缩字节数。数据只用于同条件比较。

| 产物 | 字节数 |
|---|---:|
| 仅使用地址区间的临时调用方，Wasm | 21,901 |
| 同一调用方，JS | 48,001 |
| `cmd/main` 的 `main.wasm` | 691,381 |
| `cmd/web` 的 `web.js` | 1,325,633 |
| [构建脚本](../scripts/build_web.py)生成的单文件 HTML | 1,473,322 |

临时调用方沿用 [`check_source.py`](../scripts/check_source.py) 的本地工作区方式，模块名为 `scratch/fwcheck_consumer`，在 `moon.pkg` 中声明可执行包并单独导入 `Dieci-Faust/moon_fwcheck`，通过 `moon tree --json` 核对解析到指定源码。仅编译下面的入口，在 Wasm 和 JS 上均应输出 `true`。

```moonbit
///|
fn main {
  let net = @moon_fwcheck.IpRange::parse_cidr("192.0.2.0/24").unwrap()
  let host = @moon_fwcheck.IpRange::parse_cidr("192.0.2.10/32").unwrap()
  println(net.contains(host))
}
```

复测时固定编译器、目标、构建模式和入口。对调用方用 `moon build . --target wasm --release --output-json`，将目标改为 `js` 再测一次。主仓分别构建 `cmd/main` 的 Wasm 与 `cmd/web` 的 JS，再执行 `python3 scripts/build_web.py`。记录变化来自何处，检查是否引入未使用的解析器、启动时分配或全局缓存。发布构建的死代码消除效果需实测，产物大小与运行时峰值内存分别记录。

[`check_source.py`](../scripts/check_source.py) 和 [`check_package.py`](../scripts/check_package.py) 分别验证本地源码和注册表安装后的 README 调用示例。两者都只检查一个 Wasm SARIF 样例。发布时还要复测上述下游入口和本次新增能力。见[发布与验收](release.md)。

## 语义依据与参考实现

以下是设计参考。选用第三方实现前另行确认版本、许可证、适用范围和独立性。未在本轮引入依赖；翻译/语法与 Batfish 的抽测见[外部基线第 4 节](baseline.md)（固定版本、非基准），未验证其他版本或完整互操作性。

| 问题 | 先查哪里 | 如何使用 |
|---|---|---|
| 具体查询与范围划分 | Batfish [过滤器查询](https://batfish.readthedocs.io/en/latest/notebooks/filters.html)与[差分查询](https://batfish.readthedocs.io/en/latest/notebooks/differentialQuestions.html)，Yang 与 Lam 的 [Atomic Predicates](https://doi.org/10.1109/TNET.2015.2398197) | 区分单包测试、反例搜索和完整覆盖。按相关条件划分等价区域，仍须独立验证本项目的规则顺序和未知条件 |
| 跨语法边界 | [Aerleon](https://github.com/aerleon/aerleon)、[nft 手册](https://netfilter.org/projects/nftables/manpage.html)及对应版本的 `src/parser_bison.y` | 对照通用网络条件与目标专属语法。语法和链语义由相应实现负责 |
| 多表路径 | [Netfilter 钩子](https://www.netfilter.org/documentation/HOWTO/netfilter-hacking-HOWTO-3.html)、[DNAT 手册](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)、[Docker 数据包过滤](https://docs.docker.com/engine/network/packet-filtering-firewalls/) | 设计 M8c 的目的改写、路由假设与本机或转发分流。按目标内核版本复核 |
| Kubernetes 策略 | [NetworkPolicy 官方文档](https://kubernetes.io/docs/concepts/services-networking/network-policies/)与 [Cyclonus](https://github.com/mattfenwick/cyclonus) | 以规范约束选择器和隔离语义，参考独立矩阵测试 |
| 地址与有序规则 | [moon-ipset](https://github.com/tc-adventureking/moon-ipset)、[moon-ipaddr](https://github.com/xianjuanzi/moon-ipaddr)、[ipaddr](https://github.com/moonbit-community/ipaddr) | 参考双栈差集、CIDR 归并和覆盖测试。地址集合本身不含协议、端口和跳转语义 |
| 库与下游工具 | [mooncidr-audit](https://github.com/BeiLaDuo/mooncidr-audit)、[moonnginx-access-audit](https://github.com/BeiLaDuo/moonnginx-access-audit)、[moonwire](https://github.com/TZH-nh/moonwire) | 对照审计范围、证据与诊断表达。相关项目不能直接当作相互独立的裁决依据 |
| SARIF 互操作 | [OASIS 2.1.0 Schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json)、[MoonSARIF](https://github.com/Noverberrain/MoonSARIF)、[sarifkit](https://github.com/Derk2006/sarifkit) | 参考构造和消费报告的约定。仍需核对双侧 URI、包序号、停止位置和 `codeFlows`，不能假设第三方工具完整保留所有字段 |
