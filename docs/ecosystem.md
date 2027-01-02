# Moon-Fwcheck 生态边界与外部参考

只有 [Moon-Fwcheck](../README.md) 参加月赛。三个配套仓的五个 Mooncakes 包都由团队维护。五包均通过公共注册表安装，直接依赖 `Dieci-Faust/moon_fwcheck@0.5.0`。这些是团队复用案例，外部采用仍待验证。本页说明它们各自负责的语义、验证方法与复用边界。早期设计见[路线图](history/roadmap.md#m8b-开发进度)和 [Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15)。体积对照保留 M8a.1 基线。

## 依赖与职责

**主仓维护 iptables 语义和公共网络类型。** 继续用 MoonBit 实现解析、静态分析、单包追踪、双版对比与单表策略验证。主仓维护一个离线浏览器工作台。下游可用 `moon add Dieci-Faust/moon_fwcheck@0.5.0` 安装主仓的公开接口。主仓不反向依赖配套仓。下游的联合示例可以同时调用多个已发布的包。

| 边界 | 复用内容 | 需要各自负责的部分 |
|---|---|---|
| 地址与区间 | [根包公开接口](../pkg.generated.mbti)中的 `IpAddr`、IPv4 / IPv6 地址、CIDR、区间与 `IpRange` | 所属地址族、接口含义、地址在转发前还是改写后观察 |
| 匹配与索引 | `Protocol`、`PortRange`、`PortSet`、`MatchSpace`、`Ipv4Trie`、`Ipv6Trie` | 规则求值顺序、跳转和默认行为。前缀覆盖不能代替规则裁决 |
| 迁移对照 | 按需调用已发布的 `parse_iptables_v4/v6` 和 `trace_packet`，或使用固定版本的命令行 | nftables 与 Kubernetes 的语法树、策略语义及诊断归各自项目。不得依赖主仓 `internal/` |

先在现有包内验证复用需求，避免为转发少数函数拆新包。共享网络类型只做向后兼容的扩展。尤其注意，给公开枚举增加变体也可能破坏穷举匹配。[当前 CI](../.github/workflows/stable_check.yml) 按 `a91052c` 的接口正文和[已登记的 M19 和 M21.5 变更](../scripts/check_interfaces.py#L26-L44)核对根包。确有新增公开接口需求时，列明受影响的调用方、迁移方法和旧行为回归，单独评审接口与 CI 变更。

早期简报中的单仓 MoonBit 源码约 100–150 KB、语言占比约 85%–90% 仅用于初估工作量。评估新项目时仍需核对独立使用场景、现有实现、许可、测试和维护成本。

### Moon-Fwcheck-Playgrounds

[Playgrounds](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds) 发布 [`fwcheck_policy@0.2.0`](https://mooncakes.io/docs/Dieci-Faust/fwcheck_policy@0.2.0)、[`fwcheck_vscode@0.2.0`](https://mooncakes.io/docs/Dieci-Faust/fwcheck_vscode@0.2.0) 和 [`fwcheck_consumer@0.2.0`](https://mooncakes.io/docs/Dieci-Faust/fwcheck_consumer@0.2.0)，分别演示策略回归对照、编辑器定位和 SARIF 输出。[VS Code 扩展 0.13.0](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.13.0) 支持在受信任的 Windows 本机窗口直接比较范围，另需[指定的运行器和 Wasm](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/v0.13.0/vscode-extension/README.md#直接比较范围)。查看已有报告无需安装 CLI。旧版 [`v0.12.0`](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.12.0) 可以查看和筛选 M19 报告。带固定连接状态的代表包需用生成报告的同版 CLI [回放](m19.md#回放差异)。

**第十五轮本地试验。** 当时的开发版扩展可直接选择已保存的两份规则，另有只读 MCP 标准输入输出原型。两者都在受信任的 Windows 本机用固定摘要的 Wasm CLI 比较范围。与[工作台](../web/README.md#比较自己的规则)共用 8443 端口案例，核对收回、未知和两侧停行。网页另按所选上线要求审核。MCP 返回摘要，导入扩展仍需完整 CLI 报告。未随 v0.12.0 发布，未验证第三方客户端或外部采用。

**P23 开发试验。** [Playgrounds 迁移审核](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/4ba172b5741f13449956902fb6688811342d4189/bridges/migration) 用 [5467c55 的公开范围子包](m12.md#独立调用)自比获取 iptables INPUT 各段的已判动作，再与 [d1db814 的 nftables 单链切点](https://github.com/Dieci-Faust/Moon-Nftcheck/blob/d1db8146421a8c51d69653f9a03a4aea8e5b61dc/docs/m46.md)求交。固定 IPv4 TCP 两端地址和源端口，只比较目的端口 0–65535。旧侧缺少命中位置，未判的端口保留未知。此试验绑定两份开发源码，属于团队复用，未随稳定包发布，无法证明第三方采用或实际连通性。

第十三轮另用主仓开发源码复核 P23。Playgrounds 的 `--fw-candidate ../Moon-Fwcheck` 模式用 [MoonBit 原生查询](m12.md#独立调用)构造旧侧端口范围，默认命令继续使用固定的 JSON 调用。新旧入口在 Wasm 和 JS 上各有 20 份报告和 22 次拒绝，逐例标准输出及退出码一致。nftables 侧仍使用原批量输入。

第十四轮用[本地归档](README.md#需要-moonbit-工具链)及其 SHA-256 复验同一组 P23 输入。消费端只取五个包所需的 59 份文件，仍需固定的 Moon-Nftcheck 提交。此模式绑定当前清单，升号后须重新核对版本和清单摘要。

**第十四轮迁移前检查。** 在隔离工作区让五个已发布下游改用本地候选库。Wasm 发布构建均通过，原样测试 265/267 通过。配套仓固定源码的对应结果为 343/345。两组均在 `fwcheck_policy` 与 `fwcheck_consumer` 断言库版本为 0.3.0 时失败。仅在临时副本同步这两项期望后通过。正式迁移须一起更新依赖和版本断言，在无工作区覆盖的空项目复查实际安装来源。当时未改下游依赖。

**R15.5 发行前演练。** 主仓 0.5.0，三个 Playgrounds 包和 Moon-Nftcheck 各 0.2.0，Moon-Netpol 0.3.0。五包源码同步升级主包依赖，修正两处版本断言。仅在隔离索引中用本地 ZIP 联调，五包在 Wasm 和 JS 各通过 345 项。P23 单独复验旧包与候选，nftables 侧仍取固定提交。扩展 0.13.0 及只读 MCP 的直接比较固定 Windows 运行器和本地 Wasm，未随主包发布。

### Moon-Nftcheck

[Moon-Nftcheck](https://github.com/Dieci-Faust/Moon-Nftcheck) 的 [`moon_nftcheck@0.2.0`](https://mooncakes.io/docs/Dieci-Faust/moon_nftcheck@0.2.0) 支持目的端口区间、集合和单链切点，自行解析 nftables 规则，按优先级追踪 IPv4 TCP 包经过的多条 `input` 基础链。同优先级的链顺序可能影响结果。[联合回放](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/v0.12.0/bridges/nftcheck) 对照同一组查询在 nftables 和 iptables `INPUT` 中的路径和裁决。某条 nftables 基础链放行后，后续链仍可能丢弃该包。

### Moon-Netpol

[Moon-Netpol](https://github.com/Dieci-Faust/Moon-Netpol) 按 Kubernetes `NetworkPolicy` 分别判断源 Pod 出站和目的 Pod 入站是否允许 TCP 连接。[`moon_netpol@0.3.0`](https://mooncakes.io/docs/Dieci-Faust/moon_netpol@0.3.0) 支持跨命名空间分析、比较两份策略快照和定位指定连接。[联合示例](https://github.com/Dieci-Faust/Moon-Netpol/tree/main/examples/playgrounds) 固定使用 `moon_netpol@0.1.0` 和 `fwcheck_vscode@0.1.0`，并列展示策略裁决与主机 `INPUT` 路径。两者的观察点不同，静态对照不能代替集群或 CNI 实测。

### 配套版本实装

在五个无工作区覆盖的独立模块中分别添加上面的精确版本。核对 `moon tree --json` 的来源、主包依赖和注册表 ZIP 摘要，逐文件比对后运行 Wasm、JS。三个 [Playgrounds 示例](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/v0.13.0/docs/mooncakes.md)复现策略回归、SARIF 停行和默认丢弃。[Netpol](https://github.com/Dieci-Faust/Moon-Netpol/tree/42ad863727ae06871f72afa28a00ce4d348b6429)复验单空间、跨空间和双版比较。[Nftcheck](https://github.com/Dieci-Faust/Moon-Nftcheck/tree/30e387c1b5d58d29f70d38e0fdfe591e88954017)复验端口切点、区间和集合。P23 仍固定历史输入和 nftables 版本。

### 离线流量联动

[Playgrounds 的离线回放示例](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/v0.12.0/bridges/mooncap)用 [mooncap](https://github.com/usagi-star/mooncap) 从合成或经授权脱敏的 PCAP / PCAPNG 中提取五元组，在主仓外生成[有序查询](m8a.md#准备自己的输入)。按地址族分组，保留记录序号与重复包，分批满足 [CLI 和工作台上限](m8a.md#退出码与资源限制)。另行给定观察点、入口链和已知接口，记录无法解码或缺少必要字段的包。五元组不能确定路由和连接状态，不推断 `NEW`。

四包基线用合成记录还原[现有四包样例](../examples/compare/packets.json)，对照分类、顺序和停止位置。仅将脱敏后的查询交给固定版本的 `compare`，避免将原始抓包、载荷、真实地址或凭据纳入仓库和报告。

## 什么才算独立验证

| 要核对的结论 | 对照方法 | 证据边界 |
|---|---|---|
| M8b 具体包预期 | 先手写[最小用例与四包预期](history/roadmap.md#第一轮验收)，固定预期、裁决和停止原因。用 `trace` 回放反例 | [`check_m8a.py`](../scripts/check_m8a.py) 比较两版追踪，无法单独验证范围是否完整 |
| M8b 有限范围 | 先用独立数据模型逐点枚举[16 个组合](history/roadmap.md#范围验证的判定规则)，预期由声明的要求直接计算。再对照 MoonBit 的分区、覆盖和反例 | [`crosscheck.py`](../scripts/crosscheck.py) 的模型只覆盖其生成子集。跨后端一致也不能排除共享实现的错误 |
| 外部规则工具 | 在受控测试环境核对 [`nft --check`](https://netfilter.org/projects/nftables/manpage.html)、[`iptables-restore --test`](https://man7.org/linux/man-pages/man8/iptables-restore.8.html) 的接受情况，另用 [`iptables-translate`](https://manpages.debian.org/stable/iptables/iptables-translate.8.en.html) 观察翻译结果 | 区分输入错误、工具或权限不可用、未支持的条件与真实裁决。通过检查或成功翻译都不能证明逐包等价 |
| [M9 三例试验](m9.md#内核试验先选三例)（拟议） | 另获授权后，在隔离环境固定内核、后端、模块和路由。逐例核对首包、改写结果、实际入口和裁决依据 | 两条链都可能默认 DROP。最终裁决相同无法证明路径正确，连接超时也不能认定 DROP |
| [M10 独立评测](history/roadmap.md#集成与独立验证) | 排除已见配置家族，对留出样本在获授权的隔离环境做跨环境对照 | 报告总数和可比数，保留失败、未知和超时，分开报告确定率与已确定结果的正确率 |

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

[`check_source.py`](../scripts/check_source.py) 和 [`check_package.py`](../scripts/check_package.py) 分别验证本地源码和注册表安装后的 README 调用示例。默认检查一个 Wasm SARIF 样例。0.5.0 加 `--range` 检查注册表版本、两端 SARIF 以及 SSH 来源区间。发布时还要复测上述下游入口和本次新增能力。见[发布与验收](release.md)。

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
