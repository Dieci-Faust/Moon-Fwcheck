# Moon-Fwcheck

[![三平台 CI](https://img.shields.io/github/actions/workflow/status/Dieci-Faust/Moon-Fwcheck/stable_check.yml?branch=main&label=CI%20%C2%B7%203%20OS)](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain) [![Mooncakes 0.3.0](https://img.shields.io/badge/Mooncakes-0.3.0-5765e3)](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0) [![行覆盖率 ≥95%](https://img.shields.io/badge/coverage-%E2%89%A595%25-brightgreen)](scripts/check_coverage.py)

[English](README.en.md) · [评委验收](#评委-3-分钟验收捷径) · [范围演示](https://dieci-faust.github.io/Moon-Fwcheck/#range) · [手册](docs/usage.md) · [复现](docs/README.md)

Moon-Fwcheck 用 **MoonBit** 离线检查 `iptables-save` 和 `ip6tables-save` 规则，定位冲突、追踪包的路径、比较两版策略。规则留在本地，程序不发包、不修改防火墙。

## 快速开始

在你的 MoonBit 模块目录安装 [Mooncakes 稳定版 0.3.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0)，再看[库调用示例](#库调用示例)。

```sh
moon add Dieci-Faust/moon_fwcheck@0.3.0
```

[下载稳定版网页与 CLI](docs/release.md)。范围比较和固定连接状态请用 [v0.4.0 预发布版 CLI](docs/pre040.md)。

## 评委 3 分钟验收捷径

**四个样本都没变，为什么 255 个来源失去了 SSH 放行？** 对照[旧规则第 8 行](examples/compare/after.v4#L8)和[新规则第 8 行](examples/range-demo/candidate.v4#L8)。允许的来源从 `192.0.2.0/24` 收窄到 `192.0.2.10/32`。四个样本中，唯一来自该网段的包恰好保留了放行。

[![四个样本都相同，检查整个网段后发现 255 个来源失去 SSH 放行。点击试用在线演示。](docs/images/range-ssh.png)](https://dieci-faust.github.io/Moon-Fwcheck/#range)

| 检查方式 | 同一组策略的结果 |
|---|---|
| [抽样比较](examples/range-demo/reports/sampled.json) | 4 个包的路径和裁决全部相同 |
| [范围比较](examples/range-demo/reports/ssh.json) | 仅 `.10` 保持放行。`.0–.9` 和 `.11–.255` 变为丢弃，共 10 + 245 = 255 个来源 |

[打开这组规则](https://dieci-faust.github.io/Moon-Fwcheck/#range)，点样本 `.10`，再点区间 `.11–.255` 查看代表包。切换「预算与未知」看另一例。[复跑对照](examples/range-demo/README.md#抽样范围和要求) · [用自己的规则试算（开发源码）](web/README.md#比较自己的规则)。结论限于给定规则和查询，不能推断实际连接数或服务可达性。

[打开浏览器看另一组规则的路径](https://dieci-faust.github.io/Moon-Fwcheck/#demo)。选第 4 包，点「首次不同」和「最终裁决」，两侧均放行，命中行从 6 变到 8。换第 3 包看放行变为丢弃。

## 复现测试与交叉验证

下载 [v0.4.0 源码](https://github.com/Dieci-Faust/Moon-Fwcheck/archive/refs/tags/v0.4.0.zip)，在解压后的根目录用 Python 3.10+ 离线复算另一组[端口范围报告](examples/range-demo/README.md#独立检查三档证据)。

```sh
python -IB scripts/replay_m25.py
```

三档预算各检查 32 个组合，未知数从 26 降到 24，再降到 0。合计 **46 次已判、50 次未知**。检查器支持[受限小域](docs/m25.md)，不会在这一步构建 CLI。更多检查见[复现清单](docs/README.md)。

## 库调用示例

在调用方的 `moon.pkg` 中导入 `Dieci-Faust/moon_fwcheck`，将以下代码放入函数体。报告应包含 `TRACE001`，显示 TCP 443 在第 3 行放行。

```moonbit
let parsed = @moon_fwcheck.parse_iptables_v4(
  "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j ACCEPT\nCOMMIT\n",
)
let packet = @moon_fwcheck.Packet::new(
  @moon_fwcheck.IpAddr::parse("192.0.2.10").unwrap(),
  @moon_fwcheck.IpAddr::parse("198.51.100.20").unwrap(),
  @moon_fwcheck.Protocol::Tcp,
  49152,
  443,
).unwrap()
let trace = @moon_fwcheck.trace_packet(parsed.policy, packet, "filter", "INPUT")
let report = @moon_fwcheck.render_report(
  @moon_fwcheck.ReportFormat::Sarif,
  source_uri="fixtures/rules.v4",
  parse_diagnostics=parsed.diagnostics,
  diagnostics=@moon_fwcheck.analyze_policy(parsed.policy),
  traces=[trace],
)
```

[公开接口](docs/usage.md#公开接口) · [范围审核示例（仅开发源码）](docs/m12.md#独立调用) · [输入限制](docs/usage.md#输入约定与限制) · [退出码](docs/usage.md#如何读追踪结果)

## 开发里程碑（Roadmap）

- **覆盖更全**　[同样用 768 步](benchmarks/m164/selection.md#同机对照)，这组测试能确定是否放行的组合从 1,024 个增至 13,824 个，是原来的 **13.5 倍**。
- **跑得更快**　[Ubuntu 原生版实测](docs/m215.md#完整命令的性能)，比较千条到万条规则的耗时降幅中位数约 **37%**。[一个 HTML 文件](web/README.md)就能离线用。
- **测得够严**　Wasm 测试覆盖 [**95.88%** 的代码行](docs/VERIFICATION.md#总览表)，用[真实 Linux 内核](docs/m10-pilot.md)抽查结果，还[故意改错代码](docs/VERIFICATION.md#m116-复验)检验测试能否发现错误。
- **已有复用**　团队在 [3 个配套仓库的 **5 个包**](docs/ecosystem.md)中使用了 Moon-Fwcheck，仅主仓参赛。

[VS Code 扩展](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/main/vscode-extension) · [nftables 规则检查](https://github.com/Dieci-Faust/Moon-Nftcheck) · [Kubernetes 网络策略](https://github.com/Dieci-Faust/Moon-Netpol)

开发使用 AI 辅助。关键结果经过独立对照，详见[一月贡献与实测](docs/m216.md)。

[三平台 CI](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain) · [技术贡献](docs/CONTRIBUTIONS.md) · [路线图](ROADMAP.md) · [开发日志](docs/development-log.md) · [Apache-2.0](LICENSE)
