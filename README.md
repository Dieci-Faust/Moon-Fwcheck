# Moon-Fwcheck

[English](README.en.md) · [评委验收](#评委-3-分钟验收捷径) · [演示](https://dieci-faust.github.io/Moon-Fwcheck/#demo) · [手册](docs/usage.md) · [复现](docs/README.md)

Moon-Fwcheck 用 **MoonBit** 离线检查 `iptables-save` 和 `ip6tables-save` 规则，定位冲突、追踪包的路径、比较两版策略。规则留在本地，程序不发包、不修改防火墙。

## 快速开始

在你的 MoonBit 模块目录安装 [Mooncakes 稳定版 0.3.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0)，再看[库调用示例](#库调用示例)。

```sh
moon add Dieci-Faust/moon_fwcheck@0.3.0
```

[下载稳定版网页与 CLI](docs/release.md)。范围比较和固定连接状态请用 [v0.4.0 预发布版 CLI](docs/pre040.md)。

## 评委 3 分钟验收捷径

**四个样本都没变，为什么 255 个来源失去了 SSH 放行？** 对照[旧规则第 8 行](examples/compare/after.v4#L8)和[新规则第 8 行](examples/range-demo/candidate.v4#L8)。允许的来源从 `192.0.2.0/24` 收窄到 `192.0.2.10/32`。四个样本中，唯一来自该网段的包恰好保留了放行。

| 检查方式 | 同一组策略的结果 |
|---|---|
| [抽样比较](examples/range-demo/reports/sampled.json) | 4 个包的路径和裁决全部相同 |
| [范围比较](examples/range-demo/reports/ssh.json) | 仅 `.10` 保持放行。`.0–.9` 和 `.11–.255` 变为丢弃，共 10 + 245 = 255 个来源 |

[复跑这组对照](examples/range-demo/README.md#抽样范围和要求) · [从开发源码构建范围演示](web/README.md#从源码构建)。结论限于给定规则和查询，不能推断实际连接数或服务可达性。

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

仅主仓参赛。[一月贡献与实测](docs/m216.md)包括独立证据复算、逐行解析和共享链优化。开发使用 AI 辅助，关键结果通过独立对照和[错误注入](docs/VERIFICATION.md#范围变化演示复验)复核。

[三平台 CI](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain) · [技术贡献](docs/CONTRIBUTIONS.md) · [路线图](ROADMAP.md) · [开发日志](docs/development-log.md) · [Apache-2.0](LICENSE)
