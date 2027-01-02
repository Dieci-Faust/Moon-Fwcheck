# Moon-Fwcheck

[![Three-platform CI](https://img.shields.io/github/actions/workflow/status/Dieci-Faust/Moon-Fwcheck/stable_check.yml?branch=main&label=CI%20%C2%B7%203%20OS)](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain) [![Mooncakes 0.3.0](https://img.shields.io/badge/Mooncakes-0.3.0-5765e3)](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0) [![Line coverage ≥95%](https://img.shields.io/badge/coverage-%E2%89%A595%25-brightgreen)](scripts/check_coverage.py)

[简体中文](README.md) · [Review](#three-minute-review) · [Range demo](https://dieci-faust.github.io/Moon-Fwcheck/#range) · [Guide](docs/usage.en.md) · [Reproduce](docs/README.md)

Moon-Fwcheck uses **MoonBit** to check `iptables-save` and `ip6tables-save` rules offline. Find conflicts, trace packets and compare policy revisions. Rules stay local. The tool sends no packets and leaves your firewall unchanged.

## Quick start

Install the [stable Mooncakes package 0.3.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0) in your MoonBit module, then try the [library example](#library-usage-example).

```sh
moon add Dieci-Faust/moon_fwcheck@0.3.0
```

[Download the stable workbench and CLI](docs/release.md). Use the [v0.4.0 prerelease CLI](docs/pre040.md) for range comparisons and fixed connection states.

## Three-minute review

**How can four unchanged samples miss 255 sources losing SSH access?** Compare [line 8 before](examples/compare/after.v4#L8) and [after](examples/range-demo/candidate.v4#L8). The allowed source range shrinks from `192.0.2.0/24` to `192.0.2.10/32`. The only sample from that subnet happens to keep access.

[![The four samples match, but 255 source addresses lose SSH access across the full range. Open the live demo.](docs/images/range-ssh.png)](https://dieci-faust.github.io/Moon-Fwcheck/#range)

| Check | Results for the same policies |
|---|---|
| [Sampled packets](examples/range-demo/reports/sampled.json) | All four packets keep the same paths and verdicts |
| [Full range](examples/range-demo/reports/ssh.json) | Only `.10` keeps access. The two ranges `.0–.9` and `.11–.255` change from accept to drop, totaling 10 + 245 = 255 sources |

[Open these rules](https://dieci-faust.github.io/Moon-Fwcheck/#range) in the Chinese workbench. Select sample `.10`, then range `.11–.255` to trace a representative packet. Try 「预算与未知」 for a budget example. [Reproduce](examples/range-demo/README.md#抽样范围和要求) · [Try your own rules (development source)](web/README.md#比较自己的规则). The result applies to this query and these policies. It does not establish connection counts or service reachability.

[Explore another example in the browser](https://dieci-faust.github.io/Moon-Fwcheck/#demo). Select packet 4 and follow 「首次不同」 and 「最终裁决」. Both sides accept it, at lines 6 and 8 respectively. Packet 3 changes from accept to drop.

## Reproducing tests and cross-validation

Download the [v0.4.0 source](https://github.com/Dieci-Faust/Moon-Fwcheck/archive/refs/tags/v0.4.0.zip). From the extracted root, use Python 3.10+ to check a separate set of [port range reports](examples/range-demo/README.md#独立检查三档证据) offline.

```sh
python -IB scripts/replay_m25.py
```

Each budget covers 32 combinations, leaving 26, 24 and 0 unknowns respectively. Expect **46 decided and 50 unknown** in total. The [standalone checker](docs/m25.md) supports a restricted subset. This step needs no CLI build. See the [reproduction guide](docs/README.md) for more checks.

## Library usage example

Import `Dieci-Faust/moon_fwcheck` in the consumer's `moon.pkg` and put this code inside a function. The report should contain `TRACE001` showing TCP 443 accepted on line 3.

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

[Public API](docs/usage.en.md#public-api) · [Range reviewer (development source)](examples/range-review/main.mbt) · [Input limits](docs/usage.en.md#input-conventions-and-limits) · [Exit codes](docs/usage.en.md#how-to-read-trace-results)

## Development milestones (Roadmap)

- **Wider coverage.** In [one test](benchmarks/m164/selection.md#同机对照), the checker resolved **13.5 times as many** combinations in the same 768 steps (13,824 vs. 1,024).
- **Faster checks.** [Native Ubuntu tests with 1,000 to 10,000 rules](docs/m215.md#完整命令的性能) showed a median time reduction of **37%**. The workbench runs offline from [one HTML file](web/README.md).
- **Thorough testing.** Wasm tests covered [**95.88%** of code lines](docs/VERIFICATION.md#总览表). We also checked sample results against [the Linux kernel](docs/m10-pilot.md) and [introduced bugs](docs/VERIFICATION.md#m116-复验) to see if the tests caught them.
- **Already in use.** Our team uses Moon-Fwcheck in [**5 packages across 3 companion repositories**](docs/ecosystem.md). Only the core repository enters the contest.

[VS Code extension](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/main/vscode-extension) · [nftables rule checker](https://github.com/Dieci-Faust/Moon-Nftcheck) · [Kubernetes network policies](https://github.com/Dieci-Faust/Moon-Netpol)

Development uses AI assistance. See the [January results](docs/m216.md) for independent checks.

[CI](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain) · [Technical contributions](docs/CONTRIBUTIONS.md) · [Roadmap](ROADMAP.md) · [Development log](docs/development-log.md) · [Apache-2.0](LICENSE)
