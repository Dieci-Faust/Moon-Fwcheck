# Moon-Fwcheck

[简体中文](README.md) · [Review](#three-minute-review) · [Demo](https://dieci-faust.github.io/Moon-Fwcheck/#demo) · [Guide](docs/usage.en.md) · [Reproduce](docs/README.md)

Moon-Fwcheck uses **MoonBit** to check `iptables-save` and `ip6tables-save` rules offline. Find conflicts, trace packets and compare policy revisions. Rules stay local. The tool sends no packets and leaves your firewall unchanged.

## Quick start

Install the [stable Mooncakes package 0.3.0](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck@0.3.0) in your MoonBit module, then try the [library example](#library-usage-example).

```sh
moon add Dieci-Faust/moon_fwcheck@0.3.0
```

[Download the stable workbench and CLI](docs/release.md). Use the [v0.4.0 prerelease CLI](docs/pre040.md) for range comparisons and fixed connection states.

## Three-minute review

**How can four unchanged samples miss 255 sources losing SSH access?** Compare [line 8 before](examples/compare/after.v4#L8) and [after](examples/range-demo/candidate.v4#L8). The allowed source range shrinks from `192.0.2.0/24` to `192.0.2.10/32`. The only sample from that subnet happens to keep access.

| Check | Results for the same policies |
|---|---|
| [Sampled packets](examples/range-demo/reports/sampled.json) | All four packets keep the same paths and verdicts |
| [Full range](examples/range-demo/reports/ssh.json) | Only `.10` keeps access. The two ranges `.0–.9` and `.11–.255` change from accept to drop, totaling 10 + 245 = 255 sources |

[Run the comparison](examples/range-demo/README.md#抽样范围和要求) · [Build the range demo from development source](web/README.md#从源码构建). The result applies to the given policies and query. It does not establish connection counts or actual service reachability.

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

Only the core repository enters the contest. [January contributions](docs/m216.md) include independent evidence checks, line-by-line parsing and shared-chain optimizations. Development uses AI assistance, independent comparisons and [fault injection](docs/VERIFICATION.md#范围变化演示复验).

[CI](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml?query=branch%3Amain) · [Technical contributions](docs/CONTRIBUTIONS.md) · [Roadmap](ROADMAP.md) · [Development log](docs/development-log.md) · [Apache-2.0](LICENSE)
