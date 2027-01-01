# Moon-Fwcheck

[![Three-platform checks](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml/badge.svg?branch=main)](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml)
[![v0.3.0](https://img.shields.io/badge/release-v0.3.0-286bba)](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0)
[![Mooncakes 0.3.0](https://img.shields.io/badge/Mooncakes-0.3.0-147d70)](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck)

**Language:** English · [简体中文](README.md)

Moon-Fwcheck uses **MoonBit** to check `iptables-save` and `ip6tables-save` rules offline. Find shadowed, redundant or conflicting rules, trace packets, compare paths and replay counterexamples to policy requirements. Rules stay local. The tool sends no packets and leaves your firewall unchanged.

> **Judges can jump straight to the [three-minute review](#three-minute-review) below the table.** All you need is a browser.
>
> **Moon-Fwcheck is the sole competition entry.** The table is an ecosystem overview only. The three downstream projects are outside the scope of the review.

## Latest progress

**The `main` branch is preparing `v0.3.9`.** To try [fixed connection states](docs/m19.md) and [evidence checks for one level of user-defined chains](docs/m25.md), build from source. The latest downloadable prerelease is still `v0.3.7`. The stable release and Mooncakes package remain at `0.3.0`.

[Round 9](docs/m216.md) covers six larger inputs and four short cases. Relative to round 8, median paired end-to-end time on the larger inputs fell by 13.99% on Native and 7.51% on Wasm on Windows, and by 8.37% and 9.63% on Ubuntu. Short runs remain sensitive to launch order.

[Round 8](docs/m215.md) tokenizes each `compare-range` input once after byte checks. Admission reuses source markers from the line-by-line parser. Compared with round 7, median paired end-to-end time on large inputs fell by 28.98% on Native and 19.27% on Wasm on Windows, and by 37.34% and 21.55% on Ubuntu. Short inputs showed no consistent speedup. See the [measurements and limits](docs/m215.md#完整命令的性能).

The [round 6 checkpoint](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/checkpoint-2027-01-01-r6) passed checks on three operating systems and deployed to Pages. The [standalone checker](docs/m25.md) verifies both global and local partitions using the original rules, query and report. In the [eight-packet example](ROADMAP.md#两种分区的八包对照), a budget of four cells and 20 steps leaves four packets unresolved globally. Local partitioning confirms that all four lost access.

[Round 7](ROADMAP.md#第七轮交付记录) extends the [checker](docs/m25.md) to one level of user-defined chains. In the [two-port example](ROADMAP.md#m253-专项手算与反例), step 7 leaves port 81 unresolved. Step 8 confirms newly allowed traffic. The [round 7 callback experiment](docs/m214.md) remains available separately.

The [round 7 Ubuntu check](docs/r7-linux.md) recorded 12 kernel decisions for Moon-Fwcheck M25.3 on isolated loopback interfaces and 176 for the separate Nftcheck project. Rounds 8 and 9 ran offline user-space tests on the dedicated machine.

## Ecosystem (4 repositories · 6 Mooncakes packages)

The first row links to the **stable release `v0.3.0` and prerelease `v0.3.7`**. All five packages from the three downstream repositories depend directly on `Dieci-Faust/moon_fwcheck@0.3.0`. See [project boundaries](docs/ecosystem.md) (in Chinese).

| Role | Repository | Mooncakes packages / releases | What it does |
|---|---|---|---|
| **Core** | **Moon-Fwcheck** (this repository) | [`moon_fwcheck@0.3.0`](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck) · [Stable `v0.3.0`](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.0) · [Prerelease `v0.3.7`](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.7) | Dual-stack analysis with no third-party runtime dependencies, a Wasm CLI, an offline web workbench and comparisons with external tools. The `v0.3.7` CLI checks equivalence over packet ranges. |
| **IDE and community packages** | [Moon-Fwcheck-Playgrounds](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds) | [`fwcheck_policy`](https://mooncakes.io/docs/Dieci-Faust/fwcheck_policy) · [`fwcheck_vscode`](https://mooncakes.io/docs/Dieci-Faust/fwcheck_vscode) · [`fwcheck_consumer`](https://mooncakes.io/docs/Dieci-Faust/fwcheck_consumer) · [`v0.12.0`](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/tag/v0.12.0) | The offline VS Code extension displays range counterexamples and filters M19 reports with a fixed connection state. Examples integrate `mooncap`, `ipset`, `jsonschema` and SARIF. |
| **nftables analysis** | [Moon-Nftcheck](https://github.com/Dieci-Faust/Moon-Nftcheck) | [`moon_nftcheck@0.1.0`](https://mooncakes.io/docs/Dieci-Faust/moon_nftcheck) | Traces IPv4 TCP packets through multiple `input` base chains in priority order, flags ambiguous ordering on ties and compares verdicts with iptables `INPUT`. |
| **Kubernetes policies** | [Moon-Netpol](https://github.com/Dieci-Faust/Moon-Netpol) | [`moon_netpol@0.2.0`](https://mooncakes.io/docs/Dieci-Faust/moon_netpol) | Checks `NetworkPolicy` egress at the source pod and ingress at the destination pod for TCP traffic, including across namespaces. The host `INPUT` comparison example pins `0.1.0`. |

## Three-minute review

[Open packet 4](https://dieci-faust.github.io/Moon-Fwcheck/#demo). On the right, click 「首次不同」 (first difference), then 「最终裁决」 (verdict). **Both versions accept the same SSH packet. It matches line 6 in the old policy and line 8 in the new one.**

Select packet 3 to see external SSH change from `ACCEPT` to `DROP`. For a separate offline range check, run `python -IB scripts/replay_m25.py` from the source root with Python 3.10+. The [three budgets](examples/range-demo/README.md#独立检查三档证据) cover 96 packet checks, with 46 decided and 50 unknown.

[![The web workbench replays packet 4, followed by an optional check in VS Code with Playgrounds v0.12.0. The paths split at line 6. The old rules accept it there and the new rules accept it on line 8.](docs/images/ssh-replay.gif)](https://dieci-faust.github.io/Moon-Fwcheck/#demo)

**Optional VS Code check**　The extension bundles `moon_fwcheck@0.3.0`. You can run this demo without installing MoonBit or downloading packages from Mooncakes. Extract the [Playgrounds v0.12.0 ZIP](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/releases/download/v0.12.0/Moon-Fwcheck-Playgrounds-0.12.0.zip) and [install the VSIX](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/0d9341fd2029d4b822ca149dc87d8d41e8e94869/docs/replay.md#在-vs-code-中复核). Click the shield → 「打开回放报告」 → `moon-fwcheck-replay/replay.json`. Expand packet 4 and click 「停止位置」 to see line 6 on the left and line 8 on the right.

**[Open the workbench](https://dieci-faust.github.io/Moon-Fwcheck/)** · [Quick start](#quick-start) · [Compare revisions](#compare-two-revisions-of-filter-policies) · [Verify policies](#verify-concrete-packets-and-bounded-ranges) · [Multi-table tracing](#trace-inbound-first-packet-destination-rewrites) · [Exit codes](#how-to-read-trace-results) · [CI example](#automation-and-ai-agents) · [Library usage](#library-usage-example) · [Reproduce tests](#reproducing-tests-and-cross-validation)

| Goal | Where to start |
|---|---|
| Check rules in your browser | The [online workbench](https://dieci-faust.github.io/Moon-Fwcheck/) follows tested builds of `main`. Click 「保存离线版」 to save a single HTML file |
| Check rules in VS Code | [Moon-Fwcheck-Playgrounds](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds) has a [VSIX installation guide and examples](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds#第一次用先装-vs-code-扩展) in Chinese. Search rules by IP and port, compare related lines, and trace packets from a JSON file in batches |
| Run the current CLI | [Run from source](#analyze-rules-from-the-command-line) for `analyze`, `trace`, `compare`, [`compare-range`](#compare-final-verdicts-over-a-range), `verify`, and `trace-path`. See the [workflow with a pinned CLI revision](examples/github-actions/firewall-check.yml) |
| Try prerelease `v0.3.7` | Download `main.wasm` and the matching source archive from the [GitHub prerelease](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.3.7). Try the [IPv6 SSH example](docs/m16-ipv6.md), [three built-in chains](docs/m18.md) and [compact reports](benchmarks/compact/README.md) |
| Reproduce release `v0.3.0` | Download [index.html](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.3.0/index.html) or [main.wasm](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.3.0/main.wasm) and follow the [artifact verification instructions](docs/release.md) |
| Call from MoonBit | `moon add Dieci-Faust/moon_fwcheck@0.3.0` · [Mooncakes docs](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck) · [Library example](#library-usage-example) |

> **Upgrading to v0.3.0**　The CLI adds [`trace-path`](#trace-inbound-first-packet-destination-rewrites). The workbench now shows diagnostics for each revision. The [lexer fix](docs/m8c-review.md#分词对照) can change a verdict on rules with unusual whitespace or quoted escapes. [Verify the artifacts](docs/release.md) against the release commit before replaying your policies.

**[Verification and audit overview](docs/VERIFICATION.md)** lists [test counts for all four backends and MoonBit coverage](docs/VERIFICATION.md#总览表). Linux CI runs [`scripts/check_coverage.py`](scripts/check_coverage.py) on every build and requires at least 95.0% coverage. The overview also covers mutation tests, the [real-kernel example baseline](docs/baseline.md), and the Native benchmark that measured a roughly 40× speedup on 5,000 `sport-mix` rules. See also the [architecture](docs/ARCHITECTURE.md), [technical contributions](docs/CONTRIBUTIONS.md), and [roadmap](ROADMAP.md#集成与独立验证).

## Why does Redis still work when line 7 says DROP?

Open the workbench and choose 「加载示例 → Redis 规则顺序错误」. [Line 6](examples/ai-order.v4#L6-L8) accepts 6379 together with 22 and 443, so the packet never reaches line 7. Replace line 6 with `-A INPUT -p tcp --dport 443 -j ACCEPT` and click 「开始追踪」.

| Before · line 6 accepts TCP 6379 | After · line 7 drops the same packet |
|---|---|
| [![Workbench marks shadowing, redundancy, and sensitive-port exposure](docs/images/workbench.png)](docs/images/workbench.png) | [![The same packet skips line 6 and is dropped at line 7](docs/images/workbench-fixed.png)](docs/images/workbench-fixed.png) |

The change also affects SSH. Keep destination `198.51.100.20`, source port `42000`, and entry `filter/INPUT` unchanged, and vary the source address and TCP destination port as shown to reproduce these four results.

| Tested traffic | Before | After |
|---|---|---|
| `203.0.113.9` → Redis 6379 | Accepted at line 6 | Dropped at line 7 |
| `203.0.113.9` → HTTPS 443 | Accepted at line 6 | Accepted at line 6 |
| `203.0.113.9` → SSH 22 | Accepted at line 6 | Default-dropped at line 3 |
| `192.0.2.10` → SSH 22 | Accepted at line 6 | Accepted at line 8 |

If external Redis and SSH must be dropped while HTTPS and management-network SSH must be accepted, the original policy violates two requirements and the revised policy satisfies all four. Use [`compare`](#compare-two-revisions-of-filter-policies) to see what changed between the revisions, and [`verify`](#verify-concrete-packets-and-bounded-ranges) to check each revision against the requirements.

A single packet trace follows the selected table. Static analysis and parse diagnostics cover the entire file. With a missing interface, unknown connection state, or unmodeled condition, the page may report 「未裁决」 (undecided). Whether a service is actually reachable also depends on routing, address rewriting, listeners, and other factors.

## Quick start

### See why a rule has no effect in the browser

The [online workbench](https://dieci-faust.github.io/Moon-Fwcheck/) follows the tested `main`. To reproduce an analysis with a colleague, share the same HTML, rules file, and trace parameters. 「保存离线版」 contains only the program and built-in samples; use the download button next to the file name to save edited rules separately.

To build from source, install MoonBit and Python 3.10+, then run the following from the repository root. On Windows, replace `python3` with `py -3`.

```sh
python3 scripts/build_web.py
```

Open `_build/web/index.html` and click the first `FW001`. The editor jumps to the line that looks like it should block SSH. Then click the play button below to see which step already accepted the packet. The whole workbench is a single file and works offline. If retrying the same input fails, both the page and exports keep the last complete result; see [failure recovery](web/README.md#分析或追踪失败时). More samples, static deployment, and validation steps are in the [workbench notes](web/README.md).

### Analyze rules from the command line

Install the [MoonBit toolchain](https://www.moonbitlang.com/download/) and run these commands from the repository root. The default Wasm target uses the bundled `moonrun` and requires no Python, C compiler, or administrator privileges. The examples were tested with `moon 0.1.20261218` and `moonc v1.0.0-rc3`. The toolchain must include `core/argparse` and `core/async/fs`.

```sh
moon version --all
moon test
moon run cmd/main -- --help
moon run cmd/main -- analyze examples/ai-order.v4
moon run cmd/main -- trace examples/ai-order.v4 --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 6379
```

Line 6 accepts both 22 and 6379 first, triggering `FW007`. The `DROP` on line 7 is shadowed (`FW001`), and the accept on line 8 is redundant (`FW002`). The trace returns `ACCEPT` at line 6. The example deliberately puts the rules in the wrong order.

To reproduce `v0.3.0`, put the verified `main.wasm` in the root of the [tagged source tree](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.3.0) and replace `moon run cmd/main --` with `moonrun main.wasm --` in the examples above.

### Compare two revisions of filter policies

`v0.2.0` adds `compare`. The three files are the [original policy](examples/ai-order.v4), the [revised policy](examples/compare/after.v4), and the [ordered test packets](examples/compare/packets.json).

```sh
moon run cmd/main -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json
```

JSON is the default output. Start with `summary`, which should show 2 verdict changes, 1 path change, 1 same, and 0 undecided. Then inspect `packets[3].firstDifference` and `packets[3].right.stopSpan` to distinguish the first difference from the final verdict. With `--format sarif`, the two `run` entries are ordered left then right and related to the same packet through `properties.packetIndex`.

Each query specifies `src`, `dst`, and `proto`; TCP and UDP also require `sport` and `dport`. Optional fields are `chain`, `inIface`, `outIface`, and `maxSteps`. Both sides share `--family` and default to their first `filter` table. Use `--left-table-index` and `--right-table-index` to select a zero-based table index independently in each file. Duplicate tables remain undecided.

**Identical paths can coexist with parse errors.** A `same` result only covers that packet's path and verdict in the two selected `filter` tables. The current workbench shows parse errors and static findings for each file. Click a notice to jump to the first item in that category. A parse error in another table still produces a CLI report and exit code `2`.

<details>
<summary>Example · All four paths match, but the left file has a parse error on line 3</summary>

[![The comparison shows four matching paths and highlights PARSE006 on line 3 of the left raw table](docs/images/compare-diagnostics.png)](docs/images/compare-diagnostics.png)

Try the [seven-line example](web/README.md#验收双版诊断). Change `BAD` to `443` on line 3 of the left file and rerun the comparison to clear the parse error.

</details>

| Comparison limits | CLI | Workbench |
|---|---:|---:|
| Policy per side | 4 MiB, 20,000 lines | 256 KiB, 2,000 lines |
| Query array | 1 MiB, 1–256 packets | 256 KiB, 1–64 packets |
| Total steps across both sides | 50,000 | 30,000 |
| Output | 16 MiB including the final newline | 12 MiB including the worker response envelope |

The query array accepts one leading UTF-8 BOM. The CLI reads at most one of the three inputs from `-`. A verdict change alone does not trigger a nonzero exit code. See [classification and reports](docs/m8a.md) and [workbench limits](web/README.md#数据范围和限制).

### Compare final verdicts over a range

Use `compare-range` to check whether the two policies give different final verdicts for any packet in [one range](examples/compare/range.json). Both policies use the same entry in a single `filter` table for TCP or UDP, including calls to user-defined chains without cycles. Set [`chain`](docs/m18.md) in the query JSON to `INPUT` (default), `OUTPUT` or `FORWARD`. IPv4 is the default. Use [`--family ipv6`](docs/m16-ipv6.md) for an IPv6 range and two IPv6 policies. Pass the same `--family` to both `trace` calls when replaying a difference.

The examples below run from source. For prerelease `v0.3.7`, put the verified `main.wasm` in the matching source root and replace `moon run cmd/main --` with `moonrun main.wasm --`. The `v0.3.0` release predates this command.

```sh
moon run cmd/main -- compare-range examples/ai-order.v4 examples/compare/after.v4 examples/compare/range.json
```

This example covers `203.0.113.0/24` on source port 42000 to `198.51.100.20` on destination ports 22–443. Expect exit **4**. With `firstDifference` equal to `0`, inspect `cells[0]` to see SSH accepted at line 6 on the left and dropped by the default policy at line 3 on the right. Use the original file on both sides to get exit **0**.

**How can four unchanged samples miss an SSH rule change?** In a separate example, the only [sampled address](examples/range-demo/reports/sampled.json) in `192.0.2.0/24` keeps access. The [full range report](examples/range-demo/reports/ssh.json) shows that the other 255 sources lose it. The [walkthrough](examples/range-demo/README.md) also shows how two budgets can reveal the same first difference while only one uncovers changes in both directions.

**Check the three port reports offline.** From the source root, run `python -IB scripts/replay_m25.py` with Python 3.10+. The [standalone checker](scripts/check_m25.py) reads both original policies, the query and the raw report. Across three budgets it checks the same 32 combinations three times, confirming 46 decisions and preserving 50 unknowns. The four-file command defaults to the global grid. Supply `--partition local` for a local comparison. Reports omit the partition setting. See [M25.2](docs/m25.md) for the eight-packet example, single-report commands and restricted IPv4 TCP INPUT grammar.

The [IPv6 SSH example](docs/m16-ipv6.md#回放-ipv6-ssh-变化) restricts SSH to `2001:db8::/64`. Run this to check two adjacent `/64` networks. Expect exit **4**. In `cells[3]`, the TCP packet from `2001:db8:0:1::` to port 22 changes from ACCEPT at line 6 to the default DROP at line 3. HTTPS stays allowed on both networks.

```sh
moon run cmd/main -- compare-range examples/dual-stack.v6 examples/compare/ssh-limited.v6 examples/compare/ssh-ipv6.json --family ipv6
```

**Fixed connection state (source build only).** Set `"ctstate": "RELATED"` in the query to use the same state for both policies. In the [UFW example](docs/m19.md), both policies drop `NEW` and accept `ESTABLISHED`. Only `RELATED` changes from accept to drop. Omitting a required state gives `UNKNOWN`. Pass `--ctstate RELATED` to both `trace` commands when replaying the difference.

```sh
moon run cmd/main -- compare-range examples/compare/ufw-before.v4 examples/compare/ufw-after.v4 examples/compare/ufw-related.json
```

**Choosing a partition.** The default is `--partition global`. If many addresses each match a few ports and 256 cells leave part of the range unresolved, try adding `--partition local`. It restricts port boundaries to relevant address bands. In [one benchmark](benchmarks/m164/selection.md), the two modes decided 1,024 and 13,824 packets respectively in 768 steps. Local reports can grow larger. If the report exceeds 16 MiB, the command exits with code 2. Narrow the range or retry with the global grid. Cell indices can change, so replay the witness from `cells[firstDifference]` in the same report.

**Long traces.** When many cells visit the same rules, try [`--format compact-json`](benchmarks/compact/README.md). It preserves the selected partition, every step and all unresolved regions. One four-axis example shrank from 16 MiB to about 2.90 MiB. Short traces can grow. Each format has its own 16 MiB check including the final newline. For readers that require inline steps, use the default JSON or expand the compact report first.

**Fixed connection state.** Playgrounds `v0.12.0` can display and filter both inline and compact reports containing `ctstate`. The extension cannot recompute a trace for a packet with a fixed state. Use the same CLI build that generated the report and pass `model.ctstate` unchanged to `--ctstate` to [replay both traces](docs/m19.md#回放差异). Generating these reports requires the current source. Prerelease `v0.3.7` predates this feature.

The [DNS example](docs/m16.md) checks the same policies for [UDP](examples/compare/dns-udp.json) and [TCP](examples/compare/dns-tcp.json). With `"proto": "udp"`, two sources, `192.0.2.2` and `192.0.2.3`, gain access to destination port 53 in the model. Changing only the protocol to `"tcp"` gives equivalent results over this range. Pass `model.proto` as `--proto` to both `trace` runs when replaying a difference.

In the [user-defined chain example](docs/m14.md), changing the SSH source address on line 5 blocks `192.0.2.1` and admits `192.0.2.2`. Each completed cell shows both paths in `steps` and the deciding chain and location in `stopChain` and `stopSpan`. A cycle anywhere in either policy leaves the entire range unknown with a diagnostic.

The [forwarding example](examples/compare/forward.json) sets `"chain": "FORWARD"`, `"inIface": "lan0"` and `"outIface": "wan0"`. The new policy changes the UDP 53 output interface condition to `wan1`. The command exits **4**. In `cells[1]`, the old policy accepts on line 7 and the new policy drops by default on line 4. [Replay both traces](docs/m18.md#回放转发差异) with `model.chain` and both interface names.

```sh
moon run cmd/main -- compare-range examples/compare/forward-before.v6 examples/compare/forward-after.v6 examples/compare/forward.json --family ipv6
```

If the selected entry or a chain it calls uses `-i`, set `"inIface": "eth1"` in the query to use the same inbound interface on both sides. Omitting it leaves the range unknown. In the [interface example](docs/m15.md), changing `-i eth0` to `-i eth+` newly permits TCP port 22 on `eth1`. The verdict on `eth0` stays the same. Pass `--in-iface=eth1` to both `trace` runs to replay the difference.

Rules can use `!` to exclude a source or destination subnet, a single port, a range or a list of ports. In the [exclusion example](docs/m15.md#m152-地址与端口排除), combining `! -s 192.0.2.2/31` with `! --dports 21,23` blocks TCP port 22 for two sources and newly permits port 24 for six others. Negated protocols or interfaces still leave the whole range unknown.

Equivalence requires full coverage and matching final actions in every region. If no difference is proven and unsupported rules or budget limits leave gaps, the command exits **3**. To [replay the difference](docs/m12.md#回放报告中的差异包), keep the original files in left/right order and pass `budget.maxSteps` as `--max-steps` to both `trace` runs. For exit **2**, check stderr and only use a complete diagnostics object from stdout. See the [range request and report format](docs/m12.md#m123-命令行与-json) and [syntax limits](docs/m11.md#名称与分词).

**Save the witness packet and the original limits.** Raising only `maxSteps` can let earlier regions consume more of the shared budget, leaving a later difference `UNKNOWN`. Review `maxTotalSteps` as well. See the [two-port example and region checks](docs/m16-evidence.md). For rules used with other tools, write `-m multiport --dports 22,443` explicitly. Some tools reject the shorthand without the module.

### Verify concrete packets and bounded ranges

`verify` in `v0.3.0` is available only from the CLI. First check [four concrete packets](examples/verify/requirements.json), then [three requirements over two CIDR ranges](examples/verify/ranges.json).

```sh
moon run cmd/main -- verify examples/compare/after.v4 examples/verify/requirements.json
moon run cmd/main -- verify examples/compare/after.v4 examples/verify/ranges.json --mode ranges
```

The first command should report `summary.satisfied = 4`. Switch the policy to `examples/ai-order.v4` and packets 1 and 3 are unexpectedly accepted at line 6; the exit code is `4`. Inspect the first counterexample in `checks[0].trace`. Each query sets `expect` to `ACCEPT`, `DROP`, `REJECT`, or `NO_ACCEPT`. The last allows either DROP or explicit REJECT; undecided results still require review.

The second command should report `summary.proven = 3`. Range mode accepts CIDRs and closed port intervals; the example's three requirements cover 16 combinations. A definite counterexample gives `VIOLATED` first; no counterexample but unknown regions gives `UNKNOWN`. Only a definite satisfying verdict across the entire declared range returns `PROVEN`. Passing concrete packets proves only those packets.

Both modes check one selected `filter` table. Check the optional `checks[i].assumptions` in the report to make sure default policies and interface assumptions match the real environment. Each mode shares a 50,000-step budget across the batch. Exceeding it in packet mode rejects the batch with exit code `2`. Range mode records regions it could not cover. The current source uses [conditions on calls to user chains](docs/m8b.md#用户链切分的边界) to avoid unnecessary partitions. Verify critical requirements separately. See [input limits, exit codes, partitioning, and counterexample replay](docs/m8b.md).

### Trace inbound first-packet destination rewrites

The `v0.3.0` CLI provides `trace-path`. It traces one inbound IPv4 TCP or UDP packet. To reach filtering, set `firstPacketOfNewConnection` to `true` and supply the `route` after destination rewriting. Omitting the first-packet declaration stops the trace at `missingFirstPacket`. Reaching the routing stage without a `route` stops it at `missingRoute`. Released `v0.2.0` artifacts and the workbench do not include this command.

```sh
moon run cmd/main -- trace-path examples/path/ingress.v4 examples/path/local.json
moon run cmd/main -- trace-path examples/path/ingress.v4 examples/path/forward.json
```

[Local SSH](examples/path/local.json) skips line 3, falls through to the default ACCEPT at the end of `nat/PREROUTING`, and is accepted at line 8 in INPUT, for 3 steps. [Forwarded query](examples/path/forward.json) rewrites `198.51.100.9:443` to `198.51.100.20:8080` at line 3, forwards it via `br-app` according to the supplied route, and accepts it at line 9 in FORWARD, for 2 steps.

Check top-level `ignoredTables` first. It lists tables outside the traced model with their file indices. Even when `verdict` is `ACCEPT`, those tables may change the real result. Then inspect `verdict`, `stop`, `nat.rewrite`, and `filter.packet`. Try changing the forwarded query's `route.dst` back to the original address: the report keeps the rewrite evidence, stops at `routeDestinationMismatch`, and exits 3. If execution reaches a rule with a missing separator such as `"tcp"--dport` or `!-s`, path tracing stops before that line and reports `missingSeparator` while keeping earlier steps visible. See [input, shared steps, and replay](docs/m8c.md).

### Reports, stdin, and build artifacts

```sh
moon run cmd/main -- analyze examples/dual-stack.v6 --family ipv6 --format json
moon run cmd/main -- analyze examples/ai-order.v4 --format sarif > report.sarif
echo "-A INPUT -p tcp --dport 443 -j ACCEPT" | moon run cmd/main -- analyze -
moon build cmd/main --target wasm --release
moonrun _build/wasm/release/build/cmd/main/main.wasm -- analyze examples/ufw.v4
moon run cmd/main --target native -- analyze examples/dual-stack.v4
```

The first `--` after `moonrun` passes the remaining arguments to the program. Wasm examples use MoonBit's file and stdio runtime. Native requires a local C toolchain; on Windows it requires an MSVC environment. Redirecting machine-readable reports requires a terminal that preserves UTF-8, such as PowerShell 7.4+ or Bash.

| Argument | Usage |
|---|---|
| `analyze FILE` | Analyze all tables in the file. `-` reads stdin. Accepts UTF-8 and an optional BOM. |
| `trace FILE` | Emit static diagnostics plus one trace. Requires `--src IP --dst IP --proto PROTO`. |
| `trace-path FILE QUERY` | Available since `v0.3.0`. Reads a [path query](examples/path/forward.json) and outputs JSON only. At most one of the two inputs may be `-`. Both tables share the query's `maxSteps`; single-table options such as `--family` and `--fail-on` are not accepted. |
| `compare LEFT RIGHT PACKETS` | Use the same [ordered queries](examples/compare/packets.json) against both policies. Outputs diagnostics, traces, change classification, and the first difference position for both sides. |
| `compare-range LEFT RIGHT RANGE` | Run from source or prerelease `v0.3.7` with [one range object](examples/compare/range.json). JSON only. Each region includes both traces or a reason for the unknown result. |
| `verify FILE REQUIREMENTS` | Check one policy against a set of [expectations](examples/verify/requirements.json); outputs JSON only. Defaults to `--mode packets`; use `--mode ranges` for ranges. Use `--table-index` for the zero-based table index in the source file. |
| `--family` | Defaults to `ipv4`. IPv6 rules require an explicit `ipv6`; the extension is never inferred. |
| `--format` | `analyze` and `trace` default to `text` and also accept `json` or `sarif`. `compare` and `compare-range` default to `json`. `compare` also accepts `sarif` and `compare-range` accepts `compact-json`. Reports go to stdout. Argument and I/O errors go to stderr. |
| `--sport`, `--dport` | TCP and UDP require both decimal ports, 0–65535. Other protocols omit ports. Protocols accept names or numbers, never wildcards. |
| `--table`, `--chain` | Tracing defaults to the `INPUT` chain of the `filter` table. |
| `--in-iface`, `--out-iface` | Optional concrete interface names. A matching rule that depends on an unknown interface may prevent a final decision. |
| `--ctstate` | Source build only. Pass one of `NEW`, `ESTABLISHED` or `RELATED` to `trace`. For `compare-range`, set `ctstate` in the [JSON query](docs/m19.md). |
| `--max-steps` | Default 10000; the CLI accepts 1–100000. Every rule check or chain-end arrival counts as one step. |
| `--fail-on` | Default `none`; can be `error`, `warning`, or `info`. Returns 1 at or above the selected severity. |

### How to read trace results

With `--format json`, inspect `traces[0].outcome` first. `kind` distinguishes rule verdicts, default policies, and undecided reasons, while `verdict` gives a definite verdict. To see where the packet stopped, read `stopChain` and `stopSpan` under `traces[0]`, then replay the visited rules along `steps`.

Line 12 of the [Docker dual-bridge sample](examples/docker-bridges.v4#L12) needs connection state. The following query specifies both interfaces and leaves the state unknown, so it returns `uncertainMatch` with no `verdict`. With the source build, append [`--ctstate ESTABLISHED`](docs/m19.md) to see the packet accepted on line 12.

```sh
moon run cmd/main -- trace examples/docker-bridges.v4 --chain FORWARD --in-iface eth0 --out-iface br-app --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 8080 --format json
```

Exit codes are evaluated from top to bottom. When using `trace` to check a “must accept” requirement, also verify that `verdict` is `ACCEPT`.

| Exit code | Trigger |
|---|---|
| `2` | Argument, I/O, size limit or parse error. Check the report for policy parse diagnostics when available |
| `4` | `verify` finds a definite violation or `compare-range` proves at least one difference in final actions |
| `3` | An undecided trace, range verification with unknown regions, or `UNKNOWN` from `compare-range` |
| `1` | Static findings reach the `--fail-on` threshold |
| `0` | Otherwise. `compare-range` reports `EQUIVALENT`. All `verify` requirements are satisfied. A definite `trace` or `trace-path` verdict may be `ACCEPT`, `DROP`, or `REJECT` |

### Automation and AI agents

The [GitHub Actions example](examples/github-actions/firewall-check.yml) checks a policy change using the four packets above. Copy the file to `.github/workflows/firewall-check.yml` and keep the [installer](examples/github-actions/setup-moonbit.sh) and example inputs at their original paths. Once the workflow is on the default branch, run it manually from a trusted revision. It pins the [CLI source commit](https://github.com/Dieci-Faust/Moon-Fwcheck/commit/9731a8636c3e66c76e550934977cbfff4c2704dd) and checks SHA-256 digests for the SDK, core library and Wasm binary. The installer and example inputs come from the selected branch or tag.

| Check | Expected exit | What to look for in `firewall-reports` |
|---|---:|---|
| `analyze` the original policy with a `warning` threshold | `1` | `firewall.sarif` locates `FW007` on line 6 and `FW001` on line 7 |
| `compare` the two revisions | `0` | `compare.json` reports `summary.verdictChanged` of 2 |
| `verify` the original policy | `4` | Requirements 1 and 3 fail in `verify-before.json` |
| `verify` the revised policy | `0` | `verify.json` reports `summary.satisfied` of 4 |

The artifact includes the CLI revision in `fwcheck-commit.txt`, the input revision, toolchain and file digests in `provenance.txt`, and actual exit codes in `exits.tsv`. The workflow attempts to upload available reports even if a step fails. The original policy deliberately triggers exits `1` and `4`. Removing the exit checks would stop the workflow before it tests the revision.

**Use the [separate gate](examples/github-actions/firewall-gate.yml) to check a candidate commit.** Copy it to `.github/workflows/firewall-gate.yml` on the reviewed default branch. Keep the installer, [runner](examples/github-actions/run_gate.py), [packet requirements](examples/verify/requirements.json), and [ranges](examples/verify/ranges.json) at their original paths. Run it from that branch with the full candidate SHA. Only `examples/compare/after.v4` comes from the candidate. The range check catches [an SSH regression](docs/m9.md#四个包都通过时还会漏掉什么) even when all four packet comparisons are identical. With `FAIL_ON: error`, an isolated `FW007` warning passes. Set `FAIL_ON` to `warning` in the reviewed workflow to block warnings too. The run belongs to the workflow commit. Check `candidateCommit` in `gate.json`. This manual check does not enforce PR protection.

Scripts and agents should read the report on stdout, errors on stderr, and the [exit code](#how-to-read-trace-results) separately. A `compare` exit of `0` can still mean verdicts changed. Use `verify` to fail a check on policy violations. Each invocation can read one input from stdin using `-`. See the [comparison report](docs/m8a.md), [verification report](docs/m8b.md), and [bridge protocol](web/README.md#桥接协议).

### Input conventions and limits

**Protocol names**　`v0.2.0` adds `igmp` (2), `ipencap` (4), `dccp` (33), `gre` (47), `esp` (50), `ah` (51), `ospf` (89), `vrrp` (112), `sctp` (132), and `udplite` (136). Names are case-insensitive and reports always use protocol numbers. Only TCP and UDP support port matching. For example, `-p sctp --dport 443` still reports `PARSE006`, and extension conditions such as `-p esp -m esp --espspi 250` may still leave a trace undecided.

**IPv6 addresses**　The last 32 bits may use dotted-decimal notation; `::ffff:192.0.2.1` and `::ffff:c000:201` denote the same IPv6 address.

**Tables and default policies**　A formal table needs `COMMIT`, and built-in chains used by rules must declare their default policy. A built-in chain created automatically for a bare fragment defaults to `ACCEPT`; do not mistake that assumption for the host's real policy. Jump arguments are separated by whitespace, as in `-j ACCEPT`. See the [audit report](docs/m5-audit.md) for incomplete tables, duplicate tables, missing policies, and unmodeled conditions.

**Tokenization in v0.3.0**　Fields within a line are separated by spaces or horizontal tabs. Vertical tabs and form feeds remain part of arguments. Inside double quotes, a backslash escapes the following non-newline character; for example, `"et\h0"` denotes `eth0`, and `"et\\h0"` denotes the name `et\h0` containing one backslash. This [tokenizer fix](docs/m8c-review.md#外审复测) applies to the library, CLI, and workbench. On [three reproducing inputs](docs/m8c-review.md#分词对照), `v0.2.0` reports ACCEPT while `v0.3.0` reports DROP.

The CLI accepts at most 4 MiB and 20,000 lines per policy and rejects empty input. Both the CLI and the workbench measure each physical line body in UTF-8 bytes, up to 10,238 bytes per line. The first line counts an optional BOM. Trailing LF or CRLF does not count. Isolated CR, NUL, and invalid UTF-8 are rejected. Columns start at 1. Both columns and lengths count Unicode code points. MoonBit uses `SourceSpan.col` and `SourceSpan.len`, which correspond to `column` and `length` in JSON. Table, chain, jump-target, interface, and unmodeled module/option names are limited to 128 code points and reject control characters and whitespace. Table, chain, and interface names in trace queries are validated too.

These checks prevent the same file from being split into different rules by different readers. Applications calling the root package parser directly must validate raw bytes themselves. External tools may support BOM and CRLF differently; prefer UTF-8 without BOM and LF line endings when exchanging files. See the [input-difference retest](docs/m8b-retest.md).

The CLI limits each text, JSON, or SARIF report to 16 MiB of UTF-8. If it exceeds the limit, reduce the input or narrow the query. SARIF also has a combined 16 MiB limit for repeated source URIs; use shorter relative paths or JSON if that limit is reached.

## Public API

| Task | Recommended entry points | What you get |
|---|---|---|
| Read a policy | `parse_iptables_v4`, `parse_iptables_v6` | Tables, chains, execution order, and parse diagnostics. Use [`parse_iptables_with_markers`](docs/m215.md#公开接口) for sparse markers or `lex_iptables` for all tokens |
| Audit a whole policy | `analyze_policy` | Intra-chain shadowing, redundancy, and conflicts (`FW001`–`FW003`), topology findings (`FW004`–`FW006`), sensitive-service exposure, and review items (`FW007`, `FW008`) |
| Component analysis | `analyze_rules`, `analyze_topology` | Rules-only or topology-only analysis. Per-table variants are `analyze_table_rules` and `analyze_table_topology` |
| Trace and export | `Packet::new`, `trace_packet`, `render_report` | Step-by-step paths, verdicts or stop reasons, and Text, JSON, and SARIF reports |
| Browser integration | `run(String) -> String` in the [bridge package](cmd/web/bridge.mbt) | JSON requests and responses; see the [bridge protocol](web/README.md#桥接协议) |

`v0.3.0` preserves the `v0.1.0` root import path and public interface. The CLI provides `compare`, `verify`, and `trace-path`. Library callers can keep using `trace_packet` for single-packet tracing. If you destructure every field of `Packet`, see the [compatibility notes](docs/m19.md#兼容性) before upgrading to the source build.

The [public interface list](pkg.generated.mbti) also includes IPv4/IPv6 addresses, CIDRs, ranges, port sets, protocols, match spaces, and prefix tries. The parser accepts complete policy tables, exports with leading counters, and bare `-A` / `-I` fragments; it supports `-g`, counter-only rules, and `multiport`.

<details>
<summary>Migration checks for early library callers moving to v0.1</summary>

- `MatchSpace.src_port` and `dst_port` use `PortSet`. Read interval copies with `.ranges()`, or test a port with `.contains_port(p)`. Use `MatchSpace::new` for a single interval and `MatchSpace::from_port_sets` for multiple intervals.
- Exhaustive matches on `PolicyAction` must add `Count` and `Goto(String)`, or use `target_chain()`, `terminates_current_chain()`, and `is_terminal_verdict()`.
- `Table.has_parse_errors` marks parse errors. `TraceOutcome` requires handling `IncompletePolicy(MissingCommit)` and `IncompletePolicy(ParseErrors)`.
- Use `is_builtin_chain_in_table` or `Chain::is_builtin_entry` to decide whether a chain is an entry point. `Table` and `Chain`'s `is_ipv6` also apply to empty chains. `Rule.state_clauses` retains state-match facts; the analyzer decides whether a rule belongs to established return traffic.

</details>

## Library usage example

In the caller's MoonBit module directory, run `moon add Dieci-Faust/moon_fwcheck@0.3.0` and import `Dieci-Faust/moon_fwcheck` in `moon.pkg`. The example below traces one packet with RFC 5737 addresses and writes the parse, analysis, and trace results into one report.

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

`trace_packet` records up to 10,000 steps by default; adjust it with `max_steps`. When a missing interface or an unmodeled extension is encountered, tracing stops at the first undecidable rule and preserves the preceding path. `source_uri` is the URI reference used to locate the rules file in reports.

Pass `parsed.diagnostics` to `render_report`. If the selected table lacks `COMMIT` or contains parse errors, tracing returns `IncompletePolicy`. Table-level analysis keeps local diagnostics, emits a whole-table `FW008` notice, and downgrades that table's `FW007` to `FW008`. `FW005` and `FW006` that depend on missing information keep their codes but drop to Info severity. An explicit jump to a built-in chain still reports `FW005/Error`. The per-chain entry point `analyze_chain_rules` cannot see whole-table completeness flags.

## Implementation

The CLI and workbench share the MoonBit root package. Both validate input first, then pass the parsed policy to static analysis and tracing; see [Architecture and key invariants](docs/ARCHITECTURE.md) for the full layering, module responsibilities, and failure semantics. [Two-revision comparison](internal/compare/compare.mbt) parses and analyzes each side once and reuses single-packet tracing and [report code](internal/compare/report.mbt). Library callers control their own input and resource limits.

| Behavior to change | Code entry points | Conventions to preserve |
|---|---|---|
| Input and parsing | [Shared validation](internal/terminal/input.mbt) · [Lexer](lexer.mbt) · [Parser](parser.mbt) | The input line-width limit is measured in UTF-8 bytes (at most 10,238 bytes of line body); source positions use 1-indexed Unicode code-point columns/lengths, and CRLF advances the line once. Byte and line limits and messages are decided by each front end. Parse failures preserve original line and column |
| Intra-chain conflicts and topology | [Candidate index](candidate_index.mbt) · [Conflict checks](rule_conflicts.mbt) · [Topology](topology.mbt) | Address and port indexes only filter candidates. Final decisions still compare full conditions in chain execution order. Invalid jumps never participate in reachability or cycle detection |
| Cross-chain matching | [Match and range splitting](flow_match.mbt) · [Rule-by-rule execution](flow_step.mbt) | Direct `ACCEPT` and `JUMP`/`GOTO` into subchains share interface, destination, protocol, and port intersection logic. A bare `+` matches an empty prefix |
| Returns and acceptance | [Chain state](flow_state.mbt) · [Calls and returns](flow_calls.mbt) · [Accept evidence](flow_accept.mbt) · [Entry audit](entry_audit.mbt) | Process definite paths before possible paths. Keep source lines, conditions, and port ranges. At the [budget](flow_budget.mbt) limit, explicitly flag review |
| Tracing and reports | [Packet tracing](trace.mbt) · [Reports](report.mbt) · [Workbench](web/app.js) | Tracing locates the selected table. The workbench centrally handles Worker completion, failure, and cancellation; export errors never overwrite the previous analysis result |
| Inbound first packet | [Target evidence](internal/path/evidence.mbt) · [Cross-table execution](internal/path/path.mbt) · [Path report](internal/path/report.mbt) | Rewrite only with sufficient evidence for a single-target DNAT. Routing is bound to the current destination; the filter table receives only the remaining steps |
| Expectations and ranges | [Per-packet verdict](internal/verify/verify.mbt) · [Partitioning](internal/verify/partition.mbt) · [Range verdict](internal/verify/range.mbt) | Keep undecided and uncovered regions. Known counterexamples must be replayable and take precedence over unknown results |

For shadowing and redundancy, `FW001` and `FW002` use the full index. For conflicts, `FW003` queries only opposite verdicts. Long chains may switch index axes depending on address and port distribution. [Benchmark reports](benchmarks/m7/review.md) distinguish candidate visits from full comparisons.

In packet tracing, `-i +` and `-o +` do not restrict the interface. [Range comparison](docs/m15.md#匹配与边界) has separate admission rules. This holds even when `INPUT` jumps into a subchain with `-o +`, or when tracing starts directly from a user chain with no interface given. `! -i +` and `! -o +` never match. Non-empty prefixes such as `eth+` still need an actual interface name. Identical input can reuse subchain results across entry points, while concrete interface constraints from the input still participate in [cache matching](flow_budget.mbt). See the [regression cases](flow_entry_audit_wbtest.mbt) and [verification basis](benchmarks/m7/review.md#接口通配).

`FW008` asks for review. For the same entry, protocol, and port, if known-port and unknown-port possible acceptance sources are each below half and only their union covers at least half the source address space, the program emits a generic unknown-port-range notice and keeps source lines from both sides. It does not claim that a concrete service such as SSH is exposed. [Examples and boundaries](entry_scope_wbtest.mbt) cover IPv4, IPv6, cross-chain cases, and default policies.

## Project boundaries

- **Analysis core** is implemented in pure MoonBit. The browser workbench uses MoonBit's JS backend with a UI written in plain HTML, CSS, and JavaScript; the core package does not depend on the browser.
- **Analysis scope** covers static L3/L4 rules, conflict detection, and single-table simulation. The CLI also supports the [inbound first-packet path](docs/m8c.md), limited to single-target DNAT and a supplied route. The program does not read or modify the host firewall, and it does not infer real routing, connection state, or service reachability.

## Reproducing tests and cross-validation

Run from the repository root. Historical comparisons need the baseline commits locally, so a full clone is recommended. Measure coverage with [`python3 scripts/check_coverage.py`](scripts/check_coverage.py) (run by Linux CI on every CI run; locally use a fresh checkout or a clean copy outside other build directories). The [shared lexer cases](examples/tokenization-cases.json) cover LF and CRLF in the CLI and browser bridge. The M18 checks compared 36 packet comparison reports, [102 range comparison reports](docs/VERIFICATION.md#m18-入口选择复验) (74 IPv4 and 28 IPv6) and 92 inbound-path reports across Native and Wasm.

```sh
moon check --target all --deny-warn
moon test --target all --release
python3 scripts/check_coverage.py
python3 scripts/check_examples.py
python3 scripts/check_m8a.py --release
python3 scripts/check_m8a.py --target native --release
python3 scripts/check_m8b.py --release
python3 scripts/check_m8b.py --target native --release
python3 scripts/test_m8b_mutations.py
python3 scripts/check_m8b_mutations.py
python3 scripts/check_m8c.py --target native --release
python3 scripts/check_m8c_mutations.py
python3 scripts/check_m10.py
python3 scripts/test_m11_mutations.py
python3 scripts/check_m11_mutations.py
python3 scripts/check_m12.py --target native --release
python3 -IB scripts/replay_m25.py
python3 -IB scripts/test_m25.py
python3 -IB -m unittest discover -s benchmarks/m215
python3 -IB -m unittest discover -s benchmarks/m216
python3 scripts/check_m163.py --release
python3 scripts/check_m163_mutations.py
python3 benchmarks/m164/test_baseline.py
python3 benchmarks/m164/test_local.py
python3 benchmarks/baseline/check_baseline.py
python3 benchmarks/m7/check_boundaries.py
python3 benchmarks/m7/check_measurements.py
python3 scripts/check_source.py
python3 scripts/test_release_provenance.py
python3 scripts/crosscheck.py --seed 20261219 --cases 4 --packets 4
python3 scripts/crosscheck.py --target native --release
python3 scripts/build_web.py
python3 scripts/check_web.py
node --test web/graph.test.cjs
python3 benchmarks/m7/check_equivalence.py
python3 benchmarks/m7/check_equivalence.py --baseline v0.1.0
python3 benchmarks/m7/check_flow.py
python3 benchmarks/m7/check_dense.py
```

`--target all` tests require Node.js and a local C toolchain. The library covers Wasm, Wasm GC, JS, and Native; the file CLI supports Wasm and Native. Scripts use the Python 3.10+ standard library; on Windows replace `python3` with `py -3`. Scripts build once and invoke the artifacts directly.

[Scenario replay](scripts/check_examples.py) checks five files, seven example paths, 12 rule-revision comparisons, three report formats, and process exit codes. [Cross-validation](scripts/crosscheck.py) generates policy models first, then feeds them independently to a Python reference implementation and the MoonBit CLI. `--cases` is the number of policies per address family and `--packets` is the number of extra random queries per policy, plus directed queries. The default seed covers 8 policies, 52 traces, and `FW001`–`FW008`. Failures print the seed, address family, index, packet, and rules text. The reference model covers only the generated subset; see the [audit report](docs/m5-audit.md) for details.

After changing single-table verification, use the [negative-checking script](scripts/check_m8b_mutations.py) to re-test 14 injected faults in a temporary copy, covering table selection, entry chains, tracing, range coverage, and budget boundaries. See [M8b acceptance](docs/m8b.md#本地验收).

After changing cross-chain logic, use the commands below for two targeted mutation groups and extended report comparisons. Workbench mutations require Playwright and Chrome as described in the [workbench validation notes](web/README.md#验证).

```sh
python3 benchmarks/m7/check_mutations.py
python3 benchmarks/m7/check_extra_mutations.py
python3 benchmarks/m7/check_equivalence.py --extended --baseline v0.1.0
node scripts/test_web.cjs
python3 benchmarks/m7/check_web_mutations.py
```

## Development milestones (Roadmap)

| Milestone | Status and reproduction entry points |
|---|---|
| M1–M6.1 · Released | [v0.1.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.1.0) includes dual-stack rule parsing, static diagnostics, single-table tracing, report export, and an offline workbench. See the [sample set](examples/README.md) and [release acceptance](docs/release.md) |
| M6.5 · Accepted | [Root-package split](docs/adr-001-architecture-split.md) preserves the original import path and public interface. Two similar `FW008` findings in the [dual-bridge sample](examples/docker-bridges.v4#L14-L17) are grouped on the page, expand to separate locations, and keep original evidence in exports |
| [M7](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/7) · Accepted | `38538ef` passed [three-platform checks and Pages deployment](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51109650997). [Interface wildcards and mixed-port notices](benchmarks/m7/review.md#跨厂商复核与修复) were fixed, protocol names, dotted IPv6 tails, and [JS/Native three-version retests](benchmarks/m7/review.md#三版本复测) were added |
| M8a, M8a.1 · v0.2.0 | [Two-revision comparison](docs/m8a.md) supports two-sided replay, first-difference positioning, and JSON/SARIF export. M8a.1 fixed highlight misalignment and reduced memory use for large reports. [Acceptance scripts](scripts/check_m8a.py) cover 18 two-revision inputs, including 7 lexer cases |
| [M8b · Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) · v0.2.0 | [Single-table policy verification](docs/m8b.md) supports concrete packets and bounded ranges. Native and Wasm on Windows and WSL matched on [28 reports and exit codes](docs/m8b-retest.md). M8b mainline commit `45f8284` passed [three-platform checks and Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51297995833) |
| [M8c · Issue #16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) · v0.3.0, 4/4 | [Multi-table inbound first-packet tracing](docs/m8c.md) simulates DNAT and filtering offline along a supplied route without reading host routing. [`518ee12` passed three-platform and Pages acceptance](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777) |
| [M9 · CI verified](docs/m9.md#托管验收记录) | A separate repository hosted the demonstration, blocked a regression, retained a replayable counterexample and passed the fix. Run [`python3 scripts/check_m9.py`](scripts/check_m9.py) locally. The three optional kernel trials remain untested |
| [M10.2 · Dual-stack loopback pilot](docs/m10-pilot.md) | Model and kernel verdicts agreed on 120 primary and 120 paired queries from 10 synthetic families in isolated WSL2 namespaces. The probe and both raw rounds are committed under `benchmarks/m10/probe/`, and the [external baseline](docs/baseline.md) matched the kernel on 13 example queries (13/13) plus parse acceptance on 7 files (7/7). Run [`python3 scripts/check_m10.py`](scripts/check_m10.py) and [`python3 benchmarks/baseline/check_baseline.py`](benchmarks/baseline/check_baseline.py) in a full clone for offline replay. These results cover known examples. The independent holdout stays with its custodian outside the repository |
| [M11 · Policy comparison foundations](docs/m11.md) · [#17](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/17) | For a subset of IPv4 TCP `filter/INPUT` rules, the internal module checks [names and token boundaries](docs/m11.md#名称与分词) in both policies, partitions the range and traces each allocated cell within budget. [Validation](docs/VERIFICATION.md#m116-复验) includes an independent packet model and 11 mutation tests |
| [M12.1–4 · Range verdicts and replay](docs/m12.md) | [`compare-range`](#compare-final-verdicts-over-a-range) reports the first proven action difference, equivalence over the requested range or an unknown result. It preserves reasons for unresolved regions. [Review fixes and tests](docs/VERIFICATION.md#m124-外审整改) cover differences inside a subnet, shared budgets and replay evidence |
| [M16.3 · Range evidence](docs/m16-evidence.md) | The source build checks the complete path across each decided region for TCP and UDP on IPv4 and IPv6. [Independent packet checks and fault injection](docs/VERIFICATION.md#m163-范围证据复验) cover missed splits, budget stops and report rendering |
| [M16.4.1 · Partition benchmarks](benchmarks/m164/README.md) | 24 dual-stack cases measure allocated cells, the share of unresolved packets, time and peak memory. In the four-axis example with two rules, four unallocated rectangles contain 3,054 of the 4,096 packets |
| [M16.4.2 · Local partition prototype](benchmarks/m164/local.md) | A separate experimental build covers all 4,096 packets in 17 cells and finds the previously unallocated witness in the same example. The default CLI keeps the global grid |
| [M16.4.3 · Independent packet checks](benchmarks/m164/differential.md) | Decided paths matched packet-level expectations in 172 small external cases and 146 in-repository comparisons. No decided packet became unknown. Most coverage gains came from variants of one four-axis example |
| [M16.4.4 · Partition selection](benchmarks/m164/selection.md) | The source CLI supports `compare-range --partition local`. Sweeping addresses and ports raised coverage from 65,175 packets in the prototype to 143,535 in a dense example, leaving 118,609 unresolved. The global grid remains the default |
| [M16.5 · Negated source addresses](benchmarks/m165/README.md) | When `! -s` leaves one contiguous source range, `--partition local` can use it to filter cuts. In the example, it resolves all 1,015 previously unknown packets and finds the one that changed from ACCEPT to DROP. |
| [M18 · Built-in entry selection](docs/m18.md) | `compare-range` checks one of `INPUT`, `OUTPUT` or `FORWARD` with the supplied interface names. Supply the packet as it reaches `filter`. The tool does not infer routing. |
| [M19 · Fixed connection state](docs/m19.md) | `compare-range` and `trace` match a caller-supplied state against a positive `-m conntrack --ctstate` list. A missing required state leaves the result unknown. |
| [Offline Linux and WSL2 review](scripts/linux_lab/README.md#只复核本地归档) | In a full checkout run `python -IB scripts/linux_lab/client.py review wsl`. With both local native archives, use `review m10` to compare the same 240 queries and 8 controls across six rounds. Verdicts, stopping lines and rule hit sets agreed. Historical WSL2 table-read exit codes remain unknown. |
| [M22.3 · Shared suffixes](benchmarks/m22/README.md#m223-共享后缀) | Run `moon test internal/verify --filter 'M22.3*'` to run 4,608 comparisons of unreachable edits across three acyclic chain topologies and replay two equal-cost shrinking counterexamples. |

**Further reading**　The [learning notes (Chinese)](docs/security-learning-notes.md) show why four passing packet checks can still miss an SSH regression. See the [roadmap](ROADMAP.md) and [ecosystem notes](docs/ecosystem.md) for project scope and dependencies.

<details>
<summary>Historical tasks and regression baselines</summary>

- [M1 address model](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/1) · [M2 parser](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/2) · [M3 static analysis](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/3) · [M4 tracing and export](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/4)
- [M5 cross-validation](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/5) · [M5.1 sample set](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/8) · [M6 workbench](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/6) · [M6.5 core refactoring](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/9)

M7's two historical comparisons against pre-optimization `d73a0ac` and `v0.1.0`'s `a91052c` each matched 1,528 complete reports byte for byte. Diagnostic and verdict changes on new inputs are [listed separately](benchmarks/m7/review.md#输入与证据). [Cross-chain comparison](benchmarks/m7/check_flow.py) checks reports and budget counts against audit baseline `86319e1` by default and checks known differences from `v0.1.0`. `--strict` compares byte for byte directly with `v0.1.0` and fails on those differences.

</details>

## Architecture, technical contributions, and safety design

- [Architecture and key invariants](docs/ARCHITECTURE.md) (Chinese): layers, data flow, module responsibilities, and failure semantics.
- [Technical contributions and hard problems](docs/CONTRIBUTIONS.md) (Chinese): five core problems, tradeoffs, and validation evidence.
- [M5 audit record, verification evidence, and residual risks](docs/m5-audit.md)

## Development and review

The [development handoff](agent.md) describes current status and next steps, and the [development log](docs/development-log.md) records each round's changes, tradeoffs, and validation results chronologically.

The project uses AI-assisted coding, test construction, and review notes. Before submitting, re-run unit tests, independent Python comparisons, browser acceptance, and historical report comparisons. Changes involving real networks still need manual administrator review in the target environment. Verified boundaries and uncovered areas are in the [M5 audit record](docs/m5-audit.md) and [M7 review report](benchmarks/m7/review.md).

## License

Apache-2.0
