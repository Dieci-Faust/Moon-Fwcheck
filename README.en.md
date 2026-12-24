# Moon-Fwcheck

[![Three-platform checks](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml/badge.svg?branch=main)](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/workflows/stable_check.yml)
[![v0.2.0](https://img.shields.io/badge/release-v0.2.0-286bba)](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.2.0)
[![Mooncakes 0.2.0](https://img.shields.io/badge/Mooncakes-0.2.0-147d70)](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck)

**Language:** English · [简体中文](README.md)

> The workbench UI and detailed docs remain in Chinese; UI labels are quoted as they appear.

> **Reviewer entry: verification and audit overview (1 page)**　[398 tests · 95.3% coverage · mutation locks · ~40x Native speedup · Linux 6.8 source review (not loaded into kernel) · external audit summaries · one-command reproduction](docs/VERIFICATION.md)

**[Open the online workbench](https://dieci-faust.github.io/Moon-Fwcheck/)** · [Verification overview](docs/VERIFICATION.md) · [Architecture](docs/ARCHITECTURE.md) · [Quick start](#quick-start) · [Compare two revisions](#compare-two-revisions-of-filter-policies) · [Verify policies](#verify-concrete-packets-and-bounded-ranges) · [Reports and exit codes](#how-to-read-trace-results) · [Library usage](#library-usage-example) · [Reproduce tests](#reproducing-tests-and-cross-validation) · [Multi-table tracing](#trace-inbound-first-packet-destination-rewrites) · [Roadmap](ROADMAP.md#集成与独立验证)

Moon-Fwcheck uses **MoonBit** to inspect `iptables-save` and `ip6tables-save` policies offline. It finds shadowing, redundancy, and conflicts, traces simulated packets step by step, compares how two revisions of a `filter` policy treat the same batch of packets, and shows where their paths first diverge and which rule makes the final decision. The CLI can also check whether a policy satisfies expected verdicts and produce replayable counterexamples. Rules are processed locally; no packets are sent and the host firewall is never modified.

**Try the two-revision comparison**　Open the workbench, select 「双版对比」, and choose packet 4. Both sides report `ACCEPT`, but the right side skips line 6 and only accepts at line 8. Use 「首次不同」 and 「最终裁决」 to switch the focus.

| Use case | Version and entry point |
|---|---|
| Use in a browser or save an offline copy | [Online workbench](https://dieci-faust.github.io/Moon-Fwcheck/) follows the tested `main`. Click 「保存离线版」 to download the current single-file HTML |
| Reproduce v0.2.0 offline | Download [index.html](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.2.0/index.html) and open it directly; supports single-table tracing and [two-revision comparison](#compare-two-revisions-of-filter-policies) |
| Verify policies from the CLI | Download [main.wasm](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.2.0/main.wasm) and use [`verify`](#verify-concrete-packets-and-bounded-ranges) for concrete packets and bounded ranges. See [artifact verification and examples](docs/release.md) |
| Call from MoonBit | `moon add Dieci-Faust/moon_fwcheck@0.2.0` · [Mooncakes docs](https://mooncakes.io/docs/Dieci-Faust/moon_fwcheck) · [Library usage example](#library-usage-example) |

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

The workbench and `trace` examine one table per run. With a missing interface, unknown connection state, or unmodeled condition, the page may report 「未裁决」 (undecided). Whether a service is actually reachable also depends on routing, address rewriting, listeners, and other factors.

## Quick start

### See why a rule has no effect in the browser

The [online workbench](https://dieci-faust.github.io/Moon-Fwcheck/) follows the tested `main`. To reproduce an analysis with a colleague, share the same HTML, rules file, and trace parameters. 「保存离线版」 contains only the program and built-in samples; use the download button next to the file name to save edited rules separately.

To build from source, install MoonBit and Python 3.10+, then run the following from the repository root. On Windows, replace `python3` with `py -3`.

```sh
python3 scripts/build_web.py
```

Open `_build/web/index.html` and click the first `FW001`. The editor jumps to the line that looks like it should block SSH. Then click the play button below to see which step already accepted the packet. The whole workbench is a single file and works offline. If retrying the same input fails, both the page and exports keep the last complete result; see [failure recovery](web/README.md#分析或追踪失败时). More samples, static deployment, and validation steps are in the [workbench notes](web/README.md).

### Analyze rules from the command line

Download [v0.2.0's main.wasm](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/download/v0.2.0/main.wasm), verify its checksums with the [release notes](docs/release.md), install the [MoonBit toolchain](https://www.moonbitlang.com/download/), and run `moonrun main.wasm -- analyze rules.v4`. Replace `rules.v4` with your rules file. To reuse the examples below, put `main.wasm` in the root of [v0.2.0 source](https://github.com/Dieci-Faust/Moon-Fwcheck/tree/v0.2.0) and replace `moon run cmd/main --` with `moonrun main.wasm --`.

When running from source, use the following commands from the repository root. Verified with `moon 0.1.20261126` and `moonc v1.0.0-rc1`; you need a version that includes `core/argparse` and `core/async/fs`. By default it uses Wasm and the `moonrun` shipped with the toolchain; no Python, C compiler, or administrator privileges are required.

```sh
moon version --all
moon test
moon run cmd/main -- --help
moon run cmd/main -- analyze examples/ai-order.v4
moon run cmd/main -- trace examples/ai-order.v4 --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 6379
```

Line 6 accepts both 22 and 6379 first, triggering `FW007`. The reject on line 7 is shadowed (`FW001`), and the accept on line 8 is redundant (`FW002`). The trace returns `ACCEPT` at line 6. This is an intentionally misordered teaching case.

### Compare two revisions of filter policies

`v0.2.0` adds `compare`. The three files are the [original policy](examples/ai-order.v4), the [revised policy](examples/compare/after.v4), and the [ordered test packets](examples/compare/packets.json).

```sh
moon run cmd/main -- compare examples/ai-order.v4 examples/compare/after.v4 examples/compare/packets.json
```

JSON is the default output. Start with `summary`, which should show 2 verdict changes, 1 path change, 1 same, and 0 undecided. Then inspect `packets[3].firstDifference` and `packets[3].right.stopSpan` to distinguish the first difference from the final verdict. With `--format sarif`, the two `run` entries are ordered left then right and related to the same packet through `properties.packetIndex`.

Each query specifies `src`, `dst`, and `proto`; TCP and UDP also require `sport` and `dport`. Optional fields are `chain`, `inIface`, `outIface`, and `maxSteps`. Both sides share `--family` and default to their first `filter` table. Use `--left-table-index` and `--right-table-index` to select a zero-based table index independently in each file. Duplicate tables remain undecided.

Each policy is subject to the input limits below independently. The query array may contain 1 to 256 packets and at most 1 MiB, with one optional leading UTF-8 BOM. Both sides share at most 50,000 steps in total, and a CLI report including its final newline may be at most 16 MiB. At most one of the three inputs may come from `-`. A verdict change alone does not trigger a non-zero exit code. See [input, classification, and reports](docs/m8a.md) and [workbench two-sided replay](web/README.md#比较两版-filter-规则).

### Verify concrete packets and bounded ranges

`verify` in `v0.2.0` is available only from the CLI. First check [four concrete packets](examples/verify/requirements.json), then [three requirements over two CIDR ranges](examples/verify/ranges.json).

```sh
moon run cmd/main -- verify examples/compare/after.v4 examples/verify/requirements.json
moon run cmd/main -- verify examples/compare/after.v4 examples/verify/ranges.json --mode ranges
```

The first command should report `summary.satisfied = 4`. Switch the policy to `examples/ai-order.v4` and packets 1 and 3 are unexpectedly accepted at line 6; the exit code is `4`. Inspect the first counterexample in `checks[0].trace`. Each query sets `expect` to `ACCEPT`, `DROP`, `REJECT`, or `NO_ACCEPT`. The last allows either DROP or explicit REJECT; undecided results still require review.

The second command should report `summary.proven = 3`. Range mode accepts CIDRs and closed port intervals; the example's three requirements cover 16 combinations. A definite counterexample gives `VIOLATED` first; no counterexample but unknown regions gives `UNKNOWN`. Only a definite satisfying verdict across the entire declared range returns `PROVEN`. Passing concrete packets proves only those packets.

Both modes inspect only the specified single `filter` table. Check the optional `checks[i].assumptions` in the report to make sure default policies and interface assumptions match the real environment. Range mode shares 50,000 steps in input order; verify critical requirements separately. See [input limits, exit codes, partitioning, and counterexample replay](docs/m8b.md).

### Trace inbound first-packet destination rewrites

The development source provides `trace-path`. It traces one inbound IPv4 TCP or UDP packet. The query must declare that this is the first packet of a new connection and provide the routing decision after destination rewriting. Released `v0.2.0` artifacts and the workbench do not include this command.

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
| `trace-path FILE QUERY` | Development build. Reads a [path query](examples/path/forward.json) and outputs JSON only. At most one of the two inputs may be `-`. Both tables share the query's `maxSteps`; single-table options such as `--family` and `--fail-on` are not accepted. |
| `compare LEFT RIGHT PACKETS` | Use the same [ordered queries](examples/compare/packets.json) against both policies. Outputs diagnostics, traces, change classification, and the first difference position for both sides. |
| `verify FILE REQUIREMENTS` | Check one policy against a set of [expectations](examples/verify/requirements.json); outputs JSON only. Defaults to `--mode packets`; use `--mode ranges` for ranges. Use `--table-index` for the zero-based table index in the source file. |
| `--family` | Defaults to `ipv4`. IPv6 rules require an explicit `ipv6`; the extension is never inferred. |
| `--format` | `analyze` and `trace` default to `text` and also accept `json` or `sarif`. `compare` defaults to `json` and also accepts `sarif`. Reports go to stdout; argument and I/O errors go to stderr. |
| `--sport`, `--dport` | TCP and UDP require both decimal ports, 0–65535. Other protocols omit ports. Protocols accept names or numbers, never wildcards. |
| `--table`, `--chain` | Tracing defaults to the `INPUT` chain of the `filter` table. |
| `--in-iface`, `--out-iface` | Optional concrete interface names. A matching rule that depends on an unknown interface may prevent a final decision. |
| `--max-steps` | Default 10000; the CLI accepts 1–100000. Every rule check or chain-end arrival counts as one step. |
| `--fail-on` | Default `none`; can be `error`, `warning`, or `info`. Returns 1 at or above the selected severity. |

### How to read trace results

With `--format json`, inspect `traces[0].outcome` first. `kind` distinguishes rule verdicts, default policies, and undecided reasons, while `verdict` gives a definite verdict. To see where the packet stopped, read `stopChain` and `stopSpan` under `traces[0]`, then replay the visited rules along `steps`.

For example, line 12 of the [Docker dual-bridge sample](examples/docker-bridges.v4#L12) needs connection state. Even with both interfaces specified, the following query returns `uncertainMatch` with no `verdict`.

```sh
moon run cmd/main -- trace examples/docker-bridges.v4 --chain FORWARD --in-iface eth0 --out-iface br-app --src 203.0.113.9 --dst 198.51.100.20 --proto tcp --sport 42000 --dport 8080 --format json
```

Exit codes are evaluated from top to bottom. When using `trace` to check a “must accept” requirement, also verify that `verdict` is `ACCEPT`.

| Exit code | Trigger |
|---|---|
| `2` | Argument, input-read, input-limit, or parse error. A report is still emitted when parse diagnostics exist |
| `4` | `verify` only: at least one definite violation of an expectation |
| `3` | A trace without a definite verdict, or range verification with unknown regions |
| `1` | Static findings reach the `--fail-on` threshold |
| `0` | Otherwise. All `verify` requirements are satisfied. A definite `trace` or `trace-path` verdict may be `ACCEPT`, `DROP`, or `REJECT` |

### Automation and AI agents

All subcommands read files, write reports to stdout, send errors to stderr, and return deterministic exit codes, so they compose cleanly in scripts and agent workflows:

- Static gate: `moon run cmd/main -- analyze rules.v4 --format sarif --fail-on warning` (exit 1 when findings reach the threshold)
- Policy gate: `moon run cmd/main -- verify rules.v4 requirements.json` (exit 4 for violations, 3 for undecided, 0 otherwise)
- Impact check: `moon run cmd/main -- compare old.v4 new.v4 packets.json` (JSON with both traces and classification)
- `-` reads one input from stdin; JSON/SARIF fields are documented in [M8a](docs/m8a.md), [M8b](docs/m8b.md), and the [bridge protocol](web/README.md#桥接协议).
- Copyable GitHub Actions example: [examples/github-actions/firewall-check.yml](examples/github-actions/firewall-check.yml).
- When using release artifacts, verify `build.json`'s full `commit` and `SHA256SUMS` ([`scripts/check_release_provenance.py`](scripts/check_release_provenance.py)); never rely on `--version` returning `0.2.0` alone to distinguish the old attachment from the fixed lexer build.

### Input conventions and limits

**Protocol names**　`v0.2.0` adds `igmp` (2), `ipencap` (4), `dccp` (33), `gre` (47), `esp` (50), `ah` (51), `ospf` (89), `vrrp` (112), `sctp` (132), and `udplite` (136). Names are case-insensitive and reports always use protocol numbers. Only TCP and UDP support port matching. For example, `-p sctp --dport 443` still reports `PARSE006`, and extension conditions such as `-p esp -m esp --espspi 250` may still leave a trace undecided.

**IPv6 addresses**　The last 32 bits may use dotted-decimal notation; `::ffff:192.0.2.1` and `::ffff:c000:201` denote the same IPv6 address.

**Tables and default policies**　A formal table needs `COMMIT`, and built-in chains used by rules must declare their default policy. A built-in chain created automatically for a bare fragment defaults to `ACCEPT`; do not mistake that assumption for the host's real policy. Jump arguments are separated by whitespace, as in `-j ACCEPT`. See the [audit report](docs/m5-audit.md) for incomplete tables, duplicate tables, missing policies, and unmodeled conditions.

**Development tokenization rules**　Fields within a line are separated by spaces or horizontal tabs. Vertical tabs and form feeds remain part of arguments. Inside double quotes, a backslash escapes the following non-newline character; for example, `"et\h0"` denotes `eth0`, and `"et\\h0"` denotes the name `et\h0` containing one backslash. This [tokenizer fix](docs/m8c-review.md#外审复测) applies to the library, CLI, and workbench. On [three reproducing inputs](docs/m8c-review.md#分词对照), `v0.2.0` reports ACCEPT while the fixed development build reports DROP.

The CLI accepts at most 4 MiB and 20,000 lines per policy and rejects empty input. Both the CLI and the workbench measure each physical line body in UTF-8 bytes, up to 10,238 bytes per line. The first line counts an optional BOM; trailing LF or CRLF does not count. Isolated CR, NUL, and invalid UTF-8 are rejected. Source positions (`SourceSpan.column` and `length`) are measured in Unicode code points. Table, chain, jump-target, interface, and unmodeled module/option names are limited to 128 code points and reject control characters and whitespace. Table, chain, and interface names in trace queries are validated too.

These checks prevent the same file from being split into different rules by different readers. Applications calling the root package parser directly must validate raw bytes themselves. External tools may support BOM and CRLF differently; prefer UTF-8 without BOM and LF line endings when exchanging files. See the [input-difference retest](docs/m8b-retest.md).

A Text, JSON, or SARIF report may be at most 16 MiB in UTF-8. If it exceeds the limit, reduce the input or narrow the query. SARIF also has a combined 16 MiB limit for repeated source URIs; use shorter relative paths or JSON if that limit is reached.

## Public API

| Task | Recommended entry points | What you get |
|---|---|---|
| Read a policy | `parse_iptables_v4`, `parse_iptables_v6` | Tables, chains, execution order, and parse diagnostics. Call `lex_iptables` separately if you need tokens |
| Audit a whole policy | `analyze_policy` | Intra-chain shadowing, redundancy, and conflicts (`FW001`–`FW003`), topology findings (`FW004`–`FW006`), sensitive-service exposure, and review items (`FW007`, `FW008`) |
| Component analysis | `analyze_rules`, `analyze_topology` | Rules-only or topology-only analysis. Per-table variants are `analyze_table_rules` and `analyze_table_topology` |
| Trace and export | `Packet::new`, `trace_packet`, `render_report` | Step-by-step paths, verdicts or stop reasons, and Text, JSON, and SARIF reports |
| Browser integration | `run(String) -> String` in the [bridge package](cmd/web/bridge.mbt) | JSON requests and responses; see the [bridge protocol](web/README.md#桥接协议) |

`v0.2.0` preserves the `v0.1.0` root import path and public interface. `compare` and `verify` are provided by the CLI; library callers can keep using `trace_packet` for single-packet tracing.

The [public interface list](pkg.generated.mbti) also includes IPv4/IPv6 addresses, CIDRs, ranges, port sets, protocols, match spaces, and prefix tries. The parser accepts complete policy tables, exports with leading counters, and bare `-A` / `-I` fragments; it supports `-g`, counter-only rules, and `multiport`.

<details>
<summary>Migration checks for early library callers moving to v0.1</summary>

- `MatchSpace.src_port` and `dst_port` use `PortSet`. Read interval copies with `.ranges()`, or test a port with `.contains_port(p)`. Use `MatchSpace::new` for a single interval and `MatchSpace::from_port_sets` for multiple intervals.
- Exhaustive matches on `PolicyAction` must add `Count` and `Goto(String)`, or use `target_chain()`, `terminates_current_chain()`, and `is_terminal_verdict()`.
- `Table.has_parse_errors` marks parse errors. `TraceOutcome` requires handling `IncompletePolicy(MissingCommit)` and `IncompletePolicy(ParseErrors)`.
- Use `is_builtin_chain_in_table` or `Chain::is_builtin_entry` to decide whether a chain is an entry point. `Table` and `Chain`'s `is_ipv6` also apply to empty chains. `Rule.state_clauses` retains state-match facts; the analyzer decides whether a rule belongs to established return traffic.

</details>

## Library usage example

In the caller's MoonBit module directory, run `moon add Dieci-Faust/moon_fwcheck@0.2.0` and import `Dieci-Faust/moon_fwcheck` in `moon.pkg`. The example below traces one packet with RFC 5737 addresses and writes the parse, analysis, and trace results into one report.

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

`-i +` and `-o +` do not restrict the interface. This holds even when `INPUT` jumps into a subchain with `-o +`, or when tracing starts directly from a user chain with no interface given. `! -i +` and `! -o +` never match. Non-empty prefixes such as `eth+` still need an actual interface name. Identical input can reuse subchain results across entry points, while concrete interface constraints from the input still participate in [cache matching](flow_budget.mbt). See the [regression cases](flow_entry_audit_wbtest.mbt) and [verification basis](benchmarks/m7/review.md#接口通配).

`FW008` asks for review. For the same entry, protocol, and port, if known-port and unknown-port possible acceptance sources are each below half and only their union covers at least half the source address space, the program emits a generic unknown-port-range notice and keeps source lines from both sides. It does not claim that a concrete service such as SSH is exposed. [Examples and boundaries](entry_scope_wbtest.mbt) cover IPv4, IPv6, cross-chain cases, and default policies.

## Project boundaries

- **Analysis core** is implemented in pure MoonBit. The browser workbench uses MoonBit's JS backend with a UI written in plain HTML, CSS, and JavaScript; the core package does not depend on the browser.
- **Analysis scope** covers static L3/L4 rules, conflict detection, and single-table simulation. The development build also supports the [inbound first-packet path](docs/m8c.md), limited to single-target DNAT and a supplied route. The program does not read or modify the host firewall, and it does not infer real routing, connection state, or service reachability.

## Reproducing tests and cross-validation

```sh
moon check --target all --deny-warn
moon test --enable-coverage
moon test --target all --release
moon coverage analyze -- -f full_summary
python3 scripts/check_examples.py
python3 scripts/check_m8a.py --release
python3 scripts/check_m8a.py --target native --release
python3 scripts/check_m8b.py --release
python3 scripts/check_m8b.py --target native --release
python3 scripts/test_m8b_mutations.py
python3 scripts/check_m8b_mutations.py
python3 scripts/check_m8c.py --target native --release
python3 scripts/check_m8c_mutations.py
python3 benchmarks/m7/check_boundaries.py
python3 benchmarks/m7/check_measurements.py
python3 scripts/check_source.py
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
| M8a, M8a.1 · v0.2.0 | [Two-revision comparison](docs/m8a.md) supports two-sided replay, first-difference positioning, and JSON/SARIF export. M8a.1 fixed highlight misalignment and reduced memory use for large reports. [Acceptance scripts](scripts/check_m8a.py) cover 11 two-revision inputs |
| [M8b · Issue #15](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/15) · v0.2.0 | [Single-table policy verification](docs/m8b.md) supports concrete packets and bounded ranges. Native and Wasm on Windows and WSL matched on [28 reports and exit codes](docs/m8b-retest.md). M8b mainline commit `45f8284` passed [three-platform checks and Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51297995833) |
| [M8c · Issue #16](https://github.com/Dieci-Faust/Moon-Fwcheck/issues/16) · Development build, 4/4 | [Multi-table inbound first-packet tracing](docs/m8c.md) simulates DNAT and filtering offline along a supplied route without reading host routing. [`518ee12` passed three-platform and Pages acceptance](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/51349564777) |
| [M9 · Planned](docs/m9.md) | First use four packets to demonstrate how CI distinguishes static warnings, verdict changes, and policy violations. Separately plan to check three first-packet cases segment by segment in an authorized isolated environment; no real-kernel tests have been run yet |
| [M10 · Planned](ROADMAP.md#集成与独立验证) | Expand evaluation with an independent held-out sample and report decidable rate, accuracy among decided results, and reasons for unverifiable cases separately |

**Versions and next directions**　`v0.2.0` does not include `trace-path`. nftables and Kubernetes NetworkPolicy remain candidate directions for independent MoonBit projects; see the [roadmap](ROADMAP.md) and [ecosystem boundaries and external references](docs/ecosystem.md).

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
