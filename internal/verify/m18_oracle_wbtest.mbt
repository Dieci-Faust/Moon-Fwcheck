///|
// All three callers share X. OUTPUT uses Goto, so a return must adopt
// OUTPUT's default without charging a second end-of-chain instruction.
fn m18_grid_policy(a : String, b : String, action : String) -> Bytes {
  let text =
    $|*filter
    $|:INPUT DROP
    $|:OUTPUT ACCEPT
    $|:FORWARD DROP
    $|:X -
    $|-A INPUT -i lan0 -j X
    $|-A OUTPUT --out-interface wan+ -g X
    $|-A FORWARD -i lan0 -o wan+ -j X
    $|-A X -s \{a} -j RETURN
    $|-A X -s \{b} -p tcp --dport 81 -j \{action}
    $|-A X -s \{b} -p udp --dport 82 -j \{action}
    $|COMMIT
  @utf8.encode(text)
}

///|
// Handwritten paths for two sources, four destination ports. The first
// source always returns explicitly. The second reaches X's tail except
// for one port per protocol. Neither references the production parser.
fn m18_grid_path(
  entry : String,
  enters : Bool,
  source : Int32,
  port : Int32,
  tcp : Bool,
  after : Bool,
) -> ChainPath {
  let decl = match entry {
    "INPUT" => 2
    "OUTPUT" => 3
    _ => 4
  }
  let output = entry == "OUTPUT"
  let call : @lib.PolicyAction = if output { Goto("X") } else { Jump("X") }
  let steps : Array[(String, Int32, @lib.TraceEvent)] = [
    (entry, decl + 4, if enters { Matched(call) } else { Skipped(call) }),
  ]
  if enters {
    if source == 0 {
      steps.push(("X", 9, Matched(Return)))
    } else {
      steps.push(("X", 9, Skipped(Return)))
      let action : @lib.PolicyAction = if after { Accept } else { Drop }
      for (line, hit) in [(10, tcp && port == 81), (11, !tcp && port == 82)] {
        if hit {
          steps.push(("X", line, Matched(action)))
          return {
            steps,
            outcome: RuleVerdict(if after { Accept } else { Drop }),
            stop: ("X", line),
          }
        }
        steps.push(("X", line, Skipped(action)))
      }
      steps.push(("X", 5, EndOfChain))
    }
  }
  if !output || !enters {
    steps.push((entry, decl, EndOfChain))
  }
  {
    steps,
    outcome: DefaultPolicy(if output { Accept } else { Drop }),
    stop: (entry, decl),
  }
}

///|
priv struct M18Point {
  packet : @lib.Packet
  before : ChainPath
  after : ChainPath
}

///|
// These fixtures have equal-length paths on both sides. Check costs and
// interruption locations using only the handwritten instruction sequence.
fn m18_grid_charge(
  cell : ComparisonCell,
  p : M18Point,
  entry : String,
  limit : Int32,
  fuel : Int32,
) -> (Int32, Bool) raise {
  let n = p.before.steps.length()
  assert_eq(p.after.steps.length(), n)
  let l = n.min(limit).min(fuel)
  let r = if l == n { n.min(fuel - l) } else { 0 }
  assert_eq((cell.left_steps, cell.right_steps), (l, r))
  if r == n {
    guard cell.evidence is Both(a, b) else { fail("missing M18 traces") }
    for (t, path) in [(a, p.before), (b, p.after)] {
      assert_eq(t.packet, p.packet)
      assert_eq((t.table, t.entry_chain), ("filter", entry))
      assert_eq(t.outcome, path.outcome)
      assert_eq((t.stop_chain, t.stop_span.unwrap().line), path.stop)
      assert_eq(t.steps.length(), n)
      for j, step in t.steps {
        assert_eq((step.chain, step.span.line, step.event), path.steps[j])
      }
    }
    return (2 * n, true)
  }
  let (side, charged) : (PolicySide, Int32) = if l < n {
    (Left, l)
  } else {
    (Right, r)
  }
  let line = p.before.steps[charged].1
  if charged == limit {
    guard cell.evidence is StepLimit(s, at) else { fail("expected stepLimit") }
    assert_eq((s, at.line), (side, line))
  } else {
    guard cell.evidence is StepBudget(s, at) else {
      fail("expected stepBudget")
    }
    assert_eq(s, side)
    assert_eq(
      at.map(span => span.line),
      if charged == 0 {
        None
      } else {
        Some(line)
      },
    )
  }
  (l + r, false)
}

///|
fn m18_grid_check(
  q : ComparisonQuery,
  entry : String,
  left : Bytes,
  right : Bytes,
  sources : Array[@lib.IpRange],
  points : Array[M18Point],
  owners : Array[Int32],
  use_local : Bool,
) -> Unit raise {
  let report = m18_isolation_report(q, left, right, use_local)
  assert_eq((report.chain, report.proto), (entry, points[0].packet.proto))
  assert_eq(
    (report.in_iface, report.out_iface),
    (points[0].packet.in_iface, points[0].packet.out_iface),
  )
  let seen = Array::make(8, false)
  let mut spent = 0
  let mut first = None
  let mut unknown = false
  for i, cell in report.cells {
    let r = cell.region
    assert_eq((r.dst, r.sport), (q.region.dst, q.region.sport))
    assert_true(80 <= r.dport.start && r.dport.end <= 83)
    let mut leader : M18Point? = None
    for s, src in sources {
      if r.src != src && r.src != q.region.src {
        continue
      }
      for port in r.dport.start..<=r.dport.end {
        let j = s * 4 + port - 80
        assert_false(seen[j])
        seen[j] = true
        if i < q.max_regions {
          assert_eq(owners[j], i)
          if leader is Some(head) {
            assert_eq(
              (points[j].before, points[j].after),
              (head.before, head.after),
            )
          }
        } else {
          assert_true(owners[j] >= q.max_regions)
        }
        if leader is None {
          leader = Some(points[j])
        }
      }
    }
    guard leader is Some(p) else { fail("empty or foreign M18 cell") }
    if i >= q.max_regions {
      assert_true(cell.evidence is RegionLimit)
      assert_eq((cell.left_steps, cell.right_steps), (0, 0))
      unknown = true
      continue
    }
    let (cost, complete) = m18_grid_charge(
      cell,
      p,
      entry,
      q.max_steps,
      q.max_total_steps - spent,
    )
    spent += cost
    if !complete {
      unknown = true
    } else if first is None &&
      p.before.outcome is RuleVerdict(Drop) &&
      p.after.outcome is RuleVerdict(Accept) {
      first = Some(i)
    }
  }
  assert_false(seen.contains(false))
  assert_eq(report.steps_used, spent)
  assert_eq(
    report.verdict,
    match first {
      Some(i) => Different(i)
      None if unknown => Unknown
      None => Equivalent
    },
  )
}

///|
test "M18.4 both families and transports follow shared returns, interfaces and three budgets" {
  let mut probes = 0
  let mut comparisons = 0
  for
    (ipv6, a, b, subnet, dst) in [
      (false, "192.0.2.0", "192.0.2.1", "192.0.2.0/31", "198.51.100.20"),
      (
        true, "2001:db8:1::", "2001:db8:1::1", "2001:db8:1::/127", "2001:db8:2::20",
      ),
    ] {
    let left = m18_grid_policy(a, b, "DROP")
    let right = m18_grid_policy(a, b, "ACCEPT")
    let sources = [a, b].map(s => @lib.IpRange::parse_cidr(s).unwrap())
    for proto in [@lib.Protocol::Tcp, Udp] {
      let tcp = proto is Tcp
      for
        (entry, in_iface, out_iface, enters) in [
          ("INPUT", Some("lan0"), None, true),
          ("OUTPUT", None, Some("wan1"), true),
          ("FORWARD", Some("lan0"), Some("wan1"), true),
          ("OUTPUT", None, Some("xwan1"), false),
          ("FORWARD", Some("lan00"), Some("wan1"), false),
          ("FORWARD", Some("lan0"), Some("Wan1"), false),
        ] {
        errdefer println(
          "\{subnet} \{proto.to_string()} \{entry} \{in_iface.unwrap_or("-")} \{out_iface.unwrap_or("-")}",
        )
        let fields : Map[String, Json] = {
          "chain": Json::string(entry),
          "src": Json::string(subnet),
          "dst": Json::string(dst),
          "sport": 42000,
          "dport": [80, 83],
          "proto": Json::string(proto.to_string()),
        }
        if in_iface is Some(name) {
          fields["inIface"] = Json::string(name)
        }
        if out_iface is Some(name) {
          fields["outIface"] = Json::string(name)
        }
        let base = parse_comparison_query(
          Json::object(fields).stringify(),
          ipv6~,
        )
        guard base.preflight(left, right, left_uri="a", right_uri="b")
          is Ready(pair) else {
          fail("expected an admitted M18 grid")
        }
        let points = Array::makei(8, j => {
          let s = j / 4
          let port = 80 + j % 4
          let packet = @lib.Packet::new(
            @lib.IpAddr::parse(if s == 0 { a } else { b }).unwrap(),
            @lib.IpAddr::parse(dst).unwrap(),
            proto,
            42000,
            port,
            in_iface?,
            out_iface?,
          ).unwrap()
          M18Point::{
            packet,
            before: m18_grid_path(entry, enters, s, port, tcp, false),
            after: m18_grid_path(entry, enters, s, port, tcp, true),
          }
        })
        for p in points {
          for (side, path) in [(Left, p.before), (Right, p.after)] {
            let d = pair.evaluate_packet(side, p.packet)
            probes += 1
            assert_eq((d.outcome, d.steps), (path.outcome, path.steps.length()))
            assert_eq((d.origin.chain, d.stop_span.line), path.stop)
          }
        }
        for use_local in [false, true] {
          // Only the second source needs port cuts in the local grid.
          let owners = if !enters {
            Array::make(8, 0)
          } else if use_local {
            if tcp {
              [0, 0, 0, 0, 1, 2, 3, 3]
            } else {
              [0, 0, 0, 0, 1, 1, 2, 3]
            }
          } else if tcp {
            [0, 1, 2, 2, 3, 4, 5, 5]
          } else {
            [0, 0, 1, 2, 3, 3, 4, 5]
          }
          let n = owners[7] + 1
          let mut total = 0
          let mut witness = None
          for j, owner in owners {
            if j == 0 || owner != owners[j - 1] {
              total += 2 * points[j].before.steps.length()
              if points[j].before.outcome != points[j].after.outcome {
                assert_true(witness is None)
                witness = Some((owner, total))
              }
            }
          }
          // Count both sides through the changed rule. UDP visits the
          // skipped TCP instruction. Goto saves a step on each return.
          let expected = if !enters {
            None
          } else {
            let extra = if tcp { 0 } else { 2 }
            if use_local {
              Some((2, (if entry == "OUTPUT" { 20 } else { 24 }) + extra))
            } else {
              Some((4, (if entry == "OUTPUT" { 28 } else { 36 }) + extra))
            }
          }
          assert_eq(witness, expected)
          let budgets = [(1, 2, 2)]
          for slots in 0..<=n {
            budgets.push((slots, 6, total))
          }
          for limit in 1..<6 {
            budgets.push((n, limit, total))
          }
          for fuel in 0..<total {
            budgets.push((n, 6, fuel))
          }
          for (slots, limit, fuel) in budgets {
            errdefer println(
              "local=\{use_local} slots=\{slots} limit=\{limit} fuel=\{fuel}",
            )
            let q = {
              ..base,
              max_regions: slots,
              max_steps: limit,
              max_total_steps: fuel,
            }
            m18_grid_check(
              q, entry, left, right, sources, points, owners, use_local,
            )
            comparisons += 1
          }
        }
      }
    }
  }
  // Counts include repeated budget combinations, not unique packets.
  assert_eq((probes, comparisons), (384, 1544))
}
