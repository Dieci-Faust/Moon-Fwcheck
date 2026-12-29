///|
// The two /126s have identical low words. Line 3 must never match.
let m162_flat =
  #|*filter
  #|:INPUT DROP
  #|-A INPUT -s 2001:db8:2::/126 -j ACCEPT
  #|-A INPUT -s 2001:db8:1::2/127 -d 2001:db8:2::1 -p tcp --sport 0:1 --dport 53 -j ACCEPT
  #|-A INPUT -s 2001:db8:1::1 -d 2001:db8:2::2/127 -p udp --sport 1 --dport 55 -j ACCEPT
  #|COMMIT

///|
let m162_branch =
  #|*filter
  #|:INPUT DROP
  #|:X -
  #|-A INPUT -i eth+ ! -s 2001:db8:1::/127 -g X
  #|-A INPUT -s 2001:db8:1::1 -d 2001:db8:2::2/127 -p 17 --sport 1 --dport 55 -j ACCEPT
  #|-A X ! -d 2001:db8:2::1 -j RETURN
  #|-A X -p tcp ! --sport 2:3 --dport 53 -j ACCEPT
  #|-A X -p udp ! --sport 2:3 -m multiport ! --dports 52,54:55 -j ACCEPT
  #|COMMIT

///|
priv struct M162Point {
  packet : @lib.Packet
  owner : Int32
  flat : ChainPath
  branch : ChainPath
}

///|
// Four values per axis. Use integer offsets and the independent recursive
// oracle, without parsing the rules or consulting the reported cuts.
fn m162_points(proto : @lib.Protocol, name : String) -> Array[M162Point] {
  let tcp = proto is Tcp
  let eth = name == "eth1"
  Array::makei(256, i => {
    let s = i / 64
    let d = i / 16 % 4
    let sp = i / 4 % 4
    let dp = 52 + i % 4
    // Port zero is outside 52..55. A miss still visits the instruction.
    let service = if !tcp && s == 1 && d >= 2 && sp == 1 { 55 } else { 0 }
    let dns = if tcp && s >= 2 && d == 1 && sp < 2 { 53 } else { 0 }
    let flat : OracleChains = {
      "INPUT": (
        2,
        [
          (3, 0, 0, Accept),
          (4, dns, dns, Accept),
          (5, service, service, Accept),
        ],
      ),
    }
    let call = if eth && s >= 2 { 55 } else { 0 }
    let ret = if d != 1 { 55 } else { 0 }
    let stream = if tcp && sp < 2 { 53 } else { 0 }
    let datagram = if !tcp && sp < 2 { 53 } else { 0 }
    let branch : OracleChains = {
      "INPUT": (2, [(4, 0, call, Goto("X")), (5, service, service, Accept)]),
      "X": (
        3,
        [
          (6, 0, ret, Return),
          (7, stream, stream, Accept),
          (8, datagram, datagram, Accept),
        ],
      ),
    }
    // TCP bands: 2 x 3 x 2 x 3. Only the reachable UDP child
    // separates destination 1 and port 53 from their neighbours.
    let owner = if tcp {
      ((s / 2 * 3 + d.min(2)) * 2 + sp / 2) * 3 + (dp - 52).min(2)
    } else if eth {
      ((s.min(2) * 3 + d.min(2)) * 3 + sp.min(2)) * 4 + dp - 52
    } else {
      ((s.min(2) * 2 + d / 2) * 3 + sp.min(2)) * 2 + (dp - 52) / 3
    }
    let packet = @lib.Packet::new(
      V6(@lib.Ipv6Addr::new(0x2001_0db8_0001_0000UL, s.to_uint64())),
      V6(@lib.Ipv6Addr::new(0x2001_0db8_0002_0000UL, d.to_uint64())),
      proto,
      sp,
      dp,
      in_iface=name,
    ).unwrap()
    {
      packet,
      owner,
      flat: chain_path(flat, dp),
      branch: chain_path(branch, dp),
    }
  })
}

///|
// Expand the actual rectangles, including the unallocated suffix. A box
// may contain nonconsecutive packet ordinals. Reject excess before narrowing.
fn m162_cover(
  points : Array[M162Point],
  report : ComparisonReport,
  slots : Int32,
) -> Unit raise {
  fn offsets(axis : @lib.IpRange, hi : UInt64) -> (Int32, Int32) raise {
    guard axis is V6(r) &&
      r.start.hi == hi &&
      r.end.hi == hi &&
      r.start.lo <= r.end.lo &&
      r.end.lo <= 3UL else {
      fail("outside IPv6 test subnet")
    }
    (r.start.lo.to_int(), r.end.lo.to_int())
  }
  let seen = Array::make(256, false)
  for i, cell in report.cells {
    let r = cell.region
    let (s0, s1) = offsets(r.src, 0x2001_0db8_0001_0000UL)
    let (d0, d1) = offsets(r.dst, 0x2001_0db8_0002_0000UL)
    assert_true(
      0 <= r.sport.start && r.sport.start <= r.sport.end && r.sport.end <= 3,
    )
    assert_true(
      52 <= r.dport.start && r.dport.start <= r.dport.end && r.dport.end <= 55,
    )
    if i >= slots {
      assert_true(cell.evidence is RegionLimit)
      assert_eq((cell.left_steps, cell.right_steps), (0, 0))
    }
    for s in s0..<=s1 {
      for d in d0..<=d1 {
        for sp in r.sport.start..<=r.sport.end {
          for dp in r.dport.start..<=r.dport.end {
            let j = ((s * 4 + d) * 4 + sp) * 4 + dp - 52
            assert_false(seen[j])
            seen[j] = true
            if i < slots {
              assert_eq(points[j].owner, i)
            } else {
              assert_true(points[j].owner >= slots)
            }
          }
        }
      }
    }
  }
  assert_false(seen.contains(false))
}

///|
fn m162_query(proto : @lib.Protocol, name : String) -> ComparisonQuery raise {
  comparison_query(
    "2001:db8:1::/126",
    "2001:db8:2::/126",
    (0, 3),
    (52, 55),
    256,
    50000,
    5,
    ipv6=true,
    proto~,
    in_iface=name,
  )
}

///|
test "M16.2.3 both IPv6 evaluators follow every packet, including Goto returns" {
  let a = @utf8.encode(m162_flat)
  let b = @utf8.encode(m162_branch)
  let flat = @lib.parse_iptables_v6(m162_flat).policy
  let branch = @lib.parse_iptables_v6(m162_branch).policy
  for
    (proto, name, changes) in [
      (@lib.Protocol::Tcp, "eth1", 0),
      (Tcp, "lo", 4),
      (Udp, "eth1", 4),
      (Udp, "lo", 0),
    ] {
    let q = m162_query(proto, name)
    guard q.preflight(a, b, left_uri="a", right_uri="b") is Ready(pair) else {
      fail("expected admitted IPv6 policies")
    }
    assert_true(pair.left.multi is None && pair.right.multi is Some(_))
    let mut changed = 0
    for i, p in m162_points(proto, name) {
      errdefer println("\{proto.to_string()} \{name} packet=\{i}")
      if p.flat.outcome != p.branch.outcome {
        changed += 1
      }
      for
        (side, policy, path) in [
          (Left, flat, p.flat),
          (Right, branch, p.branch),
        ] {
        let d = pair.evaluate_packet(side, p.packet)
        assert_eq((d.outcome, d.steps), (path.outcome, path.steps.length()))
        assert_eq((d.origin.chain, d.stop_span.line), path.stop)
        let trace = @lib.trace_packet(policy, p.packet, "filter", "INPUT")
        m14_trace(trace, path, p.packet)
      }
    }
    assert_eq(changed, changes)
  }
}

///|
// In this fixture only explicit ACCEPT and default DROP are possible.
// Compute all charges from the handwritten paths, including unfinished pairs.
fn m162_check_budget(
  q : ComparisonQuery,
  swapped : Bool,
  points : Array[M162Point],
  leaders : Array[M162Point],
) -> Unit raise {
  let (a, b) = if swapped {
    (m162_branch, m162_flat)
  } else {
    (m162_flat, m162_branch)
  }
  guard q.compare_bytes(
      @utf8.encode(a),
      @utf8.encode(b),
      left_uri="a",
      right_uri="b",
    )
    is Ok(report) else {
    fail("unexpected policy error")
  }
  assert_eq(report.region, q.region)
  assert_eq((report.proto, report.in_iface), (q.proto, q.in_iface))
  let n = leaders.length()
  let slots = q.max_regions
  if slots == n {
    assert_eq(report.cells.length(), n)
  } else {
    assert_true(
      slots < report.cells.length() && report.cells.length() <= slots + 4,
    )
  }
  m162_cover(points, report, slots)
  let mut spent = 0
  let mut unknown = slots < n
  let mut first = None
  for i in 0..<slots {
    let p = leaders[i]
    let (l, r) = if swapped { (p.branch, p.flat) } else { (p.flat, p.branch) }
    let (cost, complete) = m14_charge(
      report.cells[i],
      p.packet,
      l,
      r,
      q.max_steps,
      q.max_total_steps - spent,
    )
    spent += cost
    if !complete {
      unknown = true
    } else if first is None && l.outcome != r.outcome {
      first = Some(i)
    }
  }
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
test "M16.2.3 four-axis IPv6 covers, first differences and three budgets in both orders" {
  for
    (proto, name, n, total, witness) in [
      (@lib.Protocol::Tcp, "eth1", 36, 248, None),
      (Tcp, "lo", 36, 250, Some((25, 180))),
      (Udp, "eth1", 108, 752, Some((85, 591))),
      (Udp, "lo", 36, 250, None),
    ] {
    let base = m162_query(proto, name)
    let points = m162_points(proto, name)
    let leaders : Array[M162Point] = []
    let mut cost = 0
    let mut first = None
    for p in points {
      if p.owner == leaders.length() {
        leaders.push(p)
        cost += p.flat.steps.length() + p.branch.steps.length()
        if first is None && p.flat.outcome != p.branch.outcome {
          first = Some((p.owner, cost))
        }
      } else {
        let head = leaders[p.owner]
        assert_eq((p.flat, p.branch), (head.flat, head.branch))
      }
    }
    assert_eq((leaders.length(), cost, first), (n, total, witness))
    // On an exact tie the per-packet limit wins, even with a region tail.
    let budgets = [(1, 2, 2), (n, 5, 0), (n, 5, total - 1)]
    for slots in 0..<=n {
      budgets.push((slots, 5, total))
    }
    for limit in 1..<5 {
      budgets.push((n, limit, total))
    }
    if witness is Some((_, fuel)) {
      // Stop before the second side, on its last instruction, or just
      // after the pair. The later cells must still be accounted for.
      for remaining in (fuel - 4)..<=fuel {
        budgets.push((n, 5, remaining))
      }
    }
    for swapped in [false, true] {
      for (slots, limit, fuel) in budgets {
        errdefer println(
          "\{proto.to_string()} \{name} swap=\{swapped} slots=\{slots} limit=\{limit} fuel=\{fuel}",
        )
        let q = {
          ..base,
          max_regions: slots,
          max_steps: limit,
          max_total_steps: fuel,
        }
        m162_check_budget(q, swapped, points, leaders)
      }
    }
  }
}
