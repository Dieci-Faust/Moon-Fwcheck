///|
// Offline control only. Parse both byte strings anew, bypassing the adapter,
// Selection and the ordered IR. TraceResult equality includes every step.
fn m12_replay_differs(
  left : Bytes,
  right : Bytes,
  cell : ComparisonCell,
  packet : @lib.Packet,
  limit : Int32,
) -> Bool raise {
  guard cell.evidence is Both(l, r) else { fail("incomplete replay evidence") }
  guard cell.region.src is V4(src) &&
    cell.region.dst is V4(dst) &&
    packet.src_ip is V4(s) &&
    packet.dst_ip is V4(d) else {
    fail("expected IPv4")
  }
  assert_eq((src.start, dst.start), (s.value, d.value))
  assert_eq(
    (cell.region.sport.start, cell.region.dport.start),
    (packet.src_port, packet.dst_port),
  )
  fn replay(
    bytes : Bytes,
    recorded : @lib.TraceResult,
    spent : Int32,
  ) -> @lib.TraceVerdict raise {
    let policy = m11_policy(@utf8.decode(bytes, ignore_bom=true))
    let fresh = @lib.trace_packet(
      policy,
      packet,
      "filter",
      "INPUT",
      max_steps=limit,
    )
    assert_eq(recorded, fresh)
    assert_eq(spent, fresh.steps.length())
    guard fresh.outcome is (RuleVerdict(action) | DefaultPolicy(action)) &&
      action is (Accept | Drop) else {
      fail("expected a terminal comparison action")
    }
    action
  }
  let a = replay(left, l, cell.left_steps)
  let b = replay(right, r, cell.right_steps)
  a != b
}

///|
test "M12.2 D3 the final port needs a rule hit and a two-step default" {
  let broad = m11_text("-A INPUT -p tcp --dport 65533:65535 -j ACCEPT")
  let narrow = m11_text("-A INPUT -p tcp --dport 65533:65534 -j ACCEPT")
  let fallback = @lib.SourceSpan::new(2, 1, 6)
  for (left, right, swapped) in [(broad, narrow, false), (narrow, broad, true)] {
    let short = m12_compare(left, right, src="192.0.2.10", total=4, steps=2)
    assert_eq(short.verdict, Unknown)
    assert_eq(short.steps_used, 4)
    guard short.cells[1].evidence is StepBudget(Right, stop) else {
      fail("right side must be unfinished")
    }
    assert_eq(stop, if swapped { None } else { Some(fallback) })
    let report = m12_compare(
      left,
      right,
      src="192.0.2.10",
      total=5,
      steps=2,
      witness=m11_query(10, 65535).packet,
    )
    assert_eq(report.verdict, Different(1))
    assert_eq(report.steps_used, 5)
    assert_eq(report.cells.length(), 2)
    let cell = report.cells[1]
    assert_eq(cell.region.dport, @lib.PortRange::single(65535).unwrap())
    assert_eq(
      (cell.left_steps, cell.right_steps),
      if swapped {
        (2, 1)
      } else {
        (1, 2)
      },
    )
    guard cell.evidence is Both(l, r) else { fail("missing D3 witness") }
    let (hit, miss) = if swapped { (r, l) } else { (l, r) }
    assert_eq(hit.outcome, RuleVerdict(Accept))
    assert_eq(hit.stop_span, Some(@lib.SourceSpan::new(5, 1, 2)))
    assert_eq(miss.outcome, DefaultPolicy(Drop))
    assert_eq(miss.stop_span, Some(fallback))
    assert_eq(miss.steps[0].event, Skipped(Accept))
    assert_eq(miss.steps[1].event, EndOfChain)
  }
}

///|
test "M12.2 D3 only the right destination or source port cuts the domain" {
  for
    (condition, dst, sport, target, port) in [
      (
        "-d 255.255.255.255",
        "255.255.255.254/31",
        (42000, 42000),
        "255.255.255.255",
        42000,
      ),
      (
        "-p tcp --sport 65535",
        "198.51.100.20",
        (65534, 65535),
        "198.51.100.20",
        65535,
      ),
    ] {
    let witness = @lib.Packet::new(
      @lib.IpAddr::parse("192.0.2.10").unwrap(),
      @lib.IpAddr::parse(target).unwrap(),
      Tcp,
      port,
      443,
    ).unwrap()
    let report = m12_compare(
      empty_input,
      m11_text("-A INPUT \{condition} -j ACCEPT"),
      src="192.0.2.10",
      dst~,
      sport~,
      dport=(443, 443),
      regions=2,
      total=5,
      witness~,
    )
    assert_eq(report.verdict, Different(1))
    assert_eq(report.steps_used, 5)
    assert_eq(report.cells.length(), 2)
    guard report.cells[1].evidence is Both(l, r) else { fail("missing edge") }
    assert_eq(l.outcome, DefaultPolicy(Drop))
    assert_eq(r.outcome, RuleVerdict(Accept))
  }
}

///|
test "M12.2 replay preserves BOM CRLF counters and skipped out-of-domain steps" {
  let inserted = "\u{feff}\r\n" +
    inserted_input
    .replace(old="-I ", new="--insert ")
    .replace_all(old="\n", new="\r\n")
  let outside = m11_text("-A INPUT -p tcp --dport 22 -j ACCEPT")
  let report = m12_compare(
    inserted,
    outside,
    src="192.0.2.10",
    dport=(65534, 65535),
    regions=2,
    total=7,
    steps=2,
    witness=m11_query(10, 65535).packet,
  )
  assert_eq(report.verdict, Different(1))
  assert_eq(report.steps_used, 7)
  let cell = report.cells[1]
  guard cell.evidence is Both(l, r) else { fail("missing inserted rule") }
  assert_eq((cell.left_steps, cell.right_steps), (1, 2))
  assert_eq(l.outcome, RuleVerdict(Accept))
  assert_eq(l.stop_span, Some(@lib.SourceSpan::new(7, 7, 8)))
  assert_eq(r.outcome, DefaultPolicy(Drop))
  assert_eq(r.stop_span, Some(@lib.SourceSpan::new(2, 1, 6)))
  assert_eq(r.steps[0].span, @lib.SourceSpan::new(5, 1, 2))
  assert_eq(r.steps[0].event, Skipped(Accept))
}

///|
test "M12.2 a pending default is not a witness even at an exact budget tie" {
  let (a, b, _) = m11_example_texts()
  for limit in [1, 2] {
    let report = m12_compare(
      a,
      b,
      src="192.0.2.10",
      dport=(65533, 65533),
      regions=1,
      steps=limit,
      total=limit,
    )
    assert_eq(report.verdict, Unknown)
    assert_eq(report.steps_used, limit)
    let cell = report.cells[0]
    assert_eq((cell.left_steps, cell.right_steps), (limit, 0))
    match (limit, cell.evidence) {
      (1, StepLimit(Left, span)) =>
        assert_eq(span, @lib.SourceSpan::new(2, 1, 6))
      (2, StepBudget(Right, None)) => ()
      _ => fail("wrong side or reason at budget tie")
    }
  }
}

///|
test "M12.2 opposite defaults replay at index zero with exact budget bounds" {
  let allow = empty_input.replace(old="DROP", new="ACCEPT")
  for (regions, total, steps) in [(1, 2, 1), (256, 50000, 100000)] {
    let report = m12_compare(
      empty_input,
      allow,
      regions~,
      total~,
      steps~,
      witness=m11_query(10, 65533).packet,
    )
    assert_eq(report.verdict, Different(0))
    assert_eq(report.steps_used, 2)
    assert_eq(report.cells.length(), 1)
    guard report.cells[0].evidence is Both(l, r) else {
      fail("missing defaults")
    }
    assert_eq(l.outcome, DefaultPolicy(Drop))
    assert_eq(r.outcome, DefaultPolicy(Accept))
    assert_eq(l.stop_span, Some(@lib.SourceSpan::new(2, 1, 6)))
    assert_eq(r.stop_span, l.stop_span)
  }
}
