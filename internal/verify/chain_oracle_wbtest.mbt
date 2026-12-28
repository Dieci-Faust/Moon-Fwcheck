///|
// Fixed IPv4 TCP tuple except for dport. Each entry gives the declaration
// line, then (line, low port, high port, action) for the rules in that chain.
// Only enum tags are shared with the tracer. No parsing or production calls.
type OracleChains = Map[
  String,
  (Int32, Array[(Int32, Int32, Int32, @lib.PolicyAction)]),
]

///|
#derive(Eq, Debug)
priv struct ChainPath {
  steps : Array[(String, Int32, @lib.TraceEvent)]
  outcome : @lib.TraceOutcome
  stop : (String, Int32)
}

///|
// Evaluate the entire path before imposing either step limit. Recursion
// supplies the call stack. None returns to the nearest Jump, including
// when several Gotos sit between that Jump and the end of a chain.
fn chain_path(chains : OracleChains, port : Int32) -> ChainPath {
  let steps = []
  fn visit(
    name : String,
    active : Array[String],
  ) -> (@lib.TraceOutcome, String, Int32)? {
    let (declaration, rules) = chains[name]
    for rule in rules {
      let (line, lo, hi, action) = rule
      if port < lo || port > hi {
        steps.push((name, line, @lib.TraceEvent::Skipped(action)))
        continue
      }
      steps.push((name, line, @lib.TraceEvent::Matched(action)))
      match action {
        Accept => return Some((RuleVerdict(Accept), name, line))
        Return => return None
        Jump(target) | Goto(target) => {
          if active.contains(target) {
            return Some((Loop(target), name, line))
          }
          let stop = visit(target, active + [target])
          if action is Goto(_) || stop is Some(_) {
            return stop
          }
        }
        _ => abort("unexpected oracle instruction")
      }
    }
    steps.push((name, declaration, @lib.TraceEvent::EndOfChain))
    None
  }
  let (outcome, name, line) = visit("INPUT", ["INPUT"]).unwrap_or(
    (DefaultPolicy(Drop), "INPUT", chains["INPUT"].0),
  )
  { steps, outcome, stop: (name, line), }
}

///|
fn check_chain_trace(
  result : Check,
  path : ChainPath,
  limit : Int32,
) -> Status raise {
  let trace = result.trace
  let n = path.steps.length().min(limit)
  assert_eq((trace.table, trace.entry_chain), ("filter", "INPUT"))
  assert_eq(trace.steps.length(), n)
  for i, step in trace.steps {
    assert_eq((step.chain, step.span.line, step.event), path.steps[i])
  }
  let (outcome, stop) = if n < path.steps.length() {
    let (name, line, _) = path.steps[n]
    (@lib.TraceOutcome::StepLimit, (name, line))
  } else {
    (path.outcome, path.stop)
  }
  assert_eq(trace.outcome, outcome)
  assert_eq((trace.stop_chain, trace.stop_span.unwrap().line), stop)
  let (actual, status) : (@lib.TraceVerdict?, Status) = match outcome {
    RuleVerdict(Accept) => (Some(Accept), Violated)
    DefaultPolicy(Drop) => (Some(Drop), Satisfied)
    _ => (None, Undecided)
  }
  assert_eq((result.actual, result.status), (actual, status))
  status
}

///|
// Permit any refinement of a uniform path. Validate every port and
// charge only the first one in each assigned interval, using oracle costs.
fn check_chain_ranges(
  text : String,
  chains : OracleChains,
  costs : Array[Int32],
  actions : String,
) -> Unit raise {
  let paths = Array::makei(costs.length(), port => chain_path(chains, port))
  assert_eq(paths.map(p => p.steps.length()), costs)
  let actual = StringBuilder()
  for path in paths {
    actual.write_char(
      match path.outcome {
        RuleVerdict(Accept) => 'A'
        DefaultPolicy(Drop) => 'D'
        Loop("X") => '?'
        _ => fail("unexpected full path")
      },
    )
  }
  assert_eq(actual.to_string(), actions)
  let policy = m11_policy(text)
  let base = ssh_range(0, paths.length() - 1)
  let request = {
    ..base,
    region: {
      ..base.region,
      src: @lib.IpRange::parse_cidr("192.0.2.1").unwrap(),
    },
  }
  let mut peak = 0
  let mut total = 0
  for n in costs {
    peak = peak.max(n)
    total += n
  }
  let budgets = [(0, peak, 0), (2, 2, 3), (2, 2, 4)]
  for slots in 0..<=paths.length() {
    budgets.push((slots, peak, total))
  }
  for limit in 1..<peak {
    budgets.push((paths.length(), limit, total))
  }
  for fuel in 0..<total {
    budgets.push((paths.length(), peak, fuel))
  }
  for budget in budgets {
    let (slots, limit, fuel) = budget
    errdefer println("slots=\{slots} steps=\{limit} fuel=\{fuel}")
    let check = verify_ranges(
        policy,
        [{ ..request, max_steps: limit, }],
        max_regions=slots,
        max_total_steps=fuel,
      )[0]
    let mut remaining = fuel
    let mut next = 0
    let mut first = None
    let mut unknown = false
    for i, part in check.regions {
      let ports = part.region.dport
      assert_eq(part.region, { ..request.region, dport: ports, })
      assert_eq(ports.start, next)
      assert_true(ports.start <= ports.end && ports.end < paths.length())
      next = ports.end + 1
      if fuel == 0 {
        assert_eq(part.region, request.region)
        assert_true(part.evidence is StepBudget)
        unknown = true
        continue
      }
      if i >= slots {
        assert_true(part.evidence is RegionLimit)
        unknown = true
        continue
      }
      let path = paths[ports.start]
      for port in ports.start..<=ports.end {
        errdefer println("dport=\{port}")
        assert_eq(paths[port], path)
      }
      let cost = path.steps.length().min(limit)
      if remaining < cost {
        assert_true(part.evidence is StepBudget)
        remaining = 0
        unknown = true
        continue
      }
      remaining -= cost
      guard part.evidence is Traced(result) else { fail("missing chain trace") }
      assert_eq(result.trace.packet, m13_chain_packet(ports.start))
      match check_chain_trace(result, path, limit) {
        Violated => if first is None { first = Some(i) }
        Undecided => unknown = true
        Satisfied => ()
      }
    }
    assert_eq(next, paths.length())
    assert_eq(check.counterexample, first)
    assert_eq(
      check.proof(),
      if first is Some(_) {
        Violated
      } else if unknown {
        Unknown
      } else {
        Proven
      },
    )
  }
}

///|
test "Chain oracle propagates both inputs through a shared descendant" {
  let text =
    #|*filter
    #|:INPUT DROP
    #|:A -
    #|:B -
    #|:X -
    #|:Y -
    #|-A INPUT -p tcp --dport 0:1 -j A
    #|-A INPUT -p tcp --dport 2:3 -j B
    #|-A A -j X
    #|-A B -j X
    #|-A X -j Y
    #|-A Y -p tcp --dport 1 -j ACCEPT
    #|-A Y -p tcp --dport 3 -j ACCEPT
    #|COMMIT
  check_chain_ranges(
    text,
    {
      "INPUT": (2, [(7, 0, 1, Jump("A")), (8, 2, 3, Jump("B"))]),
      "A": (3, [(9, 0, 3, Jump("X"))]),
      "B": (4, [(10, 0, 3, Jump("X"))]),
      "X": (5, [(11, 0, 3, Jump("Y"))]),
      "Y": (6, [(12, 1, 1, Accept), (13, 3, 3, Accept)]),
    },
    [10, 4, 10, 6],
    "DADA",
  )
}

///|
test "Chain oracle distinguishes jump, goto, returns, loops and later reentry" {
  let text =
    #|*filter
    #|:INPUT DROP
    #|:X -
    #|:Y -
    #|-A INPUT -j X
    #|-A INPUT -p tcp --dport 5:6 -j Y
    #|-A INPUT -p tcp --dport 7 -j ACCEPT
    #|-A X -p tcp --dport 0:2 -j Y
    #|-A X -p tcp --dport 3:7 -g Y
    #|-A X -j ACCEPT
    #|-A Y -p tcp --dport 2:3 -j RETURN
    #|-A Y -p tcp --dport 4 -g X
    #|COMMIT
  // 0,1 and 5,6 share paths. Only port 4 loops. For ports 5 and 6
  // the first return must release Y before INPUT calls it again.
  check_chain_ranges(
    text,
    {
      "INPUT": (
        2,
        [(5, 0, 7, Jump("X")), (6, 5, 6, Jump("Y")), (7, 7, 7, Accept)],
      ),
      "X": (3, [(8, 0, 2, Jump("Y")), (9, 3, 7, Goto("Y")), (10, 0, 7, Accept)]),
      "Y": (4, [(11, 2, 3, Return), (12, 4, 4, Goto("X"))]),
    },
    [7, 7, 5, 7, 5, 12, 12, 8],
    "AAAD?DDA",
  )
}
