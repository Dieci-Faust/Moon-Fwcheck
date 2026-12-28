///|
/// Validated once by the caller and replayed unchanged on both policies.
pub(all) struct Query {
  packet : @lib.Packet
  chain : String
  max_steps : Int32
}

///|
pub struct Selection {
  priv policy : @lib.PolicyFile
  priv table : String
  index : Int32?
}

///|
/// A stale explicit index is a request error. A missing table requested by
/// name is a valid selection whose traces will stop at MissingTable.
pub fn select_table(
  policy : @lib.PolicyFile,
  table : String,
  index : Int32?,
) -> Selection? {
  let selected = match index {
    Some(i) => {
      guard policy.tables.get(i) is Some(t) && t.name == table else {
        return None
      }
      Some(i)
    }
    None => policy.tables.search_by(t => t.name == table)
  }
  guard selected is Some(i) && i > 0 else {
    return Some({ policy, table, index: selected, })
  }
  // trace_packet picks the first table by name. Give it the selected table
  // once, without ever swapping entries in the caller's array. PolicyFile
  // has no public constructor, so obtain a fresh table list from empty input.
  // Reuse the original table, including its parse flags and source spans.
  let view = if policy.is_ipv6 {
    @lib.parse_iptables_v6("").policy
  } else {
    @lib.parse_iptables_v4("").policy
  }
  view.tables.push(policy.tables[i])
  Some({ policy: view, table, index: selected, })
}

///|
pub fn Selection::trace(self : Selection, query : Query) -> @lib.TraceResult {
  @lib.trace_packet(
    self.policy,
    query.packet,
    self.table,
    query.chain,
    max_steps=query.max_steps,
  )
}

///|
#derive(Eq, Debug)
pub(all) enum Classification {
  Undecided
  VerdictChanged
  PathChanged
  Same
}

///|
pub fn Classification::to_string(self : Classification) -> String {
  match self {
    Undecided => "undecided"
    VerdictChanged => "verdictChanged"
    PathChanged => "pathChanged"
    Same => "same"
  }
}

///|
pub struct Pair {
  left : @lib.TraceResult
  right : @lib.TraceResult
  classification : Classification
  /// Zero-based index. At steps.length(), use that side's stop location.
  first_difference : Int32?
}

///|
fn first_difference(
  left : @lib.TraceResult,
  right : @lib.TraceResult,
) -> Int32? {
  let common = left.steps.length().min(right.steps.length())
  for i in 0..<common {
    let a = left.steps[i]
    let b = right.steps[i]
    if a.chain != b.chain || a.event != b.event {
      return Some(i)
    }
  }
  if left.steps.length() != right.steps.length() ||
    left.stop_chain != right.stop_chain ||
    left.outcome != right.outcome {
    Some(common)
  } else {
    None
  }
}

///|
fn verdict(outcome : @lib.TraceOutcome) -> @lib.TraceVerdict? {
  match outcome {
    RuleVerdict(v) | DefaultPolicy(v) => Some(v)
    _ => None
  }
}

///|
fn pair(left : @lib.TraceResult, right : @lib.TraceResult) -> Pair {
  let first_difference = first_difference(left, right)
  let classification = match (verdict(left.outcome), verdict(right.outcome)) {
    (None, _) | (_, None) => Undecided
    (Some(a), Some(b)) if a != b => VerdictChanged
    _ if first_difference is Some(_) => PathChanged
    _ => Same
  }
  { left, right, classification, first_difference, }
}

///|
/// Return no partial batch on overflow. One extra step distinguishes batch
/// overflow from a trace that ends exactly at its own per-packet limit.
pub fn compare(
  left : Selection,
  right : Selection,
  queries : Array[Query],
  max_total_steps~ : Int32,
) -> Array[Pair]? {
  let mut remaining = max_total_steps
  fn trace(side : Selection, query : Query) -> @lib.TraceResult? {
    let bounded = if query.max_steps > remaining {
      { ..query, max_steps: remaining + 1, }
    } else {
      query
    }
    let result = side.trace(bounded)
    remaining -= result.steps.length()
    if remaining < 0 {
      None
    } else {
      Some(result)
    }
  }
  let pairs = []
  for query in queries {
    guard trace(left, query) is Some(a) && trace(right, query) is Some(b) else {
      return None
    }
    pairs.push(pair(a, b))
  }
  Some(pairs)
}
