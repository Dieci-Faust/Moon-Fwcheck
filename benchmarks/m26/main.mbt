///|
#derive(@json.ToJson)
priv struct Stop {
  steps : Int32
  result : (Int32, Bool)?
}

///|
// One step per visited rule and one for the default if reached.
// The fixed terminal rules start on line 3. Policy is on line 2.
fn trace(mask : Int32, actions : Array[Bool], fuel : Int32) -> Stop {
  for i, accept in actions {
    if i == fuel {
      return { steps: fuel, result: None, }
    }
    if (mask & (1 << i)) != 0 {
      return { steps: i + 1, result: Some((i + 3, accept)), }
    }
  }
  if fuel == actions.length() {
    { steps: fuel, result: None, }
  } else {
    { steps: actions.length() + 1, result: Some((2, false)), }
  }
}

///|
#derive(@json.ToJson)
priv struct Run {
  budget : Int32
  spent : Int32
  started : Int32
  complete : Int32
  same : Int32
  added : Int32
  lost : Int32
  unknown : Int32
  first_added : (Int32, Int32)?
  first_lost : (Int32, Int32)?
  visits : Array[(Stop, Stop)]
}

///|
// All unfinished cells (including a partially traced one) are the
// suffix starting at complete. Visit records never include a future step.
fn replay(sample : Sample, cells : Array[Cell], budget : Int32) -> Run {
  let mut remaining = budget
  let mut complete = 0
  let mut same = 0
  let mut added = 0
  let mut lost = 0
  let mut first_added = None
  let mut first_lost = None
  let visits = []
  for i, cell in cells {
    if remaining == 0 {
      break
    }
    let left = trace(cell.mask, sample.old, remaining)
    remaining -= left.steps
    let right = if remaining == 0 {
      Stop::{ steps: 0, result: None, }
    } else {
      trace(cell.mask >> sample.old.length(), sample.current, remaining)
    }
    remaining -= right.steps
    visits.push((left, right))
    guard left.result is Some((_, before)) && right.result is Some((_, after)) else {
      break
    }
    complete += 1
    let mut count = 1
    for pair in cell.bounds {
      count *= pair.1 - pair.0 + 1
    }
    if before == after {
      same += count
    } else if after {
      added += count
      if first_added is None {
        first_added = Some((i, budget - remaining))
      }
    } else {
      lost += count
      if first_lost is None {
        first_lost = Some((i, budget - remaining))
      }
    }
  }
  let mut total = 1
  for spans in sample.axes {
    total *= spans[spans.length() - 1].hi - spans[0].lo + 1
  }
  {
    budget,
    spent: budget - remaining,
    started: visits.length(),
    complete,
    same,
    added,
    lost,
    unknown: total - same - added - lost,
    first_added,
    first_lost,
    visits,
  }
}

///|
#derive(@json.ToJson)
priv struct Trial {
  sample : String
  axis_segments : Array[Int32]
  requested : String
  capacity : Int32?
  actual : String
  discarded : Work?
  build : Work
  cells : Array[Cell]
  runs : Array[Run]
}

///|
fn trial(sample : Sample, reverse : Bool, capacity : Int32?) -> Trial {
  let requested = if reverse { "P" } else { "S" }
  let attempt = empty_work()
  let (tree, actual, discarded, work) = match
    build(sample, reverse, capacity, attempt) {
    Some(tree) => (tree, requested, None, attempt)
    None => {
      // No representative has been charged. Start over with an unshared
      // source-first tree, retaining only the cost of the failed attempt.
      let retry = empty_work()
      let tree = build(sample, false, None, retry).unwrap()
      (tree, "S", Some(attempt), retry)
    }
  }
  let cells = expand(tree, sample.axes.length())
  let runs = []
  for budget in 0..<=(sample.max_steps + 1) {
    runs.push(replay(sample, cells, budget))
  }
  {
    sample: sample.name,
    axis_segments: sample.axes.map(spans => spans.length()),
    requested,
    capacity,
    actual,
    discarded,
    build: work,
    cells,
    runs,
  }
}

///|
fn main {
  for sample in samples() {
    for reverse in [false, true] {
      let limit = if reverse { sample.slots.1 } else { sample.slots.0 }
      for cap in [None, Some(limit), Some(limit - 1), Some(0)] {
        println(@json.to_json(trial(sample, reverse, cap)).stringify())
      }
    }
  }
}
