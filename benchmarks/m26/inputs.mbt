///|
// Each bit denotes one rule, in old then new order. These are the
// one-dimensional projections of rule conditions, not observed verdicts.
priv struct Sample {
  name : String
  axes : Array[Array[Span]]
  old : Array[Bool]
  current : Array[Bool]
  slots : (Int32, Int32)
  max_steps : Int32
}

///|
priv struct Span {
  lo : Int32
  hi : Int32
  mask : Int32
}

///|
// All callers supply consecutive intervals in increasing order.
fn append_span(spans : Array[Span], span : Span) -> Unit {
  let last = spans.length() - 1
  if last >= 0 && spans[last].mask == span.mask {
    spans[last] = { ..spans[last], hi: span.hi, }
  } else {
    spans.push(span)
  }
}

///|
fn axis(lo : Int32, hi : Int32, allowed : (Int32) -> Int32) -> Array[Span] {
  let spans = []
  for x in lo..<=hi {
    append_span(spans, { lo: x, hi: x, mask: allowed(x), })
  }
  spans
}

///|
fn samples() -> Array[Sample] {
  // In the four-axis sample rules 1 and 2 have identical conditions
  // across versions. Only the action of the second rule changes.
  fn singletons(x : Int32) -> Int32 {
    match x {
      1 => 0b0101
      6 => 0b1010
      _ => 0
    }
  }

  [
    {
      name: "ports",
      axes: [
        axis(0, 7, s => if s == 2 || s == 3 { 1 } else { 3 }),
        axis(21, 24, p => {
          match p {
            22 => 3
            24 => 2
            _ => 0
          }
        }),
      ],
      old: [true],
      current: [true],
      slots: (3, 4),
      max_steps: 37,
    },
    {
      name: "negated",
      axes: [
        axis(0, 7, s => if s < 4 { 5 } else if s == 6 { 10 } else { 0 }),
        axis(0, 7, singletons),
        axis(1000, 1007, p => singletons(p - 1000)),
        axis(2000, 2007, p => singletons(p - 2000)),
      ],
      old: [true, true],
      current: [true, false],
      slots: (10, 10),
      max_steps: 90,
    },
    {
      name: "bands",
      axes: [
        axis(0, 7, s => if s == 2 || s == 3 { 15 } else { 0 }),
        // Old: ACCEPT *, DROP 80. New: ACCEPT 80 or 82, DROP 80..82.
        axis(80, 83, p => {
          match p {
            80 => 0b1111
            81 => 0b1001
            82 => 0b1101
            _ => 0b0001
          }
        }),
      ],
      old: [true, false],
      current: [true, false],
      slots: (3, 5),
      max_steps: 59,
    },
  ]
}
