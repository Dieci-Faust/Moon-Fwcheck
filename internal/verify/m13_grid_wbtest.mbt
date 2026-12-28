///|
priv struct M13Grid {
  rows : Array[M13Row]
  owners : Array[Int32]
  leaders : Array[Int32]
}

///|
// Scan the truth table on each axis. Adjacent and overlapping intervals
// in one rule's port set form a single run of true values.
fn m13_grid(sample : M13Case) -> M13Grid {
  let rows = sample.rows()
  let first = rows[0].point
  let last = rows[rows.length() - 1].point
  let widths = [
    (last.src - first.src).reinterpret_as_int() + 1,
    (last.dst - first.dst).reinterpret_as_int() + 1,
    last.sport - first.sport + 1,
    last.dport - first.dport + 1,
  ]
  let bands = widths.map(n => Array::make(n, 0))
  for model in [sample.left.model, sample.right.model] {
    for r in model.rules {
      let hits = [
        Array::makei(widths[0], i => {
          let ip = first.src + i.reinterpret_as_uint()
          r.src.0 <= ip && ip <= r.src.1
        }),
        Array::makei(widths[1], i => {
          let ip = first.dst + i.reinterpret_as_uint()
          r.dst.0 <= ip && ip <= r.dst.1
        }),
        Array::makei(widths[2], i => {
          let port = first.sport + i
          r.sports.any(p => p.0 <= port && port <= p.1)
        }),
        Array::makei(widths[3], i => {
          let port = first.dport + i
          r.dports.any(p => p.0 <= port && port <= p.1)
        }),
      ]
      // No possible packet, or a terminal rule for this entire side.
      if hits.any(axis => !axis.contains(true)) {
        continue
      }
      if hits.all(axis => !axis.contains(false)) {
        break
      }
      for axis, values in hits {
        for i in 1..<values.length() {
          if values[i] != values[i - 1] {
            bands[axis][i] = 1
          }
        }
      }
    }
  }
  // Prefix sums label contiguous runs. Append each label as one digit of
  // the cell number, with destination port varying fastest.
  let owners = Array::make(rows.length(), 0)
  let mut stride = rows.length()
  for band in bands {
    let width = band.length()
    stride /= width
    for i in 1..<width {
      band[i] += band[i - 1]
    }
    let radix = band[width - 1] + 1
    for i in 0..<rows.length() {
      owners[i] = owners[i] * radix + band[i / stride % width]
    }
  }
  let leaders = []
  for i, owner in owners {
    if owner == leaders.length() {
      leaders.push(i)
    }
  }
  { rows, owners, leaders, }
}

///|
test "M13.2 hand grids distinguish packet ordinals from cell indices" {
  let grids = m13_hand().map(pair => m13_grid(pair.0))
  assert_eq(grids.map(g => g.leaders.length()), [3, 3, 81, 108, 9, 5, 4, 16])
  let sparse = grids[4]
  assert_eq(sparse.leaders, [0, 2, 3, 10, 12, 13, 15, 17, 18])
  assert_eq(sparse.owners, [
    0, 0, 1, 2, 2, 0, 0, 1, 2, 2, 3, 3, 4, 5, 5, 6, 6, 7, 8, 8, 6, 6, 7, 8, 8,
  ])
  let row = sparse.rows[sparse.leaders[4]]
  assert_eq((row.point.sport, row.point.dport), (3, 65533))
  assert_eq((row.left, row.right), (Permit, Deny))
}
