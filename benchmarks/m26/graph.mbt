///|
#derive(@json.ToJson)
priv struct Work {
  mut nodes : Int32
  mut scans : Int32
  mut leaves : Int32
  mut probes : Int32
  mut hits : Int32
}

///|
fn empty_work() -> Work {
  { nodes: 0, scans: 0, leaves: 0, probes: 0, hits: 0, }
}

///|
priv enum Tree {
  Leaf(Int32)
  Split(Int32, Array[(Int32, Int32, Tree)])
}

///|
// Prefix intervals never enter the cache. Within one sample and order,
// depth fixes the remaining axes. The surviving rule bits then determine
// every suffix. The cache is private to this single construction attempt.
fn build(
  sample : Sample,
  reverse : Bool,
  capacity : Int32?,
  work : Work,
) -> Tree? {
  let memo : Map[(Int32, Int32), Tree] = Map([])
  let n = sample.axes.length()
  fn descend(depth : Int32, mask : Int32) -> Tree? {
    if depth == n {
      work.leaves += 1
      return Some(Leaf(mask))
    }
    let key = (depth, mask)
    if capacity is Some(limit) {
      work.probes += 1
      if memo.get(key) is Some(tree) {
        work.hits += 1
        return Some(tree)
      }
      // Include unfinished ancestors. A child always has greater depth.
      if work.nodes == limit {
        return None
      }
    }
    work.nodes += 1
    let index = if reverse { n - depth - 1 } else { depth }
    let spans = []
    for span in sample.axes[index] {
      work.scans += 1
      append_span(spans, { ..span, mask: span.mask & mask, })
    }
    let children = []
    for span in spans {
      guard descend(depth + 1, span.mask) is Some(child) else { return None }
      children.push((span.lo, span.hi, child))
    }
    let tree = Split(index, children)
    if capacity is Some(_) {
      memo[key] = tree
    }
    Some(tree)
  }

  descend(0, (1 << (sample.old.length() + sample.current.length())) - 1)
}

///|
#derive(@json.ToJson)
priv struct Cell {
  bounds : Array[(Int32, Int32)]
  mask : Int32
}

///|
// Keep coordinates in natural order even when visiting in reverse.
// Each incoming edge to a shared subtree needs its own fresh boxes.
fn expand(tree : Tree, dimensions : Int32) -> Array[Cell] {
  let bounds = Array::make(dimensions, (0, 0))
  let cells = []
  fn walk(node : Tree) -> Unit {
    match node {
      Leaf(mask) => cells.push({ bounds: bounds.copy(), mask, })
      Split(index, edges) =>
        for edge in edges {
          bounds[index] = (edge.0, edge.1)
          walk(edge.2)
        }
    }
  }

  walk(tree)
  cells
}
