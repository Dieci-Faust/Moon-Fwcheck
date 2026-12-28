///|
// One accumulator per test group. Only record reports after all independent
// checks have passed. No count feeds back into the oracle or the budgets.
#derive(Default, @json.ToJson)
priv struct M13Results {
  mut equivalent : Int32
  mut complete_difference : Int32
  mut partial_difference : Int32
  mut unknown : Int32
  mut packets : Int32
  mut decided_packets : Int32
  mut changed_packets : Int32
  mut cells : Int32
  mut decided_cells : Int32
  mut changed_cells : Int32
  mut rectangles : Int32
  mut steps : Int32
}

///|
fn M13Results::record(
  self : M13Results,
  grid : M13Grid,
  report : ComparisonReport,
  assigned : Int32,
) -> Unit {
  // A RegionLimit rectangle may cover several unassigned cells. Count
  // those cells and their packets by owner, never by indexing that suffix.
  let mut complete = 0
  for i in 0..<assigned {
    if report.cells[i].evidence is Both(_, _) {
      complete += 1
      let row = grid.rows[grid.leaders[i]]
      if row.left != row.right {
        self.changed_cells += 1
      }
    }
  }
  for j, owner in grid.owners {
    if owner < assigned && report.cells[owner].evidence is Both(_, _) {
      self.decided_packets += 1
      if grid.rows[j].left != grid.rows[j].right {
        self.changed_packets += 1
      }
    }
  }
  match report.verdict {
    Equivalent => self.equivalent += 1
    Unknown => self.unknown += 1
    Different(_) =>
      if complete == grid.leaders.length() {
        self.complete_difference += 1
      } else {
        self.partial_difference += 1
      }
  }
  self.packets += grid.rows.length()
  self.cells += grid.leaders.length()
  self.decided_cells += complete
  self.rectangles += report.cells.length()
  self.steps += report.steps_used
}

///|
// Reports: equivalent, fully resolved difference, difference with unknowns,
// unknown. Packets and cells: total, decided, decided with different actions.
fn M13Results::check(
  self : M13Results,
  group : String,
  reports~ : (Int32, Int32, Int32, Int32),
  packets~ : (Int32, Int32, Int32),
  cells~ : (Int32, Int32, Int32),
  rectangles~ : Int32,
  steps~ : Int32,
) -> Unit raise {
  errdefer println(group)
  if @env.get_env_var("FWCHECK_M13_RESULTS") == Some("1") {
    let row : Json = {
      "group": Json::string(group),
      "counts": @json.to_json(self),
    }
    println(row.stringify())
  }
  assert_eq(
    (
      self.equivalent,
      self.complete_difference,
      self.partial_difference,
      self.unknown,
    ),
    reports,
  )
  assert_eq((self.packets, self.decided_packets, self.changed_packets), packets)
  assert_eq((self.cells, self.decided_cells, self.changed_cells), cells)
  assert_eq(self.rectangles, rectangles)
  assert_eq(self.steps, steps)
}
