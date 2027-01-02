///|
priv struct ReviewSide {
  mut violations : Int32
  mut first : Int32?
}

///|
// Only completed pairs are evidence, so both sides share the unknown count.
priv struct RangeReview {
  expect : String
  mut unknown : Int32
  left : ReviewSide
  right : ReviewSide
}

///|
fn range_review(value : Json?) -> RangeReview? raise RequestError {
  match value {
    None => None
    Some(String(expect)) if expect is ("ACCEPT" | "DROP" | "PRESERVE") =>
      Some({
        expect,
        unknown: 0,
        left: { violations: 0, first: None, },
        right: { violations: 0, first: None, },
      })
    _ => raise Invalid("expect 只接受 ACCEPT、DROP 或 PRESERVE")
  }
}

///|
fn ReviewSide::violate(self : ReviewSide, index : Int32, size : Int32) -> Unit {
  if self.first is None {
    self.first = Some(index)
  }
  self.violations += size
}

///|
fn RangeReview::observe(
  self : RangeReview,
  index : Int32,
  size : Int32,
  left : Bool,
  right : Bool,
) -> Unit {
  if self.expect == "PRESERVE" {
    if left != right {
      self.right.violate(index, size)
    }
  } else {
    let allow = self.expect == "ACCEPT"
    if left != allow {
      self.left.violate(index, size)
    }
    if right != allow {
      self.right.violate(index, size)
    }
  }
}

///|
fn ReviewSide::json(self : ReviewSide, unknown : Int32) -> Json {
  {
    "status": if self.violations > 0 {
      "VIOLATED"
    } else if unknown > 0 {
      "UNKNOWN"
    } else {
      "MET"
    },
    "violations": @json.to_json(self.violations),
    "first": self.first.map(@json.to_json).unwrap_or(Json::null()),
  }
}

///|
fn RangeReview::json(self : RangeReview) -> Json {
  {
    "expect": Json::string(self.expect),
    "unknown": @json.to_json(self.unknown),
    "left": if self.expect == "PRESERVE" {
      Json::null()
    } else {
      self.left.json(self.unknown)
    },
    "right": self.right.json(self.unknown),
  }
}
