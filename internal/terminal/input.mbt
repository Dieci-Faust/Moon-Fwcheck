///|
pub enum InputIssue {
  TooManyLines
  LineTooLong
  ContainsNul
}

///|
/// Inspect decoded text after the caller's byte limit and BOM handling.
/// Count CRLF as one break and a final newline as part of the preceding line.
pub fn check_input(rules : String, max_lines~ : Int32) -> InputIssue? {
  let mut lines = 0
  let mut width = 0
  let mut prev_cr = false
  for c in rules {
    if c == '\n' && prev_cr {
      prev_cr = false
      continue
    }
    if width == 0 {
      lines += 1
      if lines > max_lines {
        return Some(TooManyLines)
      }
    }
    prev_cr = c == '\r'
    match c {
      '\r' | '\n' => width = 0
      '\u0000' => return Some(ContainsNul)
      _ if width == 16384 => return Some(LineTooLong)
      _ => width += 1
    }
  }
  None
}

///|
pub enum NameIssue {
  NameTooLong
  InvalidCharacter
}

///|
/// Length takes precedence even when an earlier character is invalid.
pub fn check_name(name : String) -> NameIssue? {
  if name.char_length_ge(129) {
    Some(NameTooLong)
  } else if name.any(c => c == ' ' || is_control(c)) {
    Some(InvalidCharacter)
  } else {
    None
  }
}
