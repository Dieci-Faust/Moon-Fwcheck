///|
pub enum InputIssue {
  TooManyLines
  LineTooLong
  BareCr
  ContainsNul
}

///|
/// Scan the original UTF-8 bytes, including a leading BOM. Keep the content
/// below the observed 10239-byte read boundary in iptables-restore-translate.
/// Only LF and CRLF end a line. Neither counts toward its byte limit.
pub fn check_input(rules : Bytes, max_lines~ : Int32) -> InputIssue? {
  let mut lines = 0
  let mut start = 0
  for i, b in rules {
    if i == start {
      lines += 1
      if lines > max_lines {
        return Some(TooManyLines)
      }
    }
    match b {
      b'\n' => start = i + 1
      b'\r' =>
        if i + 1 == rules.length() || rules[i + 1] != b'\n' {
          return Some(BareCr)
        }
      0 => return Some(ContainsNul)
      _ if i - start >= 10238 => return Some(LineTooLong)
      _ => ()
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
