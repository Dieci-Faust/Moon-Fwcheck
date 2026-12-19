///|
/// C0/C1 controls, Unicode line separators and bidirectional formatting marks
/// can make a terminal or log viewer display a different report.
pub fn is_control(c : Char) -> Bool {
  let n = c.to_int()
  n < 32 ||
  (n >= 127 && n <= 159) ||
  n == 0x061C ||
  n == 0x200E ||
  n == 0x200F ||
  (n >= 0x2028 && n <= 0x202E) ||
  (n >= 0x2066 && n <= 0x2069)
}
