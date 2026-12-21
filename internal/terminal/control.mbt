///|
/// C0/C1 controls, Unicode line separators and bidirectional formatting marks
/// can make a terminal or log viewer display a different report.
pub fn is_control(c : Char) -> Bool {
  let n = c.to_int()
  n < 32 ||
  (n >= 127 && n <= 159) ||
  n == 0x00AD ||
  n == 0x034F ||
  n == 0x061C ||
  n == 0x180E ||
  (n >= 0x200B && n <= 0x200F) ||
  (n >= 0x2028 && n <= 0x202E) ||
  (n >= 0x2060 && n <= 0x2064) ||
  (n >= 0x2066 && n <= 0x206F) ||
  n == 0xFEFF ||
  (n >= 0xFFF9 && n <= 0xFFFB) ||
  (n >= 0xE0000 && n <= 0xE007F)
}
