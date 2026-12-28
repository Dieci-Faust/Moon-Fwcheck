///|
/// C0/C1 controls, Unicode line separators and bidirectional formatting marks
/// can make a terminal or log viewer display a different report.
pub fn is_control(c : Char) -> Bool {
  let n = c.to_int()
  n < 32 ||
  (n >= 127 && n <= 159) ||
  n == 0x00A0 ||
  n == 0x00AD ||
  n == 0x034F ||
  (n >= 0x0600 && n <= 0x0605) ||
  n == 0x061C ||
  n == 0x06DD ||
  n == 0x070F ||
  n == 0x0890 ||
  n == 0x0891 ||
  n == 0x08E2 ||
  n == 0x115F ||
  n == 0x1160 ||
  n == 0x1680 ||
  n == 0x17B4 ||
  n == 0x17B5 ||
  n == 0x180E ||
  (n >= 0x2000 && n <= 0x200F) ||
  (n >= 0x2028 && n <= 0x202F) ||
  (n >= 0x205F && n <= 0x206F) ||
  n == 0x2800 ||
  n == 0x3000 ||
  n == 0x3164 ||
  n == 0x110BD ||
  n == 0x110CD ||
  (n >= 0x13430 && n <= 0x1343F) ||
  (n >= 0x1BCA0 && n <= 0x1BCA3) ||
  (n >= 0x1D173 && n <= 0x1D17A) ||
  (n >= 0xFDD0 && n <= 0xFDEF) ||
  (n >= 0xFE00 && n <= 0xFE0F) ||
  n == 0xFEFF ||
  n == 0xFFA0 ||
  (n >= 0xFFF0 && n <= 0xFFFB) ||
  (n >= 0xE0000 && n <= 0xE00FF) ||
  (n >= 0xE0100 && n <= 0xE01EF) ||
  (n & 0xFFFF) >= 0xFFFE
}

///|
/// Use visible escapes that remain text after a JSON round trip.
pub fn escape_controls(text : String) -> String {
  if !text.any(is_control) {
    return text
  }
  let clean = StringBuilder::StringBuilder()
  for c in text {
    if is_control(c) {
      clean.write_string("\\u{\{c.to_int().to_string(radix=16)}}")
    } else {
      clean.write_char(c)
    }
  }
  clean.to_string()
}
