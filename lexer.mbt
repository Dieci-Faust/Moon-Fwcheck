///|
/// 1-indexed source location (`line`, `col`, `len`) for precise diagnostics and SARIF reporting.
#derive(Eq, Debug)
pub struct SourceSpan {
  line : Int32
  col : Int32
  len : Int32
}

///|
/// Lexical token categories for `iptables-save` / `ip6tables-save` and CIDR ACL rulesets.
#derive(Eq, Debug)
pub(all) enum TokenKind {
  TableHeader(String)
  ChainDecl(String)
  Flag(String)
  Bang
  Counter(String)
  Quoted(String)
  Word(String)
  Newline
}

///|
/// A lexed token paired with its exact `SourceSpan`.
#derive(Eq, Debug)
pub struct Token {
  kind : TokenKind
  span : SourceSpan
}

///|
/// A lexical error with exact source coordinates (lexer recovers and keeps scanning).
#derive(Eq, Debug)
pub struct LexError {
  message : String
  span : SourceSpan
}

///|
/// Output of `lex_iptables`, containing both recovered tokens and all lexical errors.
#derive(Eq, Debug)
pub struct LexResult {
  tokens : Array[Token]
  errors : Array[LexError]
}

///|
/// Constructs a `SourceSpan` with 1-indexed `line`, `col`, and character length `len`.
pub fn SourceSpan::new(line : Int32, col : Int32, len : Int32) -> SourceSpan {
  { line, col, len, }
}

///|
/// Formats a `SourceSpan` as `"line:col"` for human-readable diagnostics.
pub fn SourceSpan::to_string(self : SourceSpan) -> String {
  "\{self.line}:\{self.col}"
}

///|
/// Tokenizes an `iptables-save` / `ip6tables-save` text stream with exact line/column spans.
/// Handles CRLF/LF newlines, `#` comments, `*table`, `:CHAIN`, `[pkt:byte]` counters,
/// quoted strings with escapes, `!` negation, and preserves IPv6 `::` / port `:1024` tokens.
pub fn lex_iptables(input : String) -> LexResult {
  let chars = input.to_array()
  let n = chars.length()
  let tokens : Array[Token] = []
  let errors : Array[LexError] = []
  let mut i = 0
  let mut line = 1
  let mut col = 1
  let mut line_start = true
  while i < n {
    let c = chars[i]
    if is_inline_space(c) {
      i += 1
      col += 1
      continue
    }
    if c == '\r' || c == '\n' {
      let nl_col = col
      if c == '\r' && i + 1 < n && chars[i + 1] == '\n' {
        i += 2
      } else {
        i += 1
      }
      if !line_start {
        tokens.push({ kind: Newline, span: { line, col: nl_col, len: 1, }, })
      }
      line += 1
      col = 1
      line_start = true
      continue
    }
    if c == '#' && line_start {
      while i < n && chars[i] != '\n' && chars[i] != '\r' {
        i += 1
        col += 1
      }
      continue
    }
    if c == '*' && line_start {
      let start_col = col
      i += 1
      col += 1
      let sb = StringBuilder::StringBuilder()
      while i < n && !is_word_stop(chars[i]) {
        sb.write_char(chars[i])
        i += 1
        col += 1
      }
      let name = sb.to_string()
      let span : SourceSpan = { line, col: start_col, len: col - start_col, }
      if name.length() == 0 {
        errors.push({ message: "empty table name after '*'", span, })
      } else {
        tokens.push({ kind: TableHeader(name), span, })
      }
      line_start = false
      continue
    }
    if c == ':' && line_start {
      let start_col = col
      i += 1
      col += 1
      let sb = StringBuilder::StringBuilder()
      while i < n && !is_word_stop(chars[i]) {
        sb.write_char(chars[i])
        i += 1
        col += 1
      }
      let name = sb.to_string()
      let span : SourceSpan = { line, col: start_col, len: col - start_col, }
      if name.length() == 0 {
        errors.push({ message: "empty chain name after ':'", span, })
      } else {
        tokens.push({ kind: ChainDecl(name), span, })
      }
      line_start = false
      continue
    }
    if c == '[' {
      let start_col = col
      i += 1
      col += 1
      let sb = StringBuilder::StringBuilder()
      let mut closed = false
      while i < n && chars[i] != '\n' && chars[i] != '\r' {
        if chars[i] == ']' {
          i += 1
          col += 1
          closed = true
          break
        }
        sb.write_char(chars[i])
        i += 1
        col += 1
      }
      let span : SourceSpan = { line, col: start_col, len: col - start_col, }
      if closed {
        tokens.push({ kind: Counter(sb.to_string()), span, })
      } else {
        errors.push({
          message: "unterminated packet/byte counter starting with '['",
          span,
        })
      }
      line_start = false
      continue
    }
    if c == '"' {
      let start_col = col
      i += 1
      col += 1
      let sb = StringBuilder::StringBuilder()
      let mut closed = false
      while i < n && chars[i] != '\n' && chars[i] != '\r' {
        if chars[i] == '\\' && i + 1 < n {
          let next = chars[i + 1]
          // A quoted backslash escapes one character. Physical line ends
          // must still terminate an unclosed quote and allow recovery.
          if next != '\n' && next != '\r' {
            sb.write_char(next)
            i += 2
            col += 2
            continue
          }
        }
        if chars[i] == '"' {
          i += 1
          col += 1
          closed = true
          break
        }
        sb.write_char(chars[i])
        i += 1
        col += 1
      }
      let span : SourceSpan = { line, col: start_col, len: col - start_col, }
      if closed {
        tokens.push({ kind: Quoted(sb.to_string()), span, })
      } else {
        errors.push({ message: "unterminated quoted string", span, })
      }
      line_start = false
      continue
    }
    if c == '!' {
      let span : SourceSpan = { line, col, len: 1, }
      tokens.push({ kind: Bang, span, })
      i += 1
      col += 1
      line_start = false
      continue
    }
    let start_col = col
    let sb = StringBuilder::StringBuilder()
    // Take the first ordinary character unconditionally. A future change to
    // word boundaries must never leave the cursor on a zero-length token.
    sb.write_char(c)
    i += 1
    col += 1
    while i < n && !is_word_stop(chars[i]) {
      sb.write_char(chars[i])
      i += 1
      col += 1
    }
    let text = sb.to_string()
    let span : SourceSpan = { line, col: start_col, len: col - start_col, }
    if c == '-' && text.length() >= 2 {
      tokens.push({ kind: Flag(text), span, })
    } else {
      tokens.push({ kind: Word(text), span, })
    }
    line_start = false
  }
  { tokens, errors, }
}

///|
/// Only space and horizontal tab separate fields. VT and FF are literal
/// argument data, including in unquoted comments. CR and LF end a line.
fn is_inline_space(c : Char) -> Bool {
  c == ' ' || c == '\t'
}

///|
/// A hash begins a comment only at the start of a line, never inside a word.
fn is_word_stop(c : Char) -> Bool {
  is_inline_space(c) || c == '\r' || c == '\n' || c == '"' || c == '['
}
