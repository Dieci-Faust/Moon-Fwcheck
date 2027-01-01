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
  let lexer = IptablesLexer::new(input)
  let tokens : Array[Token] = []
  let errors : Array[LexError] = []
  while lexer.next_line() {
    tokens.append(lexer.tokens[:])
    errors.append(lexer.errors[:])
    if lexer.newline is Some(span) {
      tokens.push({ kind: Newline, span, })
    }
  }
  { tokens, errors, }
}

///|
/// A cursor into the original UTF-16 string. Tokens and errors belong to the
/// current line only. Consume any views before calling next_line again.
priv struct IptablesLexer {
  input : String
  mut cursor : Int32
  mut line : Int32
  tokens : Array[Token]
  errors : Array[LexError]
  mut newline : SourceSpan?
}

///|
fn IptablesLexer::new(input : String) -> IptablesLexer {
  { input, cursor: 0, line: 1, tokens: [], errors: [], newline: None, }
}

///|
/// Advance by one source character. Only a complete surrogate pair consumes
/// two code units. Syntax delimiters are all ASCII.
fn after_lex_char(input : String, i : Int32) -> Int32 {
  if input[i].is_leading_surrogate() &&
    i + 1 < input.length() &&
    input[i + 1].is_trailing_surrogate() {
    i + 2
  } else {
    i + 1
  }
}

///|
/// Skip blank and comment lines. A line containing only errors is still a
/// result, even at EOF. A physical terminator is kept separate for callers
/// collecting Newline tokens. Return false only after all results are read.
fn IptablesLexer::next_line(self : IptablesLexer) -> Bool {
  let input = self.input
  let n = input.length()
  let tokens = self.tokens
  let errors = self.errors
  // clear() alone keeps the removed strings alive in spare slots. Release
  // just the previous line, never walk the capacity of the longest line.
  tokens.fill({ kind: Newline, span: { line: 0, col: 0, len: 0, }, })
  tokens.clear()
  errors.clear()
  self.newline = None
  let mut i = self.cursor
  let mut line = self.line
  let mut col = 1
  let mut line_start = true
  while i < n {
    let c = input[i]
    if is_inline_space(c) {
      i += 1
      col += 1
      continue
    }
    if c == '\r' || c == '\n' {
      if c == '\r' && i + 1 < n && input[i + 1] == '\n' {
        i += 2
      } else {
        i += 1
      }
      if !line_start {
        self.newline = Some({ line, col, len: 1, })
        line += 1
        break
      }
      line += 1
      col = 1
      continue
    }
    if c == '#' && line_start {
      // No token or diagnostic can reference a column inside a comment.
      while i < n && input[i] != '\n' && input[i] != '\r' {
        i += 1
      }
      continue
    }
    let start_col = col
    if c == '[' || c == '"' {
      let close : UInt16 = if c == '[' { ']' } else { '"' }
      i += 1
      col += 1
      let mut chunk = i
      let mut escaped : StringBuilder? = None
      while i < n && input[i] != '\n' && input[i] != '\r' && input[i] != close {
        if c == '"' && input[i] == '\\' && i + 1 < n {
          let next = input[i + 1]
          // Escaping never consumes a physical line end. Copy only the
          // unescaped runs, and allocate a builder only on the first escape.
          if next != '\n' && next != '\r' {
            let sb = match escaped {
              Some(sb) => sb
              None => {
                let sb = StringBuilder::StringBuilder()
                escaped = Some(sb)
                sb
              }
            }
            sb.write_view(input[chunk:i])
            chunk = i + 1
            i = after_lex_char(input, chunk)
            col += 2
            continue
          }
        }
        i = after_lex_char(input, i)
        col += 1
      }
      let closed = i < n && input[i] == close
      if closed {
        i += 1
        col += 1
      }
      let span : SourceSpan = { line, col: start_col, len: col - start_col, }
      if closed {
        let tail = input[chunk:i - 1]
        let text = match escaped {
          None => tail.to_owned()
          Some(sb) => {
            sb.write_view(tail)
            sb.to_string()
          }
        }
        let kind : TokenKind = if c == '[' {
          Counter(text)
        } else {
          Quoted(text)
        }
        tokens.push({ kind, span, })
      } else if c == '[' {
        errors.push({
          message: "unterminated packet/byte counter starting with '['",
          span,
        })
      } else {
        errors.push({ message: "unterminated quoted string", span, })
      }
    } else if c == '!' {
      tokens.push({ kind: Bang, span: { line, col, len: 1, }, })
      i += 1
      col += 1
    } else {
      let declaration = line_start && (c == '*' || c == ':')
      let start = if declaration { i + 1 } else { i }
      // Consume at least one character, even for an empty declaration.
      i = after_lex_char(input, i)
      col += 1
      while i < n && !is_word_stop(input[i]) {
        i = after_lex_char(input, i)
        col += 1
      }
      let span : SourceSpan = { line, col: start_col, len: col - start_col, }
      if declaration && start == i {
        let message = if c == '*' {
          "empty table name after '*'"
        } else {
          "empty chain name after ':'"
        }
        errors.push({ message, span, })
      } else {
        let text = input[start:i].to_owned()
        let kind : TokenKind = if declaration {
          if c == '*' {
            TableHeader(text)
          } else {
            ChainDecl(text)
          }
        } else if c == '-' && text.length() >= 2 {
          Flag(text)
        } else {
          Word(text)
        }
        tokens.push({ kind, span, })
      }
    }
    line_start = false
  }
  self.cursor = i
  self.line = line
  !line_start
}

///|
/// Only space and horizontal tab separate fields. VT and FF are literal
/// argument data, including in unquoted comments. CR and LF end a line.
fn is_inline_space(c : UInt16) -> Bool {
  c == ' ' || c == '\t'
}

///|
/// A hash begins a comment only at the start of a line, never inside a word.
fn is_word_stop(c : UInt16) -> Bool {
  is_inline_space(c) || c == '\r' || c == '\n' || c == '"' || c == '['
}
