///|
/// Severity level for static analysis diagnostics (`FW001`–`FW008`).
#derive(Eq, Debug)
pub(all) enum Severity {
  Error
  Warning
  Info
}

///|
/// Formats a `Severity` into its canonical lowercase string (`"error"`, `"warning"`, `"info"`).
pub fn Severity::to_string(self : Severity) -> String {
  match self {
    Error => "error"
    Warning => "warning"
    Info => "info"
  }
}

///|
/// Structured static-analysis finding reusable by topology, rule analysis, and Text/JSON/SARIF reporters.
#derive(Eq, Debug)
pub struct Diagnostic {
  code : String
  severity : Severity
  table : String
  chain : String
  line : Int32
  span : SourceSpan
  related_line : Int32?
  related_span : SourceSpan?
  message : String
}

///|
/// Constructs a `Diagnostic` record with exact primary and optional related source spans.
pub fn Diagnostic::new(
  code : String,
  severity : Severity,
  table : String,
  chain : String,
  line : Int32,
  span : SourceSpan,
  related_line : Int32?,
  related_span : SourceSpan?,
  message : String,
) -> Diagnostic {
  {
    code,
    severity,
    table,
    chain,
    line,
    span,
    related_line,
    related_span,
    message,
  }
}

///|
/// Formats a `Diagnostic` into a compact single-line human-readable summary.
pub fn Diagnostic::to_string(self : Diagnostic) -> String {
  let sev = self.severity.to_string()
  let rel = match self.related_line {
    Some(rl) => " (related: line \{rl})"
    None => ""
  }
  "[\{self.code}] \{sev} (*\{self.table}/\{self.chain} line \{self.line}): \{self.message}\{rel}"
}
