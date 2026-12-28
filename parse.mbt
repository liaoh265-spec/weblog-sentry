///|
/// Parser for the Nginx/Apache "combined" log format:
///
///   IP - user [time] "METHOD path PROTOCOL" status bytes "referer" "user-agent"
///
/// The parser is deliberately tolerant: extra spaces are fine,
/// "-" placeholders are accepted, and anything that does not
/// look like a combined-log line returns None instead of raising,
/// so one corrupt line never kills a whole analysis run.

///|
/// Extract the next double-quoted field at or after `from`.
/// Returns (content, index just past the closing quote),
/// or ("", -1) when there is no complete quoted field.
fn quoted_field(s : String, from : Int32) -> (String, Int32) {
  let open = find_code(s, code_quote, from)
  if open < 0 {
    return ("", -1)
  }
  let close = find_code(s, code_quote, open + 1)
  if close < 0 {
    return ("", -1)
  }
  (slice(s, open + 1, close), close + 1)
}

///|
/// Parse one log line. Returns None for malformed lines.
pub fn parse_line(line : String) -> LogEntry? {
  let s = trim(line)
  if s.length() == 0 {
    return None
  }
  // IP: first whitespace-separated token.
  let first_space = find_code(s, code_space, 0)
  if first_space <= 0 {
    return None
  }
  let ip = slice(s, 0, first_space)
  // [time]
  let lb = find_code(s, code_lbracket, first_space)
  let rb = find_code(s, code_rbracket, first_space)
  if lb < 0 || rb <= lb {
    return None
  }
  let time = slice(s, lb + 1, rb)
  // "METHOD path PROTOCOL"
  let (request, after_request) = quoted_field(s, rb)
  if after_request < 0 {
    return None
  }
  let parts = split_space(request)
  if parts.length() < 2 {
    return None
  }
  let http_method = parts[0]
  let path = parts[1]
  let protocol = if parts.length() >= 3 { parts[2] } else { "" }
  // status bytes, between the request and the referer quote.
  let next_quote = find_code(s, code_quote, after_request)
  let middle = if next_quote < 0 {
    slice(s, after_request, s.length())
  } else {
    slice(s, after_request, next_quote)
  }
  let fields = split_space(middle)
  if fields.length() < 1 {
    return None
  }
  let status = parse_uint(fields[0], -1)
  if status < 100 || status > 599 {
    return None
  }
  let bytes = if fields.length() >= 2 { parse_uint(fields[1], 0) } else { 0 }
  // "referer" "user-agent" (both optional in the wild).
  let (referer, after_referer) = quoted_field(s, after_request)
  let user_agent = if after_referer >= 0 {
    quoted_field(s, after_referer).0
  } else {
    ""
  }
  Some({
    ip,
    time,
    http_method,
    path,
    protocol,
    status,
    bytes,
    referer,
    user_agent,
    raw: s,
  })
}

///|
/// Parse many lines, returning (entries, malformed_count).
/// Blank lines are ignored entirely (not counted as malformed).
pub fn parse_lines(lines : Array[String]) -> (Array[LogEntry], Int32) {
  let entries : Array[LogEntry] = []
  let mut malformed = 0
  let mut i = 0
  while i < lines.length() {
    if trim(lines[i]).length() > 0 {
      match parse_line(lines[i]) {
        Some(entry) => entries.push(entry)
        None => malformed = malformed + 1
      }
    }
    i = i + 1
  }
  (entries, malformed)
}
