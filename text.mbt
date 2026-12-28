///|
/// Small string helpers built only on the most basic core operations,
/// so the library has zero dependencies.

// Character codes used by the parser (ASCII).
let code_space : Int32 = 32

///|
let code_tab : Int32 = 9

///|
let code_quote : Int32 = 34

///|
let code_lbracket : Int32 = 91

///|
let code_rbracket : Int32 = 93

///|
let code_percent : Int32 = 37

///|
let code_backslash : Int32 = 92

///|
let code_slash : Int32 = 47

///|
fn code_at(s : String, i : Int32) -> Int32 {
  s[i].to_int()
}

///|
fn slice(s : String, start : Int32, end : Int32) -> String {
  let len = s.length()
  let a = if start < 0 { 0 } else if start > len { len } else { start }
  let b = if end < a { a } else if end > len { len } else { end }
  s[a:b].to_owned()
}

///|
/// Index of the first occurrence of character `code` at or after
/// `from`, or -1 when absent.
fn find_code(s : String, code : Int32, from : Int32) -> Int32 {
  let mut i = if from < 0 { 0 } else { from }
  while i < s.length() {
    if code_at(s, i) == code {
      return i
    }
    i = i + 1
  }
  -1
}

///|
fn trim(s : String) -> String {
  let mut a = 0
  let mut b = s.length()
  while a < b && (code_at(s, a) == code_space || code_at(s, a) == code_tab) {
    a = a + 1
  }
  while b > a &&
        (code_at(s, b - 1) == code_space || code_at(s, b - 1) == code_tab) {
    b = b - 1
  }
  slice(s, a, b)
}

///|
/// Split on runs of spaces/tabs, dropping empty pieces.
fn split_space(s : String) -> Array[String] {
  let out : Array[String] = []
  let mut start = -1
  let mut i = 0
  while i <= s.length() {
    let is_sep = i == s.length() ||
      code_at(s, i) == code_space ||
      code_at(s, i) == code_tab
    if is_sep {
      if start >= 0 {
        out.push(slice(s, start, i))
        start = -1
      }
    } else if start < 0 {
      start = i
    }
    i = i + 1
  }
  out
}

///|
/// Split into lines on '\n', tolerating '\r\n'.
pub fn split_lines(text : String) -> Array[String] {
  let out : Array[String] = []
  let mut start = 0
  let mut i = 0
  while i <= text.length() {
    if i == text.length() || code_at(text, i) == 10 {
      let mut line = slice(text, start, i)
      if line.length() > 0 && code_at(line, line.length() - 1) == 13 {
        line = slice(line, 0, line.length() - 1)
      }
      out.push(line)
      start = i + 1
    }
    i = i + 1
  }
  out
}

///|
/// Parse a non-negative decimal integer; "-" and anything
/// non-numeric yield `fallback`.
fn parse_uint(s : String, fallback : Int32) -> Int32 {
  if s.length() == 0 {
    return fallback
  }
  let mut n = 0
  let mut i = 0
  while i < s.length() {
    let c = code_at(s, i)
    if c < 48 || c > 57 {
      return fallback
    }
    n = n * 10 + (c - 48)
    i = i + 1
  }
  n
}

///|
fn hex_value(code : Int32) -> Int32 {
  if code >= 48 && code <= 57 {
    code - 48
  } else if code >= 97 && code <= 102 {
    code - 87
  } else if code >= 65 && code <= 70 {
    code - 55
  } else {
    -1
  }
}

///|
/// Percent-decode a string once: "%2e%2e%2f" becomes "../".
/// Invalid or truncated escapes are kept literally.
/// Only ASCII results are materialised; bytes >= 0x80 are kept
/// as their Latin-1 code point, which is enough for pattern
/// matching on paths (attack signatures are ASCII).
pub fn percent_decode(s : String) -> String {
  let mut out = ""
  let mut i = 0
  while i < s.length() {
    if code_at(s, i) == code_percent && i + 2 < s.length() {
      let hi = hex_value(code_at(s, i + 1))
      let lo = hex_value(code_at(s, i + 2))
      if hi >= 0 && lo >= 0 {
        out = out + (hi * 16 + lo).unsafe_to_char().to_string()
        i = i + 3
      } else {
        out = out + slice(s, i, i + 1)
        i = i + 1
      }
    } else {
      out = out + slice(s, i, i + 1)
      i = i + 1
    }
  }
  out
}

///|
/// Normalise a string for rule matching: percent-decode twice
/// (catches double-encoded attacks such as %252e%252e%252f),
/// fold backslashes to slashes, turn SQL comment separators
/// (/* ... */) and other whitespace (tab, CR, LF, VT, FF) into
/// single spaces, collapse runs of spaces, and lower-case.
///
/// When `plus_as_space` is false, '+' is only treated as a space
/// after the first '?' (the query string, where '+' is the
/// form-encoding for a space); in the path part '+' stays a
/// literal plus, so /files/a+b.txt is not mangled. When true
/// (used for user-agent values, which have no path/query split),
/// every '+' becomes a space.
fn normalize_for_match(s : String, plus_as_space : Bool) -> String {
  let decoded = percent_decode(percent_decode(s))
  let mut out = ""
  let mut i = 0
  let mut in_query = false
  let mut last_was_space = false
  while i < decoded.length() {
    let c = code_at(decoded, i)
    // SQL comment separator: /* ... */ counts as whitespace,
    // so union/**/select and union/*x*/select match "union select".
    if c == code_slash &&
      i + 1 < decoded.length() &&
      code_at(decoded, i + 1) == 42 {
      let mut j = i + 2
      let mut closed = -1
      while j + 1 < decoded.length() {
        if code_at(decoded, j) == 42 && code_at(decoded, j + 1) == code_slash {
          closed = j
          j = decoded.length()
        } else {
          j = j + 1
        }
      }
      if closed >= 0 {
        if !last_was_space {
          out = out + " "
          last_was_space = true
        }
        i = closed + 2
      } else {
        out = out + slice(decoded, i, i + 1)
        last_was_space = false
        i = i + 1
      }
    } else if c == code_space ||
      c == code_tab ||
      c == 10 ||
      c == 11 ||
      c == 12 ||
      c == 13 {
      if !last_was_space {
        out = out + " "
        last_was_space = true
      }
      i = i + 1
    } else if c == 43 && (plus_as_space || in_query) {
      // '+' as form-encoded space (query string / user-agent)
      if !last_was_space {
        out = out + " "
        last_was_space = true
      }
      i = i + 1
    } else if c == code_backslash {
      out = out + "/"
      last_was_space = false
      i = i + 1
    } else {
      if c == 63 {
        in_query = true
      }
      out = out + slice(decoded, i, i + 1)
      last_was_space = false
      i = i + 1
    }
  }
  out.to_lower()
}

///|
/// Normalise a request path (with query string) for rule
/// matching. See normalize_for_match for the exact rules;
/// '+' is a space only inside the query part.
pub fn normalize_path(path : String) -> String {
  normalize_for_match(path, false)
}

///|
/// True when `haystack` contains any of `needles`;
/// returns the first needle that matched, or "".
fn first_match(haystack : String, needles : Array[String]) -> String {
  let mut i = 0
  while i < needles.length() {
    if haystack.contains(needles[i]) {
      return needles[i]
    }
    i = i + 1
  }
  ""
}
