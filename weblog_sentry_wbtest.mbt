///|
fn has_rule(findings : Array[Finding], rule : String) -> Bool {
  let mut i = 0
  while i < findings.length() {
    if findings[i].rule == rule {
      return true
    }
    i = i + 1
  }
  false
}

///|
fn entry_of(line : String) -> LogEntry {
  match parse_line(line) {
    Some(entry) => entry
    None => abort("expected a parseable log line")
  }
}

///|
test "parse a combined log line" {
  let e = entry_of(
    "203.0.113.7 - frank [10/Oct/2026:13:55:36 +0800] \"GET /index.html HTTP/1.1\" 200 2326 \"https://example.com/\" \"Mozilla/5.0\"",
  )
  inspect(e.ip, content="203.0.113.7")
  inspect(e.time, content="10/Oct/2026:13:55:36 +0800")
  inspect(e.method, content="GET")
  inspect(e.path, content="/index.html")
  inspect(e.protocol, content="HTTP/1.1")
  inspect(e.status, content="200")
  inspect(e.bytes, content="2326")
  inspect(e.referer, content="https://example.com/")
  inspect(e.user_agent, content="Mozilla/5.0")
}

///|
test "malformed lines are rejected, not fatal" {
  inspect(parse_line("hello world").is_none(), content="true")
  inspect(parse_line("").is_none(), content="true")
  inspect(
    parse_line(
      "10.0.0.1 - - [25/Dec/2026:09:09:00 +0800] \"GET /x HTTP/1.1\" abc xyz",
    ).is_none(),
    content="true",
  )
  let (entries, malformed) = parse_lines([
    "10.0.0.1 - - [25/Dec/2026:09:00:00 +0800] \"GET / HTTP/1.1\" 200 10 \"-\" \"UA\"",
    "garbage", "",
  ])
  inspect(entries.length(), content="1")
  inspect(malformed, content="1")
}

///|
test "percent decoding and normalisation" {
  inspect(percent_decode("%2e%2e%2fetc%2fpasswd"), content="../etc/passwd")
  inspect(percent_decode("%41%42"), content="AB")
  inspect(percent_decode("100%zz"), content="100%zz")
  inspect(percent_decode("trailing%2"), content="trailing%2")
  // double-encoded traversal is caught after normalisation
  inspect(
    normalize_path("/%252e%252e%252fETC%252fPASSWD"),
    content="/../etc/passwd",
  )
  inspect(normalize_path("/a\\..\\b"), content="/a/../b")
}

///|
test "sql injection rule" {
  let e = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"GET /item?id=1%20UNION%20SELECT%20password HTTP/1.1\" 200 10 \"-\" \"Mozilla/5.0\"",
  )
  inspect(has_rule(check_entry(e), "sql-injection"), content="true")
}

///|
test "xss rule" {
  let e = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"GET /c?t=%3Cscript%3Ealert(1) HTTP/1.1\" 200 10 \"-\" \"Mozilla/5.0\"",
  )
  inspect(has_rule(check_entry(e), "xss"), content="true")
}

///|
test "path traversal rule" {
  let e = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"GET /static/%2e%2e%2fetc%2fpasswd HTTP/1.1\" 403 10 \"-\" \"Mozilla/5.0\"",
  )
  inspect(has_rule(check_entry(e), "path-traversal"), content="true")
}

///|
test "sensitive file probe rule" {
  let e = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"GET /.env HTTP/1.1\" 404 10 \"-\" \"Mozilla/5.0\"",
  )
  inspect(has_rule(check_entry(e), "sensitive-file-probe"), content="true")
}

///|
test "scanner user-agent rule" {
  let e = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"GET / HTTP/1.1\" 200 10 \"-\" \"sqlmap/1.8\"",
  )
  inspect(has_rule(check_entry(e), "scanner-user-agent"), content="true")
}

///|
test "dangerous and unusual methods" {
  let trace = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"TRACE / HTTP/1.1\" 405 0 \"-\" \"Mozilla/5.0\"",
  )
  inspect(has_rule(check_entry(trace), "dangerous-method"), content="true")
  let weird = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"FOOBAR / HTTP/1.1\" 400 0 \"-\" \"Mozilla/5.0\"",
  )
  inspect(has_rule(check_entry(weird), "unusual-method"), content="true")
}

///|
test "normal traffic produces no findings" {
  let e = entry_of(
    "192.168.1.10 - - [25/Dec/2026:09:00:00 +0800] \"GET /search?q=moonbit HTTP/1.1\" 200 8192 \"-\" \"Mozilla/5.0\"",
  )
  inspect(check_entry(e).length(), content="0")
}

///|
test "error burst aggregate rule" {
  let lines : Array[String] = []
  for i in 0..<8 {
    lines.push(
      "203.0.113.99 - - [25/Dec/2026:09:07:0" +
      i.to_string() +
      " +0800] \"POST /login HTTP/1.1\" 401 64 \"-\" \"Mozilla/5.0\"",
    )
  }
  let report = analyze(lines)
  inspect(has_rule(report.findings, "error-burst"), content="true")
  // below the threshold: no burst
  let small = analyze([lines[0], lines[1], lines[2]])
  inspect(has_rule(small.findings, "error-burst"), content="false")
}

///|
test "sample log end to end" {
  let report = analyze_text(sample_log)
  inspect(report.total, content="24")
  inspect(report.parsed, content="22")
  inspect(report.malformed, content="2")
  inspect(has_rule(report.findings, "sql-injection"), content="true")
  inspect(has_rule(report.findings, "xss"), content="true")
  inspect(has_rule(report.findings, "path-traversal"), content="true")
  inspect(has_rule(report.findings, "sensitive-file-probe"), content="true")
  inspect(has_rule(report.findings, "scanner-user-agent"), content="true")
  inspect(has_rule(report.findings, "error-burst"), content="true")
  inspect(has_rule(report.findings, "dangerous-method"), content="true")
  let tops = top_offenders(report, 1)
  inspect(tops.length(), content="1")
  inspect(tops[0].0, content="198.51.100.25")
}
