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
  inspect(e.http_method, content="GET")
  inspect(e.path, content="/index.html")
  inspect(e.protocol, content="HTTP/1.1")
  inspect(e.status, content="200")
  inspect(e.bytes, content="2326")
  inspect(e.referer, content="https://example.com/")
  inspect(e.user_agent, content="Mozilla/5.0")
}

///|
test "malformed lines are rejected, not fatal" {
  inspect(parse_line("hello world") is None, content="true")
  inspect(parse_line("") is None, content="true")
  inspect(
    parse_line(
      "10.0.0.1 - - [25/Dec/2026:09:09:00 +0800] \"GET /x HTTP/1.1\" abc xyz",
    )
    is None,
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

///|
test "server error cluster aggregate rule" {
  let lines : Array[String] = []
  for i in 0..<5 {
    lines.push(
      "203.0.113.77 - - [25/Dec/2026:09:11:0" +
      i.to_string() +
      " +0800] \"GET /api/data HTTP/1.1\" 500 64 \"-\" \"Mozilla/5.0\"",
    )
  }
  let report = analyze(lines)
  inspect(has_rule(report.findings, "server-error-cluster"), content="true")
  // below the default threshold of 5: no cluster
  let small = analyze([lines[0], lines[1], lines[2], lines[3]])
  inspect(has_rule(small.findings, "server-error-cluster"), content="false")
  // 5xx from different IPs do not aggregate into one cluster
  let spread = analyze([
    "203.0.113.1 - - [25/Dec/2026:09:11:00 +0800] \"GET /api HTTP/1.1\" 502 64 \"-\" \"Mozilla/5.0\"",
    "203.0.113.2 - - [25/Dec/2026:09:11:01 +0800] \"GET /api HTTP/1.1\" 502 64 \"-\" \"Mozilla/5.0\"",
    "203.0.113.3 - - [25/Dec/2026:09:11:02 +0800] \"GET /api HTTP/1.1\" 503 64 \"-\" \"Mozilla/5.0\"",
    "203.0.113.4 - - [25/Dec/2026:09:11:03 +0800] \"GET /api HTTP/1.1\" 503 64 \"-\" \"Mozilla/5.0\"",
    "203.0.113.5 - - [25/Dec/2026:09:11:04 +0800] \"GET /api HTTP/1.1\" 504 64 \"-\" \"Mozilla/5.0\"",
  ])
  inspect(has_rule(spread.findings, "server-error-cluster"), content="false")
}

///|
test "findings_by_rule groups and sorts by severity" {
  let report = analyze_text(sample_log)
  let groups = findings_by_rule(report)
  // every finding is counted exactly once across the groups
  let mut total = 0
  let mut i = 0
  while i < groups.length() {
    total = total + groups[i].2
    i = i + 1
  }
  inspect(total, content=report.findings.length().to_string())
  // the only critical rule sorts first
  inspect(groups[0].0, content="sql-injection")
  inspect(groups[0].1, content="critical")
  inspect(groups[0].2, content="2")
  // sensitive-file-probe is the most frequent rule in the sample
  let mut probe_count = 0
  let mut j = 0
  while j < groups.length() {
    if groups[j].0 == "sensitive-file-probe" {
      probe_count = groups[j].2
      inspect(groups[j].1, content="medium")
    }
    j = j + 1
  }
  inspect(probe_count, content="4")
  // no findings -> no groups
  let clean = analyze([
    "192.168.1.10 - - [25/Dec/2026:09:00:00 +0800] \"GET / HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0\"",
  ])
  inspect(findings_by_rule(clean).length(), content="0")
}

///|
test "render_report summarises findings" {
  let report = analyze_text(sample_log)
  let text = render_report(report)
  inspect(text.contains("=== weblog-sentry report ==="), content="true")
  inspect(text.contains("lines: 24  parsed: 22  malformed: 2"), content="true")
  inspect(text.contains("-- findings by rule --"), content="true")
  inspect(text.contains("sql-injection"), content="true")
  inspect(text.contains("-- top offending IPs --"), content="true")
  inspect(text.contains("198.51.100.25"), content="true")
  inspect(text.contains("-- details --"), content="true")
  // clean traffic renders the empty-state message instead
  let clean = analyze([
    "192.168.1.10 - - [25/Dec/2026:09:00:00 +0800] \"GET / HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0\"",
  ])
  let clean_text = render_report(clean)
  inspect(clean_text.contains("findings: 0"), content="true")
  inspect(
    clean_text.contains("No suspicious activity detected."),
    content="true",
  )
}

///|
test "analyze_with_config honours custom thresholds" {
  let lines = [
    "203.0.113.55 - - [25/Dec/2026:09:12:00 +0800] \"POST /login HTTP/1.1\" 401 64 \"-\" \"Mozilla/5.0\"",
    "203.0.113.55 - - [25/Dec/2026:09:12:01 +0800] \"POST /login HTTP/1.1\" 401 64 \"-\" \"Mozilla/5.0\"",
    "203.0.113.55 - - [25/Dec/2026:09:12:02 +0800] \"POST /login HTTP/1.1\" 403 64 \"-\" \"Mozilla/5.0\"",
    "203.0.113.55 - - [25/Dec/2026:09:12:03 +0800] \"GET /api HTTP/1.1\" 503 64 \"-\" \"Mozilla/5.0\"",
    "203.0.113.55 - - [25/Dec/2026:09:12:04 +0800] \"GET /api HTTP/1.1\" 503 64 \"-\" \"Mozilla/5.0\"",
  ]
  // default thresholds (8 / 5) are not reached
  let by_default = analyze(lines)
  inspect(has_rule(by_default.findings, "error-burst"), content="false")
  inspect(
    has_rule(by_default.findings, "server-error-cluster"),
    content="false",
  )
  // lowered thresholds (3 / 2) trigger both aggregate rules
  let config = { error_burst_threshold: 3, server_error_threshold: 2, }
  let custom = analyze_with_config(lines, config)
  inspect(has_rule(custom.findings, "error-burst"), content="true")
  inspect(has_rule(custom.findings, "server-error-cluster"), content="true")
  inspect(custom.parsed, content="5")
  inspect(custom.malformed, content="0")
}

///|
fn count_rule(findings : Array[Finding], rule : String) -> Int32 {
  let mut n = 0
  let mut i = 0
  while i < findings.length() {
    if findings[i].rule == rule {
      n = n + 1
    }
    i = i + 1
  }
  n
}

///|
test "sqli separator bypasses are normalised" {
  // '+' is a form-encoded space inside the query string
  let plus = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"GET /item?id=1+union+select+password HTTP/1.1\" 200 10 \"-\" \"Mozilla/5.0\"",
  )
  inspect(has_rule(check_entry(plus), "sql-injection"), content="true")
  // tab (%09) as the separator
  let tab = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"GET /item?id=1%09union%09select%09password HTTP/1.1\" 200 10 \"-\" \"Mozilla/5.0\"",
  )
  inspect(has_rule(check_entry(tab), "sql-injection"), content="true")
  // SQL comment as the separator
  let comment = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"GET /item?id=1/**/union/**/select/**/password HTTP/1.1\" 200 10 \"-\" \"Mozilla/5.0\"",
  )
  inspect(has_rule(check_entry(comment), "sql-injection"), content="true")
  // '+' in the path part stays a literal plus, not a space
  inspect(
    normalize_path("/files/a+b.txt?q=hello+world"),
    content="/files/a+b.txt?q=hello world",
  )
  let normal = entry_of(
    "192.168.1.10 - - [25/Dec/2026:09:00:00 +0800] \"GET /files/a+b.txt?q=hello+world HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0\"",
  )
  inspect(check_entry(normal).length(), content="0")
}

///|
test "sqli and xss payloads in referer and user-agent" {
  // XSS payload riding in the referer
  let ref_xss = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"GET / HTTP/1.1\" 200 10 \"https://evil.example/?q=%3Cscript%3Ealert(1)\" \"Mozilla/5.0\"",
  )
  inspect(has_rule(check_entry(ref_xss), "xss"), content="true")
  // SQLi payload riding in the user-agent
  let ua_sqli = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"GET / HTTP/1.1\" 200 10 \"-\" \"Mozilla/5.0 union+select password\"",
  )
  inspect(has_rule(check_entry(ua_sqli), "sql-injection"), content="true")
  // same payload in path and user-agent fires the rule only once
  let both = entry_of(
    "1.2.3.4 - - [25/Dec/2026:09:00:00 +0800] \"GET /item?id=1+union+select HTTP/1.1\" 200 10 \"-\" \"union select\"",
  )
  inspect(count_rule(check_entry(both), "sql-injection"), content="1")
}

///|
test "render_json output and escaping" {
  let report = analyze_text(sample_log)
  let json = render_json(report)
  inspect(json.contains("\"total\": 24"), content="true")
  inspect(json.contains("\"parsed\": 22"), content="true")
  inspect(json.contains("\"malformed\": 2"), content="true")
  inspect(json.contains("\"rule\": \"sql-injection\""), content="true")
  inspect(json.contains("\"severity\": \"critical\""), content="true")
  // clean traffic renders an empty findings array
  let clean = analyze([
    "192.168.1.10 - - [25/Dec/2026:09:00:00 +0800] \"GET / HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0\"",
  ])
  inspect(render_json(clean).contains("\"findings\": []"), content="true")
  // quotes, backslashes and newlines are escaped
  inspect(json_escape("a\"b\\c\nd"), content="a\\\"b\\\\c\\nd")
}
