///|
/// Human-readable summary rendering for a Report.

///|
fn severity_rank(severity : String) -> Int32 {
  if severity == "critical" {
    4
  } else if severity == "high" {
    3
  } else if severity == "medium" {
    2
  } else {
    1
  }
}

///|
/// Findings grouped by rule: (rule, severity, count),
/// sorted by severity (desc) then count (desc).
pub fn findings_by_rule(report : Report) -> Array[(String, String, Int32)] {
  let groups : Array[(String, String, Int32)] = []
  let mut i = 0
  while i < report.findings.length() {
    let f = report.findings[i]
    let mut found = -1
    let mut j = 0
    while j < groups.length() {
      if groups[j].0 == f.rule {
        found = j
      }
      j = j + 1
    }
    if found >= 0 {
      groups[found] = (f.rule, groups[found].1, groups[found].2 + 1)
    } else {
      groups.push((f.rule, f.severity, 1))
    }
    i = i + 1
  }
  groups.sort_by((a, b) => {
    let by_severity = severity_rank(b.1).compare(severity_rank(a.1))
    if by_severity != 0 {
      by_severity
    } else {
      b.2.compare(a.2)
    }
  })
  groups
}

///|
/// Most frequent offending IPs: (ip, finding_count), desc.
pub fn top_offenders(report : Report, limit : Int32) -> Array[(String, Int32)] {
  let ips : Array[String] = []
  let mut i = 0
  while i < report.findings.length() {
    ips.push(report.findings[i].ip)
    i = i + 1
  }
  let counts = count_by_key(ips)
  counts.sort_by((a, b) => b.1.compare(a.1))
  let out : Array[(String, Int32)] = []
  let mut j = 0
  while j < counts.length() && j < limit {
    out.push(counts[j])
    j = j + 1
  }
  out
}

///|
fn pad_right(s : String, width : Int32) -> String {
  let mut out = s
  while out.length() < width {
    out = out + " "
  }
  out
}

///|
/// Render the full text report printed by the demo CLI.
pub fn render_report(report : Report) -> String {
  let mut out = "=== weblog-sentry report ===\n"
  out = out +
    "lines: " +
    report.total.to_string() +
    "  parsed: " +
    report.parsed.to_string() +
    "  malformed: " +
    report.malformed.to_string() +
    "\n"
  out = out + "findings: " + report.findings.length().to_string() + "\n\n"
  if report.findings.length() == 0 {
    out = out + "No suspicious activity detected.\n"
    return out
  }
  out = out + "-- findings by rule --\n"
  let groups = findings_by_rule(report)
  let mut i = 0
  while i < groups.length() {
    out = out +
      pad_right("[" + groups[i].1 + "]", 11) +
      pad_right(groups[i].0, 24) +
      groups[i].2.to_string() +
      "\n"
    i = i + 1
  }
  out = out + "\n-- top offending IPs --\n"
  let tops = top_offenders(report, 5)
  let mut j = 0
  while j < tops.length() {
    out = out + pad_right(tops[j].0, 18) + tops[j].1.to_string() + " findings\n"
    j = j + 1
  }
  out = out + "\n-- details --\n"
  let mut k = 0
  while k < report.findings.length() {
    let f = report.findings[k]
    out = out +
      pad_right("[" + f.severity + "]", 11) +
      pad_right(f.rule, 24) +
      f.ip +
      "  " +
      f.detail +
      "\n"
    k = k + 1
  }
  out
}

///|
/// Escape a string for inclusion in JSON output: quotes,
/// backslashes and control characters are escaped, everything
/// else (including non-ASCII text) passes through unchanged.
fn json_escape(s : String) -> String {
  let mut out = ""
  let mut i = 0
  while i < s.length() {
    let c = code_at(s, i)
    if c == code_quote {
      out = out + "\\\""
    } else if c == code_backslash {
      out = out + "\\\\"
    } else if c == 10 {
      out = out + "\\n"
    } else if c == 13 {
      out = out + "\\r"
    } else if c == code_tab {
      out = out + "\\t"
    } else if c < 32 {
      out = out + "\\u00" + hex_digit(c / 16) + hex_digit(c % 16)
    } else {
      out = out + slice(s, i, i + 1)
    }
    i = i + 1
  }
  out
}

///|
fn hex_digit(n : Int32) -> String {
  if n < 10 {
    n.to_string()
  } else if n == 10 {
    "a"
  } else if n == 11 {
    "b"
  } else if n == 12 {
    "c"
  } else if n == 13 {
    "d"
  } else if n == 14 {
    "e"
  } else {
    "f"
  }
}

///|
/// Render the report as JSON, for piping into other tools
/// (jq, SIEM ingestion, dashboards). Pure function of the
/// report, same data as render_report's summary + details.
pub fn render_json(report : Report) -> String {
  let mut out = "{\n"
  out = out + "  \"total\": " + report.total.to_string() + ",\n"
  out = out + "  \"parsed\": " + report.parsed.to_string() + ",\n"
  out = out + "  \"malformed\": " + report.malformed.to_string() + ",\n"
  if report.findings.length() == 0 {
    out = out + "  \"findings\": []\n"
  } else {
    out = out + "  \"findings\": [\n"
    let mut i = 0
    while i < report.findings.length() {
      let f = report.findings[i]
      out = out +
        "    {\"rule\": \"" +
        json_escape(f.rule) +
        "\", \"severity\": \"" +
        json_escape(f.severity) +
        "\", \"ip\": \"" +
        json_escape(f.ip) +
        "\", \"detail\": \"" +
        json_escape(f.detail) +
        "\"}"
      if i + 1 < report.findings.length() {
        out = out + ","
      }
      out = out + "\n"
      i = i + 1
    }
    out = out + "  ]\n"
  }
  out + "}\n"
}
