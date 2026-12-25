///|
/// Detection rules. Every rule has a stable name (used for
/// grouping in the report) and a severity. Path-based rules run
/// on the normalised path (percent-decoded twice, backslashes
/// folded, lower-cased), so encoded attacks cannot slip past.
let sqli_patterns : Array[String] = [
  "union select", "union all select", "or 1=1", "and 1=1", "' or '", "or '1'='1",
  "' and '", "sleep(", "benchmark(", "waitfor delay", "information_schema", "drop table",
  "insert into", "xp_cmdshell", "load_file", "into outfile", "extractvalue(", "updatexml(",
]

///|
let xss_patterns : Array[String] = [
  "<script", "<svg", "<iframe", "<img", "onerror=", "onload=", "javascript:", "alert(",
  "document.cookie", "eval(",
]

///|
let traversal_patterns : Array[String] = [
  "../", "/etc/passwd", "/etc/shadow", "boot.ini", "win.ini", "/proc/self/", "etc/passwd",
]

///|
let sensitive_patterns : Array[String] = [
  ".env", ".git/", ".git/config", ".svn/", ".aws/", ".ds_store", "wp-admin", "wp-login",
  "phpmyadmin", "adminer", "config.php", "backup.sql", "db.sql", ".bak", "actuator",
  "server-status", "id_rsa", ".ssh/",
]

///|
let scanner_agents : Array[String] = [
  "sqlmap", "nikto", "nmap", "dirbuster", "gobuster", "dirsearch", "hydra", "masscan",
  "zgrab", "nessus", "acunetix", "nuclei", "wpscan", "ffuf", "libwww-perl", "whatweb",
  "joomscan",
]

///|
let common_methods : Array[String] = [
  "GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS",
]

///|
fn finding(
  rule : String,
  severity : String,
  entry : LogEntry,
  detail : String,
) -> Finding {
  { rule, severity, ip: entry.ip, detail, }
}

///|
/// Run all single-request rules against one entry.
pub fn check_entry(entry : LogEntry) -> Array[Finding] {
  let out : Array[Finding] = []
  let path = normalize_path(entry.path)
  let ua = entry.user_agent.to_lower()
  let sqli = first_match(path, sqli_patterns)
  if sqli.length() > 0 {
    out.push(
      finding(
        "sql-injection",
        "critical",
        entry,
        "matched \"" + sqli + "\" in " + entry.path,
      ),
    )
  }
  let xss = first_match(path, xss_patterns)
  if xss.length() > 0 {
    out.push(
      finding("xss", "high", entry, "matched \"" + xss + "\" in " + entry.path),
    )
  }
  let traversal = first_match(path, traversal_patterns)
  if traversal.length() > 0 {
    out.push(
      finding(
        "path-traversal",
        "high",
        entry,
        "matched \"" + traversal + "\" in " + entry.path,
      ),
    )
  }
  let sensitive = first_match(path, sensitive_patterns)
  if sensitive.length() > 0 {
    out.push(
      finding(
        "sensitive-file-probe",
        "medium",
        entry,
        "probed \"" + sensitive + "\" via " + entry.path,
      ),
    )
  }
  let scanner = first_match(ua, scanner_agents)
  if scanner.length() > 0 {
    out.push(
      finding(
        "scanner-user-agent",
        "medium",
        entry,
        "user-agent contains \"" + scanner + "\"",
      ),
    )
  }
  if entry.method == "TRACE" || entry.method == "CONNECT" {
    out.push(
      finding(
        "dangerous-method",
        "medium",
        entry,
        "HTTP method " + entry.method + " " + entry.path,
      ),
    )
  } else if first_match(entry.method, common_methods) != entry.method {
    // first_match returns the method itself only for exact entries
    // that appear verbatim; anything else is unusual. Guard against
    // substring false-positives (e.g. "GETX" contains "GET") by
    // also requiring equal length, handled by the check above
    // because the returned needle would be shorter than the method.
    out.push(
      finding(
        "unusual-method",
        "low",
        entry,
        "HTTP method " + entry.method + " " + entry.path,
      ),
    )
  }
  out
}

///|
/// Count occurrences of each key, preserving first-seen order.
fn count_by_key(keys : Array[String]) -> Array[(String, Int32)] {
  let counts : Array[(String, Int32)] = []
  let mut i = 0
  while i < keys.length() {
    let key = keys[i]
    let mut found = -1
    let mut j = 0
    while j < counts.length() {
      if counts[j].0 == key {
        found = j
      }
      j = j + 1
    }
    if found >= 0 {
      counts[found] = (key, counts[found].1 + 1)
    } else {
      counts.push((key, 1))
    }
    i = i + 1
  }
  counts
}

///|
/// Aggregate rules that need the whole batch: error bursts
/// (brute force / probing) and server-error clusters per IP.
fn check_aggregate(
  entries : Array[LogEntry],
  config : Config,
) -> Array[Finding] {
  let out : Array[Finding] = []
  let error_ips : Array[String] = []
  let server_ips : Array[String] = []
  let mut i = 0
  while i < entries.length() {
    let e = entries[i]
    if e.status == 401 || e.status == 403 || e.status == 404 {
      error_ips.push(e.ip)
    }
    if e.status >= 500 {
      server_ips.push(e.ip)
    }
    i = i + 1
  }
  let errors = count_by_key(error_ips)
  let mut a = 0
  while a < errors.length() {
    if errors[a].1 >= config.error_burst_threshold {
      out.push({
        rule: "error-burst",
        severity: "high",
        ip: errors[a].0,
        detail: errors[a].1.to_string() +
        " responses with 401/403/404 from this IP (possible brute force or probing)",
      })
    }
    a = a + 1
  }
  let servers = count_by_key(server_ips)
  let mut b = 0
  while b < servers.length() {
    if servers[b].1 >= config.server_error_threshold {
      out.push({
        rule: "server-error-cluster",
        severity: "low",
        ip: servers[b].0,
        detail: servers[b].1.to_string() +
        " responses with 5xx from this IP (possible fuzzing or a broken client)",
      })
    }
    b = b + 1
  }
  out
}

///|
/// Analyse a batch of raw log lines with an explicit config.
pub fn analyze_with_config(lines : Array[String], config : Config) -> Report {
  let (entries, malformed) = parse_lines(lines)
  let findings : Array[Finding] = []
  let mut i = 0
  while i < entries.length() {
    let hits = check_entry(entries[i])
    let mut j = 0
    while j < hits.length() {
      findings.push(hits[j])
      j = j + 1
    }
    i = i + 1
  }
  let aggregate = check_aggregate(entries, config)
  let mut k = 0
  while k < aggregate.length() {
    findings.push(aggregate[k])
    k = k + 1
  }
  let mut total = 0
  let mut t = 0
  while t < lines.length() {
    if trim(lines[t]).length() > 0 {
      total = total + 1
    }
    t = t + 1
  }
  { total, parsed: entries.length(), malformed, findings, }
}

///|
/// Analyse a batch of raw log lines with the default config.
pub fn analyze(lines : Array[String]) -> Report {
  analyze_with_config(lines, default_config())
}

///|
/// Analyse a whole log file's text.
pub fn analyze_text(text : String) -> Report {
  analyze(split_lines(text))
}
