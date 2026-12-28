///|
/// One parsed line of a Nginx/Apache "combined" access log:
///
///   203.0.113.7 - frank [10/Oct/2026:13:55:36 +0800] "GET /index.html HTTP/1.1" 200 2326 "https://example.com/" "Mozilla/5.0 ..."
pub(all) struct LogEntry {
  ip : String
  time : String
  http_method : String
  path : String
  protocol : String
  status : Int32
  bytes : Int32
  referer : String
  user_agent : String
  raw : String
}

///|
/// A single detection hit. `severity` is one of
/// "low" / "medium" / "high" / "critical".
pub(all) struct Finding {
  rule : String
  severity : String
  ip : String
  detail : String
}

///|
/// Aggregate result of analyzing a batch of log lines.
pub(all) struct Report {
  total : Int32
  parsed : Int32
  malformed : Int32
  findings : Array[Finding]
}

///|
/// Tunable thresholds for the aggregate (multi-request) rules.
pub(all) struct Config {
  /// Same IP producing at least this many 401/403/404 responses
  /// is reported as a brute-force / probing burst.
  error_burst_threshold : Int32
  /// Same IP producing at least this many 5xx responses
  /// is reported as a server-error cluster.
  server_error_threshold : Int32
}

///|
pub fn default_config() -> Config {
  { error_burst_threshold: 8, server_error_threshold: 5, }
}
