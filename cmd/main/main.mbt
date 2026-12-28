///|
/// Demo CLI: analyse the built-in sample log (identical to
/// examples/access.log) and print the report.
///
/// Run from the project root with:
///
///   moon run cmd/main            # human-readable report
///   moon run cmd/main -- --json  # JSON report (render_json)
fn main {
  let report = @sentry.analyze_text(@sentry.sample_log)
  let args = @env.args()
  let mut json = false
  let mut i = 0
  while i < args.length() {
    if args[i] == "--json" {
      json = true
    }
    i = i + 1
  }
  if json {
    println(@sentry.render_json(report))
  } else {
    println(@sentry.render_report(report))
  }
}
