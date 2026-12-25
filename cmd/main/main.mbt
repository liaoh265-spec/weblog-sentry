///|
/// Demo CLI: analyse the built-in sample log (identical to
/// examples/access.log) and print the report.
///
/// Run from the project root with:
///
///   moon run cmd/main
fn main {
  let report = @sentry.analyze_text(@sentry.sample_log)
  println(@sentry.render_report(report))
}
