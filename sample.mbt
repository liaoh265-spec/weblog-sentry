///|
/// Built-in sample log used by the demo CLI (same content as
/// examples/access.log): normal traffic mixed with SQLi, XSS,
/// path traversal, sensitive-file probing, scanner user-agents,
/// a login brute-force burst and two malformed lines.
pub let sample_log : String = "192.168.1.10 - - [25/Dec/2026:09:00:01 +0800] \"GET / HTTP/1.1\" 200 5120 \"-\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64)\"\n" +
  "192.168.1.10 - - [25/Dec/2026:09:00:03 +0800] \"GET /assets/app.css HTTP/1.1\" 200 2048 \"https://example.com/\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64)\"\n" +
  "192.168.1.11 - alice [25/Dec/2026:09:01:12 +0800] \"POST /login HTTP/1.1\" 302 0 \"https://example.com/login\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)\"\n" +
  "192.168.1.12 - - [25/Dec/2026:09:02:40 +0800] \"GET /search?q=moonbit HTTP/1.1\" 200 8192 \"-\" \"Mozilla/5.0 (X11; Linux x86_64)\"\n" +
  "203.0.113.66 - - [25/Dec/2026:09:03:01 +0800] \"GET /item?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1\" 200 1024 \"-\" \"Mozilla/5.0\"\n" +
  "203.0.113.66 - - [25/Dec/2026:09:03:05 +0800] \"GET /item?id=1%27%20OR%20%271%27=%271 HTTP/1.1\" 500 512 \"-\" \"sqlmap/1.8\"\n" +
  "198.51.100.23 - - [25/Dec/2026:09:04:11 +0800] \"GET /comment?text=%3Cscript%3Ealert(document.cookie)%3C/script%3E HTTP/1.1\" 200 2048 \"-\" \"Mozilla/5.0\"\n" +
  "198.51.100.24 - - [25/Dec/2026:09:05:22 +0800] \"GET /static/%2e%2e%2f%2e%2e%2fetc%2fpasswd HTTP/1.1\" 403 256 \"-\" \"Mozilla/5.0\"\n" +
  "198.51.100.25 - - [25/Dec/2026:09:06:31 +0800] \"GET /.env HTTP/1.1\" 404 128 \"-\" \"Mozilla/5.0\"\n" +
  "198.51.100.25 - - [25/Dec/2026:09:06:32 +0800] \"GET /.git/config HTTP/1.1\" 404 128 \"-\" \"Mozilla/5.0\"\n" +
  "198.51.100.25 - - [25/Dec/2026:09:06:33 +0800] \"GET /wp-admin/ HTTP/1.1\" 404 128 \"-\" \"WPScan v3.8\"\n" +
  "198.51.100.25 - - [25/Dec/2026:09:06:34 +0800] \"GET /phpmyadmin/ HTTP/1.1\" 404 128 \"-\" \"Mozilla/5.0\"\n" +
  "203.0.113.99 - - [25/Dec/2026:09:07:10 +0800] \"POST /login HTTP/1.1\" 401 64 \"-\" \"Mozilla/5.0\"\n" +
  "203.0.113.99 - - [25/Dec/2026:09:07:11 +0800] \"POST /login HTTP/1.1\" 401 64 \"-\" \"Mozilla/5.0\"\n" +
  "203.0.113.99 - - [25/Dec/2026:09:07:12 +0800] \"POST /login HTTP/1.1\" 401 64 \"-\" \"Mozilla/5.0\"\n" +
  "203.0.113.99 - - [25/Dec/2026:09:07:13 +0800] \"POST /login HTTP/1.1\" 401 64 \"-\" \"Mozilla/5.0\"\n" +
  "203.0.113.99 - - [25/Dec/2026:09:07:14 +0800] \"POST /login HTTP/1.1\" 401 64 \"-\" \"Mozilla/5.0\"\n" +
  "203.0.113.99 - - [25/Dec/2026:09:07:15 +0800] \"POST /login HTTP/1.1\" 401 64 \"-\" \"Mozilla/5.0\"\n" +
  "203.0.113.99 - - [25/Dec/2026:09:07:16 +0800] \"POST /login HTTP/1.1\" 401 64 \"-\" \"Mozilla/5.0\"\n" +
  "203.0.113.99 - - [25/Dec/2026:09:07:17 +0800] \"POST /login HTTP/1.1\" 401 64 \"-\" \"Mozilla/5.0\"\n" +
  "192.168.1.10 - - [25/Dec/2026:09:08:00 +0800] \"TRACE / HTTP/1.1\" 405 0 \"-\" \"Mozilla/5.0\"\n" +
  "this is not a log line at all\n" +
  "10.0.0.1 - - [25/Dec/2026:09:09:00 +0800] \"GET /broken HTTP/1.1\" abc xyz\n" +
  "192.168.1.13 - - [25/Dec/2026:09:10:00 +0800] \"GET /about HTTP/1.1\" 200 3072 \"-\" \"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)\"\n"
