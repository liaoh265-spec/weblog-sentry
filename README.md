# weblog-sentry

[![CI](https://github.com/liaoh265-spec/weblog-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/liaoh265-spec/weblog-sentry/actions/workflows/ci.yml)

用 MoonBit 写的 Web 访问日志安全分析库 + 命令行演示：解析 Nginx / Apache
combined 格式日志，自动检测 SQL 注入、XSS、路径穿越、敏感文件探测、
扫描器、登录爆破等可疑请求，并输出汇总报告。

> A MoonBit library and CLI demo for Web access-log security analysis.
> It parses Nginx/Apache combined logs and detects SQL injection, XSS,
> path traversal, sensitive-file probing, scanner user-agents and
> brute-force bursts, then prints a grouped summary report.
> Zero dependencies — MoonBit core only.

## 为什么做这个

小型站点和学生项目往往没有 WAF / SIEM，攻击痕迹就躺在 access.log 里没人看。
weblog-sentry 把最常见的 Web 攻击特征做成一组命名规则，跑一遍日志就能回答
三个问题：**有没有人打我、用什么手法、从哪个 IP 来的**。MoonBit 生态里
加密库已经不少，但日志安全分析这块还是空白，这个项目正好补上。

## 功能

- **解析** combined 格式：IP、时间、方法、路径、协议、状态码、字节数、
  referer、user-agent；格式损坏的行会被跳过并计数，不会让整个分析崩掉
- **路径归一化**：百分号解码两次（防双重编码绕过，如 `%252e%252e%252f`）、
  反斜杠折叠、转小写后再匹配规则；SQL 注释分隔（`union/**/select`）、
  tab 分隔、查询串里的 `+`（表单编码空格）也会归一成空格，
  但路径部分的 `+` 保持字面加号（如 `/files/a+b.txt`）
- **多字段扫描**：SQL 注入 / XSS 载荷同时扫 path、referer、user-agent
  （存储型 XSS 和日志投毒常藏在后两个字段），同一规则每条日志只报一次
- **单请求规则**（见下表）
- **聚合规则**：同一 IP 大量 401/403/404（爆破/探测）、大量 5xx（fuzzing）
- **报告**：总行数 / 解析成功 / 损坏行、按规则和严重程度分组的发现数、
  攻击 IP 排行、逐条明细；也有 JSON 输出（`render_json` / CLI `--json`），
  方便接 jq、SIEM 等其他工具

## 检测规则

| 规则 | 严重程度 | 说明 |
|---|---|---|
| `sql-injection` | critical | union select、or 1=1、sleep(、information_schema 等 |
| `xss` | high | `<script`、onerror=、javascript:、document.cookie 等 |
| `path-traversal` | high | `../`、/etc/passwd、/proc/self/ 等 |
| `sensitive-file-probe` | medium | .env、.git/config、wp-admin、phpmyadmin、id_rsa 等 |
| `scanner-user-agent` | medium | sqlmap、nikto、nmap、gobuster、nuclei、wpscan 等 |
| `dangerous-method` | medium | TRACE / CONNECT |
| `error-burst` | high | 同一 IP 的 401/403/404 达到阈值（默认 8） |
| `server-error-cluster` | low | 同一 IP 的 5xx 达到阈值（默认 5） |
| `unusual-method` | low | 不在常见方法列表里的 HTTP 方法 |

阈值可通过 `Config` 调整（`analyze_with_config`）。

## 安装

需要 [MoonBit 工具链](https://www.moonbitlang.com/download/)，
**moonc 版本不低于 1.0.0-rc3**（可用 `moon version --all` 查看）。

已发布到 [mooncakes.io](https://mooncakes.io/docs/liaoh265-spec/weblog-sentry)
（liaoh265-spec/weblog-sentry 0.2.0）。作为库加入你的 MoonBit 项目：

```bash
moon add liaoh265-spec/weblog-sentry
```

也可以克隆本仓库后在本地直接运行 / 引用：

```bash
git clone https://github.com/liaoh265-spec/weblog-sentry.git
cd weblog-sentry
```

## 运行

```bash
# 跑演示（分析内置样例日志，与 examples/access.log 内容一致）
moon run cmd/main

# JSON 报告输出
moon run cmd/main -- --json

# 跑单元测试（19 个，覆盖全部检测规则与报告 API）
moon test

# 类型检查与构建
moon check
moon build
```

演示输出（节选）：

```
=== weblog-sentry report ===
lines: 24  parsed: 22  malformed: 2
findings: 12

-- findings by rule --
[critical] sql-injection           2
[high]     error-burst             1
[high]     path-traversal          1
[high]     xss                     1
[medium]   scanner-user-agent      2
[medium]   sensitive-file-probe    4
[medium]   dangerous-method        1

-- top offending IPs --
198.51.100.25     5 findings
203.0.113.66      3 findings
...
```

## 作为库使用

```moonbit
let report = @sentry.analyze_text(log_text)
println(@sentry.render_report(report))

// 或者逐行分析、自定义阈值
let config = { error_burst_threshold: 5, server_error_threshold: 3 }
let report2 = @sentry.analyze_with_config(lines, config)
```

主要 API：`parse_line`、`parse_lines`、`percent_decode`、`normalize_path`、
`check_entry`、`analyze`、`analyze_text`、`analyze_with_config`、
`findings_by_rule`、`top_offenders`、`render_report`、`render_json`。

> **0.2.0 破坏性变更**：`LogEntry.method` 改名为 `LogEntry.http_method`
> （`method` 是 MoonBit 保留字，原字段名会触发编译警告）。
> 从 0.1.0 升级时请把 `.method` 改成 `.http_method`，其余 API 不变。
> 0.2.0 同时新增 `render_json`、referer/user-agent 载荷扫描，
> 并补上 `+` / tab / SQL 注释分隔的注入绕过。开发过程见
> [DEVLOG.md](DEVLOG.md)。

## 项目结构

```
weblog-sentry/
├── .github/workflows/ci.yml  # CI：fmt / check --deny-warn / build / test（三系统）
├── .moonignore               # 发布到 mooncakes.io 时排除的文件
├── moon.mod                  # 模块元数据
├── moon.pkg                  # 根包（无外部依赖）
├── pkg.generated.mbti        # 生成的公开接口（moon info）
├── types.mbt                 # LogEntry / Finding / Report / Config
├── text.mbt                  # 字符串工具、百分号解码、路径归一化
├── parse.mbt                 # combined 日志解析器
├── rules.mbt                 # 检测规则与聚合分析
├── report.mbt                # 报告分组、排行与渲染
├── sample.mbt                # 内置样例日志
├── weblog_sentry_wbtest.mbt  # 单元测试
├── cmd/main/                 # 演示 CLI（moon run cmd/main）
├── examples/access.log       # 样例日志文件
└── DEVLOG.md                 # 开发日志：过程、AI 使用与设计取舍
```

## 路线图

- [ ] 从文件 / stdin 读取日志（等 core 文件 IO 稳定后接入）
- [x] JSON 报告输出，方便接其他工具（0.2.0）
- [ ] 时间窗口内的爆破检测（现在是全量计数）
- [ ] 更多规则：命令注入、SSRF、文件上传绕过

## License

MIT
