# Pentestee — Authorized Website Security Scanner

A cross-platform Python tool (`SCAN CRAWL`) for authorized, scope-bounded, first-pass website security configuration assessments.

## Features
- **Bounded Same-Origin Crawling**: Discovers same-origin HTML links, resources, forms (without submitting them), same-origin `sitemap.xml` URL seeds, `<base href>` relative origins, and candidate API documentation paths using `GET` requests within configurable depth (`--max-depth`), page (`--max-pages`), and resource caps while detecting duplicate URLs and duplicate content loops and reporting truncation explicitly.
- **Static JavaScript & Source-Map Analysis**: Analyzes inline scripts, bounded same-origin `.js` files, and same-origin/inline source maps statically (never executing JS) for API route patterns, high-signal vs heuristic credential-like strings (with RFC 4122 UUID noise filtering, redacted and never tested), internal development endpoints, and debug/environment references.
- **API & OpenAPI/Swagger Discovery**: Inspects common OpenAPI/Swagger endpoints and documentation-only crawl/JS hints using safe JSON and YAML parsing (`PyYAML` when available or a bounded built-in YAML subset parser) to inventory documented routes, methods, unauthenticated/sensitive paths, insecure `http://` servers, internal/non-public server URLs, and weak `securitySchemes` (query-string `apiKey`, HTTP `basic`) without invoking discovered operations.
- **TLS & Certificate Inspection**: Verifies HTTPS certificates, inspects expiration/validity windows, protocol versions (flagging deprecated SSL/TLS), negotiated ciphers, and records certificate metadata.
- **Multi-Page Header, Metadata & Cookie Hygiene**: Audits HSTS, CSP (`frame-ancestors`, `'unsafe-inline'`, `'unsafe-eval'`, wildcards), clickjacking protection, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Server`/`X-Powered-By` banners, cookies across redirects (including RFC 6265bis `__Host-` / `__Secure-` prefix contract checks), and server error/debug trace signatures across inspected pages, grouping repetitive observations with affected URL lists.
- **CORS & HTTP Method Checks**: Probes `GET`/`OPTIONS` on the target with untrusted and `null` origins, reviews passive CORS headers across crawled pages, and inspects advertised `Allow` / `Access-Control-Allow-Methods` headers for risky verbs such as `TRACE` or `PUT`.
- **Discovery Files & Passive Form Inspection**: Reviews `/robots.txt`, `/sitemap.xml`, and `/.well-known/security.txt`, and inspects HTML forms passively (reporting cleartext HTTP or `GET` password forms and password-form pages omitting `Cache-Control: no-store` without submitting forms).
- **DNS, Mixed Content, SRI & Secret Heuristics**: Reports validated IP addresses, checks HTTPS HTML pages for `http://` embedded resources/forms, flags external scripts/stylesheets lacking Subresource Integrity (`integrity`), and scans visible HTML text, inline scripts, and HTML comments for unvalidated credential patterns without storing candidate values.
- **Opt-In Active Checks (`--active`)**:
  - **Port Discovery**: Runs `nmap -n -sV` (with IPv4/IPv6 batching) on validated IPs and approved ports (`80, 443, 8080, 8000, 3000, 5000` plus target port), or a Python socket fallback (also checking `22` and `3306`).
  - **SQL Injection Indicator (`sqlmap`)**: Runs bounded `sqlmap` only for IP-literal targets (`--batch --level=1 --risk=1 --ignore-redirects`).
  - **Built-in Path Check**: Sends same-origin `GET` requests for 9 common administrative/sensitive paths. External `dirb` is deliberately not launched because its redirect traffic cannot be constrained to the approved origin.
- **Structured Findings & Enterprise Reporting**: Emits stable finding IDs, independent severity/confidence levels, validation status, CWE mappings, redacted evidence, crawl/JS/API coverage metrics, explicit scan limitations, and **TXT**, **JSON**, **SARIF 2.1.0**, and **Markdown** reports with CI severity gating (`--fail-on`).

## Installation

### Prerequisites
- Python 3.10+ (tested locally on Python 3.13 and 3.14; CI matrix covers Python 3.10–3.14)
- `requests` and `beautifulsoup4` (see `requirements.txt`)

### Linux / macOS / Termux
1. Clone the repository and open a terminal in its folder.
2. Run the installer:
   ```bash
   chmod +x install.sh
   ./install.sh
   ```
   Optional active tools (`nmap`, `sqlmap`) are only needed if you run `--active` checks.

### Windows
1. Clone the repository and open a terminal in its folder.
2. Run `install.bat`.
3. Install external tools only if you intend to run authorized `--active` checks:
   ```text
   choco install nmap sqlmap
   ```
   Dirb is not used by the scanner; the built-in path list is used instead.

## Usage
All scans require explicit `--authorized` confirmation. Active port, SQL injection, and path checks are disabled by default:

```bash
python start.py https://your-authorized-host.example --authorized
```

For systems you own on a private network:
```bash
python start.py https://your-internal-host --authorized --allow-private
```

Enable optional active tools only where authorization explicitly permits them:
```bash
python start.py https://your-authorized-host.example --authorized --active
```

CI / organizational reporting workflow (SARIF + Markdown + JSON + TXT, custom output directory, audit metadata, and exit-code gating):
```bash
python start.py https://your-authorized-host.example \
  --authorized \
  --no-banner \
  --output-dir ./reports \
  --format all \
  --fail-on medium \
  --authorization-ref CHG-12345 \
  --assessor appsec-ci
```

### CLI Options
- `--authorized`: Required confirmation that you have permission to assess the target.
- `--active`: Opt into Nmap/socket port checks, SQLMap (IP-literal targets only), and built-in path checks.
- `--allow-private`: Opt into RFC1918/ULA private destinations (loopback, link-local, multicast, unspecified, reserved, and embedded non-routable IPv6-mapped addresses stay blocked).
- `--output-dir DIR`: Output directory for generated reports (default: `.`).
- `--format LIST`: Comma-separated subset of `txt,json,sarif,md` or `all` (default: `txt,json`).
- `--fail-on LEVEL`: Exit with status `2` if any finding meets or exceeds `informational`, `low`, `medium`, `high`, or `critical` (default: `none`).
- `--max-requests N`: Cap built-in HTTP requests per scan (`1`–`100`, default: `40`).
- `--timeout SECONDS`: Cap overall scan wall-clock time (`1`–`600`, default: `600`).
- `--no-crawl`: Disable same-origin multi-page crawling and inspect only the landing page.
- `--max-depth N`: Maximum same-origin crawl depth (`0`–`5`, default: `2`).
- `--max-pages N`: Maximum crawled HTML pages (`1`–`30`, default: `8`).
- `--no-js-analysis`: Disable static JavaScript and source-map analysis.
- `--no-api-discovery`: Disable static OpenAPI/Swagger API discovery.
- `--authorization-ref TEXT`: Optional ticket/change authorization reference recorded in reports.
- `--assessor TEXT`: Optional assessor/team identifier recorded in reports.
- `--no-banner`: Suppress the startup ASCII banner.

## Scope & Safety Controls
- **Origin & Method Enforcement**: Single normalized scheme/hostname/port origin only; embedded URL credentials (including empty `@` authority) are rejected. Only bodyless `GET` and `OPTIONS` HTTP requests are permitted. The crawler, JS analyzer, and API discovery modules share the scanner's scope policy, never follow external links or external source maps, never submit forms, never execute JavaScript, never test discovered credentials, and never invoke discovered API routes.
- **DNS Validation & IP Pinning**: DNS resolution runs in a bounded helper subprocess with a 5-second timeout (IP-literal targets skip the DNS helper). Targets may resolve to at most 16 validated IPs. Built-in HTTP/TLS requests connect to a validated IP while preserving the approved hostname for `Host`, TLS SNI, and certificate verification. Any DNS change mid-scan aborts remaining checks immediately while writing diagnostic reports.
- **Proxy, Redirect & Resource Caps**: Environment proxies are disabled (`trust_env = False`), TLS verification is enforced, and redirects follow at most 3 same-origin hops. Response bodies are streamed and capped at 2 MiB; scans are bounded by request count, crawl depth/page/resource caps, JS file/total byte caps (512 KiB/file, 2 MiB total), API spec size caps (1 MiB), and wall-clock deadline.
- **Bounded Subprocesses**: External tools run without a shell (`shell=False`), closed stdin, 1 MiB combined stdout/stderr cap, per-tool timeouts (60s Nmap, 300s SQLMap bounded by overall deadline), and process-tree cleanup (POSIX process groups / Windows kill-on-close Job Objects). Windows starts child processes suspended, assigns them to the Job Object, and resumes threads using documented Win32 Toolhelp/thread APIs (`CreateToolhelp32Snapshot`, `OpenThread`, `ResumeThread`). SQLMap writes only to a temporary workspace polled against a 64 MiB threshold and cleaned up afterward.
- **Note on Infrastructure Isolation**: Application-level DNS validation and IP pinning are not a substitute for OS/network egress firewalls when launching external tools (`nmap`, `sqlmap`).

## Output & Testing
Reports are written as `report_<safe-host>_<port>.{txt,json,sarif,md}` inside `--output-dir`. Query strings, URL fragments, embedded userinfo, Bearer tokens, and matched credential values are redacted from logs, errors, and finding fields. Structured findings are capped at 500 (prioritizing higher-severity findings over lower-severity observations and reporting truncation explicitly), deduplicated by deterministic ID, and include assessment coverage metrics and explicit scan limitations.

### Exit Codes
- `0`: Scan completed (and `--fail-on` threshold not exceeded, or `--fail-on none`).
- `1`: Invalid CLI arguments/URL, missing authorization/dependency, report write error, or user interruption (`Ctrl+C`).
- `2`: At least one structured finding met or exceeded the configured `--fail-on` severity threshold.

### Known Scope & Assessment Limitations
- **Static & Unauthenticated**: Does not execute client-side JavaScript (no headless browser rendering), log in / submit forms, probe discovered API operations, or test candidate secret values.
- **YAML OpenAPI Parsing**: Uses `yaml.safe_load` when optional `PyYAML` is installed, or the built-in bounded YAML subset parser (`parse_safe_yaml_subset`) when running purely from `requirements.txt`.
- **Optional External Tools**: `nmap`, `sqlmap`, `toilet`, and `lolcat` are optional; passive scans run cleanly without any external tools installed.

Run the local test suite (synthetic/mocked/loopback fixtures only):
```bash
python -m unittest -v test_start test_subprocess_utils test_scope test_findings test_reporting test_scanner_safety test_task2_capabilities
```

**Disclaimer:** Use only on systems you own or have explicit permission to assess. A clean first-pass scan does not prove an application is secure.
