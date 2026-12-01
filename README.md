# Pentestee — Authorized Website Security Scanner

A cross-platform Python tool (`SCAN CRAWL`, v2.3.0) for authorized, scope-bounded, first-pass website security configuration assessments.

## Features
- **Bounded Same-Origin Crawling**: Discovers same-origin HTML links, resources, forms (without submitting them), same-origin `sitemap.xml` URL seeds, `<base href>` relative origins, and candidate API documentation paths using `GET` requests within configurable depth (`--max-depth`), page (`--max-pages`), and resource caps while detecting duplicate URLs and duplicate content loops and reporting truncation explicitly.
- **Static JavaScript & Source-Map Intelligence**: Analyzes inline scripts, bounded same-origin `.js` files, and same-origin/inline source maps (supporting both `//# sourceMappingURL=` line comments and `/*# sourceMappingURL=... */` Source Map v3 block comments) statically (never executing JS) for API routes (including template literals, `XMLHttpRequest.open`, and same-origin URLs), high-signal vs heuristic credential-like strings (including JWTs and database connection strings, redacted and never tested), internal development endpoints, debug/environment references, and static client-side DOM/`postMessage` sink review hints.
- **API & OpenAPI/Swagger Security Assessment**: Inspects common OpenAPI/Swagger endpoints and documentation-only crawl/JS hints using safe JSON and YAML parsing (`PyYAML` when available or a bounded built-in YAML subset parser supporting block scalars `|`/`>` and inline maps/lists) to inventory documented routes, Swagger 2.0 `basePath`, unauthenticated or anonymous-fallback routes (including OpenAPI 3.0 `security: [{}]` and optional-auth arrays), sensitive route names, insecure `http://` servers, internal/non-public server URLs, weak `securitySchemes` (query-string `apiKey`, HTTP `basic`), undefined security scheme references, deprecated OAuth2 `implicit`/`password` flows, and multi-version API inventory without invoking discovered operations.
- **TLS & Certificate Inspection**: Verifies HTTPS certificates, inspects expiration/validity windows, protocol versions (flagging deprecated SSL/TLS), negotiated ciphers, and records certificate metadata.
- **Multi-Page Header, Metadata & Cookie Hygiene**: Audits HSTS (including `preload` prerequisites), comma-separated multi-header CSP (`frame-ancestors`, `'unsafe-inline'`, `'unsafe-eval'`, wildcards, and `Content-Security-Policy-Report-Only` context), clickjacking protection, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Server`/`X-Powered-By` banners, raw `Set-Cookie` headers across every redirect hop (including RFC 6265bis `__Host-` explicit `Path=/` and `__Secure-` prefix contracts), and server error/debug trace signatures across inspected pages, grouping repetitive observations with affected URL lists.
- **CORS & HTTP Method Checks**: Probes `GET`/`OPTIONS` on the target with untrusted, `null`, and conditional subdomain-prefix origins, checks for missing `Vary: Origin` on dynamically reflected origins (CWE-346), reviews passive CORS headers across crawled pages, and inspects advertised `Allow` / `Access-Control-Allow-Methods` headers for risky verbs such as `TRACE` or `PUT`.
- **Discovery Files & Passive Form Inspection**: Reviews `/robots.txt`, `/sitemap.xml`, and `/.well-known/security.txt`, and inspects HTML forms passively (reporting cleartext HTTP or `GET` password forms, password-form pages omitting `Cache-Control: no-store`, and same-origin `POST` forms lacking an obvious hidden CSRF token field as `Informational` / `needs_review` without submitting forms).
- **Passive Application & Operational Intelligence (Zero Extra Requests)**: Reuses already-fetched responses to fingerprint server/framework/CMS technologies, inventory third-party external origins and SRI coverage, detect cross-page security header drift (inconsistent CSP/HSTS/XFO/XCTO/Referrer-Policy/Permissions-Policy across pages), flag cookie-bearing HTML pages missing `Cache-Control: no-store`, and report passive HTTP `RateLimit-*` / `X-RateLimit-*` / `Retry-After` visibility alongside discovered APIs.
- **DNS, Mixed Content, SRI & Secret Heuristics**: Reports validated IP addresses, checks HTTPS HTML pages for `http://` embedded resources/forms, flags external scripts/stylesheets lacking Subresource Integrity (`integrity`), and scans visible HTML text, inline scripts, and HTML comments for unvalidated credential patterns without storing candidate values.
- **Vulnerability Correlation & Remediation Prioritization**: Groups related findings into root-cause remediation clusters (transport/credential exposure, client-side script integrity, API attack surface, source/secret leakage, cross-origin/session controls), distinguishes confirmed `observed` facts from `needs_review`/`unvalidated` static heuristics, and cross-references JS-discovered API routes against discovered OpenAPI specifications.
- **Explicit OWASP Coverage Matrix**: Maps findings and automated vs manual coverage transparently across OWASP Top 10 (2021), OWASP API Security Top 10 (2023), and OWASP ASVS v4.0 (`implemented`, `partial`, `manual_only`, `not_tested_in_mode`, `unsafe_to_automate`) — explicitly noting this is not a compliance certification.
- **Scan Profiles, Local Config, Finding Lifecycle & Scan History**: Supports named scan profiles (`standard`, `quick`, `deep`, `ci`, `api-focused`) and local JSON configuration files (`--config`, which strictly forbid setting `authorized`), finding lifecycle & risk-acceptance triage (`--triage-file`) with mandatory reasons, automatic expiry/reopening, and native SARIF 2.1.0 `suppressions`, sanitized baseline diffs (`--save-baseline`, `--baseline`, `--fail-on-regression`), and sanitized per-target local scan history (`--history-dir`, bounded to 50 runs, zero raw evidence/credentials) tracking resolved and reopened findings across runs.
- **Opt-In Active Checks (`--active`)**:
  - **Port Discovery**: Runs `nmap -n -sV` (with IPv4/IPv6 batching) on validated IPs and approved ports (`80, 443, 8080, 8000, 3000, 5000` plus target port), or a Python socket fallback (also checking `22` and `3306`).
  - **SQL Injection Indicator (`sqlmap`)**: Runs bounded `sqlmap` only for IP-literal targets (`--batch --level=1 --risk=1 --ignore-redirects`).
  - **Built-in Path Check**: Sends same-origin `GET` requests for 9 common administrative/sensitive paths. External `dirb` is deliberately not launched because its redirect traffic cannot be constrained to the approved origin.
- **Structured Findings & Enterprise Reporting**: Emits stable finding IDs, independent severity/confidence levels, validation status, 6-tier Proof-of-Weakness classification (`Confirmed vulnerability`, `Reproducible weakness`, `Potential vulnerability`, `Informational observation`, `Inconclusive test`, `Not tested`) alongside legacy 5-tier verification classification (`confirmed`, `strongly_suspected`, `potential`, `informational`, `requires_manual_validation`), risk prioritization (`0`–`100` score and `P1-Immediate`..`P5-Informational` bands), lifecycle/triage state, CWE, OWASP & company policy mappings, redacted evidence, attack-surface inventory, DNS security (SPF/DMARC/CAA/DNSSEC), GraphQL discovery, advanced TLS posture, remediation verification, historical run comparison, hash-chained audit trail, and **TXT**, **JSON**, **SARIF 2.1.0**, **Markdown**, and **self-contained offline HTML (`--format html` / `all-html`)** reports.
- **Modular Company-Authorized Assessment Suite (122 Capabilities + Phase 2 & 3 Expansion)**:
  - **Authentication, Authenticated Crawling & Role-Based Access (`auth_assessment.py`)**: Approved test account login workflows, encrypted session/cookie/token management, authenticated post-login website crawling (`crawl_authenticated_and_compare`) with mid-crawl session expiration detection, automatic re-authentication, authenticated-only route separation, and differential unauthenticated-vs-authenticated access comparison (`CWE-306`), bearer tokens, custom auth headers, multi-identity role isolation (`customer`, `employee`, `administrator`), role-based access testing, logout/session invalidation checks, session fixation/reuse detection, authentication downgrade path detection, password-reset & recovery workflow security (including `X-Forwarded-Host` link-poisoning detection), session invalidation after password change, proxy-header authentication bypass indicators (`X-Forwarded-For`, `X-Original-URL`, `X-Rewrite-URL`), and web-vs-API authentication consistency checks.
  - **MFA Security Assessment (`mfa_assessment.py`)**: RFC 6238 TOTP generation, manual operator OTP callback, configurable MFA workflows, and controlled checks for MFA enforcement across protected routes, post-password MFA gate verification, MFA step-skip bypass, expired OTP acceptance, single-code replay, bounded OTP rate-limiting (`<=5` probes without brute-force), remember-device / trusted-device cookie security (entropy, `HttpOnly`, `Secure`, and `Max-Age <= 30 days`), session rotation after MFA verification, session invalidation after MFA change, and explicit reporting of unsupplied test prerequisites (`test_prerequisites_not_supplied`).
  - **Cross-Origin, Cross-Domain & Connected-Asset Boundary Testing (`asset_discovery.py`, `scope.py`)**: Enforces the 7-step connected-asset authorization workflow (`ConnectedAssetBoundaryManager`), automatically marking out-of-scope discovered assets as `DISCOVERED — NOT AUTHORIZED` until explicitly approved by the operator, and evaluating cross-origin CORS trust relationships, shared wildcard cookie domain boundaries (`Domain=.company.com`), redirect trust boundaries, and security-control drift across approved connected company assets.
  - **Optional Contained Browser & Dynamic JS Assessment (`browser_assessment.py`, `dynamic_js_analyzer.py`, `js_analyzer.py`)**: Optional Playwright headless browser integration with deterministic DOM/SPA fallback (`is_playwright_available()`, `run_browser_and_dom_security_checks()`), strict `BrowserRequestInterceptor` blocking third-party scripts/iframes/WebSockets, SPA route discovery, DOM XSS source-to-sink and synthetic canary tracking, `postMessage` origin checks, Web Storage (`localStorage`/`sessionStorage`) token inspection, and bounded screenshot evidence.
  - **Full API, GraphQL, Multi-Protocol TLS & Business-Logic Testing (`api_discovery.py`, `api_testing.py`, `asset_discovery.py`, `form_assessment.py`, `business_logic.py`)**: OpenAPI/Swagger schema constraint auditing (`missing_input_constraints`), excessive data exposure schema detection (`excessive_data_exposure_indicators`), documented-vs-discovered shadow route comparison (`compare_documented_vs_discovered_routes`), GraphQL introspection and nested query-depth indicator evaluation, bounded multi-protocol (`TLSv1.3`–`TLSv1.0`) and cipher-suite enumeration (`enumerate_tls_protocols_and_ciphers`) preserving certificate verification, synthetic test-data isolation (`scancrawl-test-*`), HTML5 vs server-side validation checks, active CSRF verification, BOLA/IDOR ownership checks, mass-assignment/privilege escalation checks, price/quantity integrity checks, multi-step workflow sequencing, and a 15-domain structured manual business-logic workflow assessment guide (`generate_structured_manual_workflow_guide`).
  - **Credential Classification & Data Protection (`credential_assessment.py`, `evidence.py`, `all_mode_auth.py`, `network_containment.py`)**: Shannon entropy & placeholder false-positive filtering, zero-knowledge redaction, strict prohibition on testing response-discovered credentials, `argon2-cffi` RFC 9106 Argon2id password hashing (with bit-for-bit verified pure-Python fallback), `CredentialVault` (`cryptography` AES-256-GCM AEAD + 50,000-iteration PBKDF2-HMAC-SHA256 key derivation with CTR-HMAC fallback), `SecureTempWorkspace` (`0o700`/`0o600` permissions with zero-fill wipe), `0o600` report access controls, crash recovery checkpoints, resource/disk budgets, and a cryptographically hash-chained `AuditTrailLedger`.

## Quick Start — Interactive Terminal Workflow

SCAN CRAWL launches directly into an interactive terminal application with **one command** on every supported platform — no complex Python commands or URL arguments required:

1. **Install once** using your platform's installer (`bash install-termux.sh`, `install.bat`, `install.ps1`, or `./install.sh`).
2. **Launch with one command** (no URL needed):
   - **Android Termux**: `bash scan-crawl.sh` (or `./scan-crawl.sh`)
   - **Windows CMD**: `scan-crawl.bat`
   - **Windows PowerShell**: `powershell -ExecutionPolicy Bypass -File .\scan-crawl.ps1` (or `.\scan-crawl.ps1` if `CurrentUser RemoteSigned` is enabled)
   - **Ubuntu Linux**: `./scan-crawl.sh`
   - **Kali Linux**: `./scan-crawl.sh`
3. **Enter a target URL** at the `Target URL:` prompt (include `http://` or `https://`, e.g., `https://company-example.com`). Invalid or out-of-scope URLs are explained cleanly so you can retry without silently changing the target. Built-in interactive commands are also available directly at the prompt: `help`, `profile <standard|quick|deep|api-focused|ci>`, `env`, `reports`, and `exit`.
4. **Confirm authorization** at `Do you have permission to assess this target? [y/N]:`.
5. **Select your security assessment** from the 9-option **Assessment Selection Menu** (`module_registry.py`):
   - `[1] EVERYTHING` — Standard comprehensive assessment running every installed and supported passive and safe active assessment module applicable to the approved scope with one unified report, live module execution progress, and explicit reporting of any skipped modules and why they were skipped.
   - `[2] ALL — ADVANCED AUTHORIZED RED-TEAM ASSESSMENT` — High-security company-authorized red-team assessment mode protected by a 4-step security gate:
     1. **Step 1 — Password Verification**: Hidden password input verified against an RFC 9106 **Argon2id** PHC hash (`all_mode_auth.py` backed by `argon2-cffi`, stored locally in untracked `.scan_crawl_all_auth.json` or `SCAN_CRAWL_ALL_PASSWORD_HASH`) with exponential backoff and temporary 60-second lockout after 3 failed attempts.
     2. **Step 2 — Company Authorization**: Explicit `[1] YES — I CONFIRM AUTHORIZATION` / `[2] NO — CANCEL` company red-team confirmation.
     3. **Step 3 — Target & Asset Scope**: Passive discovery of candidate related assets (subdomains, API hosts, auth services, company integrations, and third-party providers). Marks unapproved assets as `DISCOVERED — NOT AUTHORIZED`, requires explicit operator approval before adding company-owned origins to scope, and rejects external third-party systems.
     4. **Step 4 — Assessment Intensity & Disruptive Check Acceptance**: Displays the full assessment intensity summary and potentially disruptive active checks (`nmap`, `sqlmap`, controlled form/auth/MFA/API probes) and requires explicit operator acceptance (`[1] YES — I ACCEPT ASSESSMENT INTENSITY & START ALL-MODE ASSESSMENT`) before proceeding, with emergency-stop support.
   - `[3] Website Security` — Quick-selection category for headers, cookies, CORS, discovery files, bounded crawling, mixed content, SRI, and technology fingerprinting.
   - `[4] Authentication & MFA Security` — Quick-selection category for login/session security, session fixation/reuse, password-reset security, auth downgrade paths, MFA enforcement, OTP rate-limiting/replay/expiration, remember-device cookies, and role/privilege boundaries.
   - `[5] API Security` — Quick-selection category for OpenAPI/Swagger inventory, REST/GraphQL authentication, BOLA/IDOR, BFLA, rate limiting, and input validation.
   - `[6] Browser & JavaScript Security` — Quick-selection category for static JS/source maps, optional contained Playwright/DOM browser discovery, DOM XSS sinks, `postMessage` handlers, and `localStorage`/`sessionStorage` token exposure.
   - `[7] Infrastructure & Network Security` — Quick-selection category for DNS security records, TLS/cipher inspection, and optional permitted port/path exposure checks.
   - `[8] Forms & Business Logic Security` — Quick-selection category for form classification, input validation, parameter tampering, CSRF protection, multi-step workflow consistency, and business-logic invariant checks.
   - `[9] OTHERS — INDIVIDUAL ASSESSMENT MODULES` — Opens the numbered **Individual Assessment Modules** submenu (`[1] Credential & Secret Exposure Verification`, `[2] Cross-Origin, Cross-Domain & Connected Asset Boundary Assessment`, `[3] DNS Security & Zone Posture Assessment`, `[4] GraphQL Endpoint Discovery & Schema Introspection Assessment`, `[5] Advanced TLS Cipher Grading, Forward Secrecy & AEAD Posture`, `[6] Bounded SQL Injection Indicator Assessment`, `[7] Dependency & Third-Party Library Security Audit`, `[8] Attack-Path Correlation & Root-Cause Clustering`, `[9] Historical Comparison & Remediation Verification`) with real-time dependency/availability status, single or multi-module selection (e.g., `2`, `1,3,8`, or `1-4`), and navigation (`back`, `main`, `exit`).
6. **Monitor live progress**: watch real module-by-module progress (`0%`–`100%`), module state counts (`completed`, `pending`, `failed`, `skipped`), elapsed time, requests completed, pages discovered, and findings identified while the large `SCAN CRAWL` banner remains preserved at the top. Interrupted, unreachable, or stopped-early scans never falsely show `100%` or `COMPLETED` and preserve partial findings in clearly labelled partial reports.
7. **Review findings & locate exact reports**: when finished, SCAN CRAWL displays the severity breakdown (`Critical`, `High`, `Medium`, `Low`, `Informational`), **Confirmed vs. Unverified/Observed** counts, checks with unsupplied prerequisites, a **Top Findings Preview**, and exact **absolute paths** to a unique, non-overwriting report directory (e.g., `<project>/reports/scan_2026-11-30_001`) and every generated format (**TXT**, **JSON**, **SARIF**, **Markdown**, and **HTML**).
8. **Post-scan actions**: choose `[1] View report location`, `[2] Run another scan`, `[3] Exit`, or `[4] View findings details`.

*(All direct CLI & CI/CD flags remain 100% supported whenever you pass a target URL on the command line.)*

## Installation & Platform Guides

All five supported environments run **one shared Python scanning engine** (`start.py` + `interactive_ui.py`) with isolated `.venv` dependency installation and native platform launchers.

### Prerequisites (All Platforms)
- **Python 3.10+** (verified in CI across Python 3.10–3.14 on Ubuntu and Windows).
- **Dependencies**: `requests>=2.32.2`, `beautifulsoup4>=4.12.0`, `argon2-cffi>=23.1.0`, and `cryptography>=42.0.0` (`requirements.txt`). Pure-Python RFC 9106 Argon2id and PBKDF2-CTR-HMAC fallbacks remain available if binary wheels are unavailable on restricted platforms.
- **Verify readiness anytime (zero network requests)**: run the platform launcher with `--check-env`.

---

### 1. Android Termux
- **Prerequisites**: Termux (from F-Droid / GitHub releases) and `git`. No root required.
- **Install**:
  ```bash
  pkg update && pkg install -y python git
  git clone https://github.com/Madubuezejoshua/Scan-Crawl.git
  cd Scan-Crawl
  bash install-termux.sh
  ```
- **Optional Active Tool**:
  ```bash
  bash install-termux.sh --with-nmap
  # or later: pkg install -y nmap
  ```
- **Startup Commands**:
  ```bash
  # One-command interactive mode (recommended)
  bash scan-crawl.sh

  # Environment check or direct CLI mode
  bash scan-crawl.sh --check-env
  bash scan-crawl.sh https://your-authorized-host.example --authorized --profile quick
  ```
- **Termux Notes & Limitations**:
  - Uses `bash install-termux.sh` / `bash scan-crawl.sh` so execution works even if `termux-exec` is unavailable.
  - `sqlmap` is not packaged in default Termux `pkg` repositories; passive scans and `--active` Python TCP socket / built-in path checks work natively without it.
  - Non-rooted Android cannot send raw SYN packets; missing or restricted `nmap` degrades cleanly to the built-in Python TCP socket check.
  - Narrow mobile screens (`34`–`67` columns) automatically render a large, readable stacked `SCAN` / `CRAWL` ASCII banner (or use optional `toilet`/`figlet` + `lolcat` via `bash install-termux.sh --with-banner-tools`); `--profile quick` minimizes CPU, battery, and mobile data usage.
  - TLS verification uses `certifi` (`requests.certs.where()`) with fallback to `$PREFIX/etc/tls/cert.pem`.
- **Troubleshooting**: If `python -m venv` fails on older Termux installations, run `pkg upgrade -y && pkg install -y python` and re-run `bash install-termux.sh`.

---

### 2. Windows Command Prompt (CMD)
- **Prerequisites**: Python 3.10+ from [python.org](https://www.python.org/downloads/windows/) (check **"Add python.exe to PATH"** or install the `py` launcher).
- **Install** (handles directory paths containing spaces automatically):
  ```cmd
  install.bat
  ```
- **Optional Active Tools** (authorized `--active` checks only; never required for core scans):
  ```cmd
  winget install Insecure.Nmap
  choco install nmap sqlmap
  ```
  (Standard `C:\Program Files (x86)\Nmap\nmap.exe` and `C:\Program Files\Nmap\nmap.exe` paths are auto-discovered even before reopening CMD. `dirb` is intentionally not used.)
- **Startup Commands**:
  ```cmd
  :: One-command interactive mode (recommended)
  scan-crawl.bat

  :: Environment check or direct CLI mode
  scan-crawl.bat --check-env
  scan-crawl.bat https://your-authorized-host.example --authorized
  ```
- **Windows CMD Notes & Troubleshooting**:
  - `scan-crawl.bat` preserves exact exit codes (`0`, `1`, `2`) for batch scripts and CI.
  - Console output enables UTF-8 and Windows Virtual Terminal (VT100) processing automatically, falling back cleanly to plain ASCII when `NO_COLOR=1` is set or VT100 is unavailable.
  - If Windows opens the Microsoft Store when typing `python`, disable App Execution Aliases for `python.exe` in Windows Settings or install Python from python.org (`install.bat` automatically skips broken Store stubs and checks `py -3`).

---

### 3. Windows PowerShell
- **Prerequisites**: Windows PowerShell 5.1 or PowerShell 7+ (`pwsh`) and Python 3.10+.
- **Install** (safe per-process execution policy — **never** globally disable Windows execution policy):
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\install.ps1
  ```
  *(Optional: inspect active tool status during setup with `-WithActiveTools`.)*
- **Optional Active Tools**:
  ```powershell
  winget install Insecure.Nmap
  # Optional (if Chocolatey is installed): choco install nmap sqlmap
  ```
- **Startup Commands**:
  ```powershell
  # One-command interactive mode (recommended)
  powershell -ExecutionPolicy Bypass -File .\scan-crawl.ps1

  # Environment check or direct CLI mode
  powershell -ExecutionPolicy Bypass -File .\scan-crawl.ps1 --check-env
  powershell -ExecutionPolicy Bypass -File .\scan-crawl.ps1 https://your-authorized-host.example --authorized
  ```
  *(If you prefer running `.\scan-crawl.ps1` directly without `-ExecutionPolicy Bypass`, you may scope the policy to your user only: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.)*
- **PowerShell Notes & Troubleshooting**:
  - `$PSScriptRoot` and `@args` preserve paths with spaces and quoted CLI flags accurately, and `scan-crawl.ps1` forwards `$LASTEXITCODE` (`0`, `1`, `2`).
  - Tested against PowerShell 5.1 native-command `stderr` handling so `pip` notices never abort installation.

---

### 4. Ubuntu Linux
- **Prerequisites**: Python 3.10+ and `python3-venv` (`sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip`).
- **Install** (PEP 668 compliant — creates an isolated `.venv` inside the project directory; never uses `--break-system-packages`):
  ```bash
  ./install.sh
  ```
  Pass `--with-active-tools` only if you want `apt-get` to install optional `nmap` and `sqlmap`:
  ```bash
  ./install.sh --with-active-tools
  ```
- **Startup Commands**:
  ```bash
  # One-command interactive mode (recommended)
  ./scan-crawl.sh

  # Environment check or direct CLI mode
  ./scan-crawl.sh --check-env
  ./scan-crawl.sh https://your-authorized-host.example --authorized
  ```
- **Ubuntu Troubleshooting**: If `python3 -m venv` fails on minimal Ubuntu server/container images, install `sudo apt-get update && sudo apt-get install -y python3-venv` and re-run `./install.sh` (partial `.venv` directories are automatically cleaned up on failure).

---

### 5. Kali Linux
- **Prerequisites**: Python 3.10+ and `python3-venv` (`sudo apt-get update && sudo apt-get install -y python3-venv` if not already installed).
- **Install** (respects Kali's PEP 668 externally managed Python by isolating dependencies in `.venv` — **never** modifies system Python packages):
  ```bash
  ./install.sh
  ```
  *(On Kali, `./install.sh` automatically detects already-installed `nmap` and `sqlmap` binaries on `PATH`. Pass `--with-active-tools` only if either optional binary is missing on a minimal Kali image.)*
- **Startup Commands**:
  ```bash
  # One-command interactive mode (recommended)
  ./scan-crawl.sh

  # Environment check or direct CLI mode
  ./scan-crawl.sh --check-env
  ./scan-crawl.sh https://your-authorized-host.example --authorized
  ```
- **Kali Notes & Limitations**:
  - Do **not** run `pip install --break-system-packages`; `./install.sh` + `./scan-crawl.sh` keeps all Python packages isolated inside `.venv` while still detecting system Kali security tools (`nmap`, `sqlmap`) on `PATH`.
  - External `dirb` is intentionally never invoked even if preinstalled on Kali, because its redirects cannot be constrained to a single authorized origin.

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

CI / organizational reporting & baseline regression workflow:
```bash
# Save an initial sanitized baseline
python start.py https://your-authorized-host.example \
  --authorized --no-banner --output-dir ./reports --format all \
  --save-baseline ./baselines/prod-baseline.json

# Compare a subsequent scan against the baseline with profile, triage ledger, and history tracking
python start.py https://your-authorized-host.example \
  --authorized --profile ci --output-dir ./reports --format all-html \
  --baseline ./baselines/prod-baseline.json \
  --triage-file ./security/triage.json \
  --history-dir ./security/history \
  --fail-on-regression --fail-on high \
  --authorization-ref CHG-12345 --assessor appsec-ci
```

### CLI Options
- `--authorized`: Required confirmation that you have permission to assess the target (cannot be set via `--config`).
- `--profile NAME`: Select a reusable scan preset: `standard` (default), `quick`, `deep`, `ci`, or `api-focused`. Precedence is always `CLI > --config > --profile > defaults`, while all hard safety ceilings remain enforced.
- `--config PATH`: Load non-authorization scan settings from a local JSON file (max 256 KiB, rejects unknown keys and strictly forbids `authorized`).
- `--active`: Opt into Nmap/socket port checks, SQLMap (IP-literal targets only), and built-in path checks.
- `--enable-module LIST`: Comma-separated list of specific active assessment modules to permit when `--active` is set.
- `--additional-origin URL`: Explicitly approve an additional in-scope origin (`scheme://host[:port]`) for multi-origin applications (unapproved subdomains remain isolated and blocked).
- `--allow-private`: Opt into explicit RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and RFC4193 ULA (`fc00::/7`) private destinations (loopback, link-local, cloud metadata `169.254.169.254` / `fd00:ec2::254`, multicast, unspecified, `0.0.0.0/8`, IANA special-use/benchmarking/ORCHID/CGNAT/NAT64/6to4/Teredo, and embedded non-routable IPv4-mapped IPv6 addresses remain strictly blocked).
- `--output-dir DIR`: Output directory for generated reports (default: `.`).
- `--format LIST`: Comma-separated subset of `txt,json,sarif,md,html`, `all` (`txt,json,sarif,md`), or `all-html` (`txt,json,sarif,md,html`) (default from profile: `txt,json`).
- `--fail-on LEVEL`: Exit with status `2` if any active (non-accepted-risk) finding meets or exceeds `informational`, `low`, `medium`, `high`, or `critical` (default: `none`).
- `--baseline PATH`: Compare current findings against a sanitized baseline JSON file.
- `--save-baseline PATH`: Save a sanitized baseline JSON snapshot (no raw evidence or credentials).
- `--fail-on-regression`: Exit with status `2` if active new or severity-escalated findings appear relative to `--baseline`.
- `--verify-remediation`: Explicitly verify remediation status (`verified_fixed`, `partially_mitigated`, `still_present`, `regressed`) against `--baseline` or `--history-dir`.
- `--triage-file PATH`: Load a local JSON triage/risk-acceptance ledger (`entries` list with `finding_id`, `status`, `reason`, optional `owner`, `ticket`, and ISO-8601 `expires_at`). Active `accepted_risk` entries emit SARIF 2.1.0 `suppressions` and are excluded from CI gate failure counts; expired risk acceptances automatically transition to `reopened`.
- `--history-dir DIR`: Persist sanitized per-target scan history JSON snapshots and update `central_history_index.json` across targets (bounded to 50 runs/target, zero raw evidence or credentials) to track resolved and reopened findings across runs.
- `--max-requests N`: Cap built-in HTTP requests per scan (`1`–`100`, default from profile: `40`).
- `--timeout SECONDS`: Cap overall scan wall-clock time (`1`–`600`, default from profile: `600`).
- `--no-crawl`: Disable same-origin multi-page crawling and inspect only the landing page.
- `--max-depth N`: Maximum same-origin crawl depth (`0`–`5`, default from profile: `2`).
- `--max-pages N`: Maximum crawled HTML pages (`1`–`30`, default from profile: `8`).
- `--no-js-analysis`: Disable static JavaScript and source-map analysis.
- `--no-api-discovery`: Disable static OpenAPI/Swagger API discovery.
- `--no-dns-security`: Disable passive SPF/DMARC/CAA/DNSSEC domain posture evaluation.
- `--no-graphql-check`: Disable same-origin GraphQL endpoint & introspection discovery.
- `--enable-browser`: Enable optional contained Playwright / DOM browser assessment within the approved scope.
- `--authorization-ref TEXT`: Optional ticket/change authorization reference recorded in reports.
- `--assessor TEXT`: Optional assessor/team identifier recorded in reports.
- `--no-banner`: Suppress the startup ASCII banner.
- `--check-env`: Print local platform, Python, TLS CA bundle, terminal, dependency, and optional-tool readiness without sending any network request.
- `-i`, `--interactive`: Explicitly launch the interactive SCAN CRAWL terminal interface (default when no URL is supplied).
- `--non-interactive`: Disable interactive mode and require target URL and `--authorized` on the command line (useful for automation).

## Scope & Safety Controls
- **Origin, Subdomain Isolation & Method Enforcement**: Single normalized scheme/hostname/port origin by default (plus any explicitly approved `--additional-origin`); unapproved subdomains, third-party CDN/analytics domains, external form actions, third-party iframes, and unauthorized WebSocket endpoints are strictly blocked and logged in `scope_escape_events`. Embedded URL credentials (including empty `@` authority) are rejected, and case-insensitive `Host` header overrides are stripped. By default only bodyless `GET` and `OPTIONS` HTTP requests are permitted; state-changing operations require explicit active-mode and module permissions, and destructive/financial operations are blocked automatically.
- **DNS Validation, Cloud Metadata Blocking, Cross-Version IPv6 & IP Pinning**: DNS resolution runs in a bounded helper subprocess with a 5-second timeout (IP-literal targets skip the DNS helper). Cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`) are unconditionally blocked even when `--allow-private` is enabled. Targets may resolve to at most 16 validated IPs. IPv4-mapped IPv6 addresses are unwrapped before reserve checks and formatted canonically (`::ffff:x.x.x.x`) across Python 3.10–3.14. Built-in HTTP/TLS requests connect to a validated IP while preserving the approved hostname for `Host`, TLS SNI, and CA-verified certificate hostname checks. Any DNS change mid-scan aborts remaining checks immediately while writing diagnostic reports.
- **Proxy, Redirect & Resource Caps**: Environment proxies are disabled (`trust_env = False`), TLS verification is enforced, and redirects follow at most 3 same-origin hops (malformed `Location` headers safely stop redirect following without crashing). Response bodies are streamed and capped at 2 MiB; scans are bounded by request count, crawl depth/page/resource caps, JS file/total byte caps (512 KiB/file, 2 MiB total), API spec size caps (1 MiB), artifact disk budgets (32 MiB cap, 16 MiB free-disk floor), and wall-clock deadline.
- **Bounded Subprocesses & External Tool Validation**: External tools (`nmap`, `sqlmap`) are pre-validated against `ActiveSafetyController.validate_external_tool_invocation()` and run without a shell (`shell=False`), closed stdin, 1 MiB combined stdout/stderr cap, per-tool timeouts (60s Nmap, 300s SQLMap bounded by overall deadline), and unconditional process-tree cleanup.

## Output & Testing
Reports are written as `report_<safe-host>_<port>.{txt,json,sarif,md,html}` inside `--output-dir` with owner-only `0o600` permissions applied automatically where supported. Query strings, URL fragments, embedded userinfo, `Authorization` (`Bearer` & `Basic`), `Cookie`/`Set-Cookie`, `X-Api-Key`, TOTP seeds, and matched credential values are redacted from logs, errors, evidence, and finding fields.

### Exit Codes
- `0`: Scan completed (and no `--fail-on` or `--fail-on-regression` gate triggered).
- `1`: Invalid CLI arguments/URL, missing authorization/dependency, invalid baseline file, report write error, or user interruption (`Ctrl+C`).
- `2`: Policy gate triggered (`--fail-on` severity threshold exceeded or `--fail-on-regression` detected new/escalated findings).

### Known Scope & Assessment Limitations
- **Multi-Page vs. Single-Page Applications (SPA)**: Bounded HTML crawling (`crawler.py`) discovers same-origin HTML links, pagination (`<link rel="next|prev">`), forms, `sitemap.xml`, and `robots.txt` `Sitemap:` entries. For JavaScript-rendered SPAs, `js_analyzer.py` and `dynamic_js_analyzer.py` extract client-side SPA routes (`spa_routes_discovered`) statically without executing untrusted JS, and reports distinguish `application_type` (`multi_page` vs. `single_page_application` vs. `single_page`), server-inspected HTML pages vs. static SPA/API routes, and `inspection_mode`.
- **ALL Mode & 6-Tier Module Outcomes**: Selecting `[2] ALL` sets `profile="all"` (`max_depth=4`, `max_pages=20`, `max_requests=90`), executes modules in dependency-aware phase order, and records one of six meaningful outcomes per module (`Completed with observations`, `Completed with no findings`, `Not applicable`, `Skipped because prerequisites are missing`, `Failed with an actionable error`, `Partially completed`).
- **Optional Playwright Browser**: Headless browser rendering via `playwright` is strictly optional (`--enable-browser`); when `playwright` is not installed, `BrowserAutomationEngine` uses its deterministic `controlled_dom_adapter` so Termux, Windows, Ubuntu, and Kali work without heavyweight browser downloads.
- **YAML OpenAPI Parsing**: Uses `yaml.safe_load` when optional `PyYAML` is installed, or the built-in bounded YAML subset parser (`parse_safe_yaml_subset`) when running purely from `requirements.txt`.
- **Optional External Tools**: `nmap`, `sqlmap`, `toilet`, `figlet`, and `lolcat` are optional; passive scans run cleanly without any external tools installed.

Run the local test suite (controlled local/loopback/local-CA fixtures only):
```bash
python -m unittest discover -s . -p "test_*.py" -v
```

**Disclaimer:** Use only on systems you own or have explicit permission to assess. A clean first-pass scan does not prove an application is secure.

