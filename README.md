# 🛡️ Python SSH Threat Detection & Log Analyzer

## 🧠 End-to-End SOC Analyst & Detection Engineering Project

### Turning Raw Linux SSH Authentication Logs into Risk-Scored Alerts, MITRE ATT&CK Mappings & Actionable Incident Investigations

⭐ If you enjoy **Cybersecurity, Blue Team, SOC Operations, Detection Engineering, and Python Security Automation**, consider starring this repository.

**Python 3.12+ | Flask | SQLite | Pytest | MITRE ATT&CK | Detection Engineering | SOC Triage**

> **⚠️ Educational Disclaimer:** This project is built strictly for **defensive security learning, authorized home-lab testing, and SOC Analyst portfolio demonstration**. It contains **no offensive scanning, exploitation, or brute-force execution tools**. All sample datasets use fake usernames and RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Never run authentication testing against systems you do not own or have explicit permission to assess.

---

# 📌 About This Project

**Python SSH Threat Detection & Log Analyzer** is a local, defensive security platform designed to mirror the real workflow of a **SOC Analyst L1 / Detection Engineer**.

Starting from raw Linux SSH authentication logs (`/var/log/auth.log` or uploaded exports), the tool parses and validates every line, identifies suspicious behavior inside configurable time windows, computes a transparent `0–100` risk score, maps findings conservatively to **MITRE ATT&CK**, persists incidents in **SQLite**, and presents everything inside a **zero-CDN, localhost-only SOC dashboard**.

The project implements the full defensive detection pipeline:

✅ Strict Linux OpenSSH & PAM log parsing with UTC normalization & IPv4 validation (`ipaddress`)

✅ Multi-file log ingestion with overlap-safe duplicate event handling

✅ Time-windowed threat detection (brute-force escalation, password spraying, username guessing, invalid users, compromise correlation)

✅ Transparent, deterministic `0–100` risk-scoring engine with anti-double-counting protection

✅ Structured alert lifecycle (`NEW`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`) with analyst recommendations

✅ Safe JSON & RFC-4180 CSV exports protected against **CSV formula injection (CWE-1236)**

✅ Conservative, evidence-based **MITRE ATT&CK** mapping (`T1110`, `T1110.001`, `T1110.003`, `T1078`)

✅ SQLite-backed incident investigation workflow (analyst assignment, timestamped notes, conclusions & full status audit trail)

✅ Offline local Flask SOC dashboard with inline SVG analytics, CSRF protection & security headers

✅ **135 passing pytest tests** covering unit, boundary, edge-case, negative & security scenarios

---

# 📸 Project Screenshots

## 🖥️ SOC Dashboard Overview

Real-time local overview displaying KPI summary cards, inline SVG severity distribution donut chart, UTC incident timeline, peak-deduplicated attacker IPs, most targeted usernames, rule distribution, multi-criteria filters, and log upload/analysis controls — with **zero external CDNs**.

![SOC Dashboard Overview](docs/screenshots/dashboard_overview.png)

---

## 🔍 Alert Detail, Risk Breakdown & MITRE ATT&CK Workbench

Investigation view showing the exact `0–100` risk-score calculation, conservative MITRE ATT&CK mappings with confidence and rationale, recommended SOC L1 actions, preserved raw log evidence, and SQLite-backed investigation actions.

![Alert Detail and Investigation Workbench](docs/screenshots/alert_detail.png)

---

## 🚀 Getting Started

No Docker, cloud account, paid API, or external database required.

### 1. Clone the Repository

```bash
git clone <your-repo-url>
cd Bruteforce-detection-lab-main
```

### 2. Create and Activate a Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Lightweight Dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the Automated Test Suite

```bash
python -m pytest -v
```

### 5. Launch the Local SOC Dashboard

```bash
python app.py
```

Open:

```text
http://127.0.0.1:5000
```

> By default, the app binds strictly to **`127.0.0.1`** (localhost only) with `debug=False`. Click **Load Sample Log** to analyze the included synthetic SSH logs immediately.

### 6. Run the Backward-Compatible CLI Detector

```bash
# Human-readable analyst report
python detect_bruteforce.py --log-file sample_auth.log --verbose

# JSON report (structured for SIEM ingestion)
python detect_bruteforce.py --log-file sample_auth.log --output-format json

# CSV report (formula-injection protected)
python detect_bruteforce.py --log-file sample_auth.log --output-format csv
```

---

# 📊 Project Snapshot

| Metric | Value |
| --- | --- |
| Primary Language | Python (`3.12+` compatible; tested on `3.14.4`) |
| Runtime Dependencies | `Flask 3.1.3` (dashboard), Python stdlib (parser/detector/scorer/MITRE/SQLite) |
| Test Framework | `pytest 9.2.0` — **135 passed, 0 failed** |
| Detection Rules | `5` configurable time-windowed rules |
| Risk Scoring | Deterministic `0–100` formula (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) |
| MITRE ATT&CK Coverage | `T1110`, `T1110.001`, `T1110.003`, `T1078` (evidence-gated) |
| Persistence | Built-in **SQLite** (`6` normalized tables, `8` indexes, foreign keys ON) |
| Security Controls | CSRF, XSS autoescape, parameterized SQL, CWE-1236 CSV protection, CSP, localhost default |
| External CDNs / Cloud | `0` (100% offline local execution) |

---

# 🚨 Problem Statement

Linux servers exposed to networks constantly receive automated SSH login probes and credential-stuffing traffic.

Without structured detection and triage tooling:

- Raw `auth.log` lines are noisy, inconsistent, and difficult to review manually.
- Malformed lines, timezone differences, and rotated log overlaps corrupt naive counts.
- Simple threshold counters under-report large bursts or flood analysts with duplicate alerts.
- Analysts lack a single place to inspect raw evidence, track notes, assign ownership, and record incident conclusions.

This project solves those challenges with a modular, transparent, beginner-friendly defensive pipeline where **every alert explains exactly *why* it fired and *how* its score was calculated**.

---

# 🏗️ Architecture Diagram

```mermaid
flowchart LR
    A["Linux SSH Auth Logs<br/>(sample_auth.log / .log / .txt / pasted text)"] --> B["Phase 2: Parser<br/>(ssh_analyzer/parser.py)<br/>UTC + IPv4 + Dedup + Raw Evidence"]
    B --> C["Phase 3: Detection Engine<br/>(ssh_analyzer/detector.py)<br/>5 Time-Windowed Rules"]
    C --> D["Phase 4: Risk Scoring<br/>(ssh_analyzer/scoring.py)<br/>0-100 Formula + Overlap Guard"]
    D --> E["Phase 5: Alert Manager<br/>(ssh_analyzer/alerts.py)<br/>Alert ID + Status + Safe Exports"]
    E --> F["Phase 6: MITRE Mapper<br/>(ssh_analyzer/mitre.py)<br/>T1110 / .001 / .003 / T1078"]
    E --> G["Phase 7: SQLite Store<br/>(ssh_analyzer/database.py)<br/>6 Tables + Audit Trail"]
    F --> G
    G --> H["Phase 8: Local SOC Dashboard<br/>(app.py + inline SVG)<br/>http://127.0.0.1:5000"]
    H --> I["JSON & Formula-Safe CSV<br/>Investigation Reports"]
```

---

# 🛡️ Threat Detection Capabilities

All thresholds are configurable via [`DetectionConfig`](file:///home/vivek/Downloads/Cyber/Bruteforce-detection-lab-main/ssh_analyzer/models.py) and default to a **5-minute (`300s`) sliding window**.

| Rule ID | Behavior Detected | Default Threshold | Severity Logic |
| --- | --- | --- | --- |
| `ssh_brute_force` | Repeated failed SSH logins from one source IP using a peak two-pointer sliding window (fixes burst under-counting) | `5` / `10` / `20` failures in `300s` | `5–9`: **MEDIUM**, `10–19`: **HIGH**, `20+`: **CRITICAL** |
| `password_spraying` | Single IP attempting multiple distinct known usernames (ignores `"unknown"` placeholders) | `3` distinct usernames in `300s` | **MEDIUM** (`3–8`), **HIGH** (`9+`) |
| `repeated_failures_for_username` | Focused password guessing against one specific account from one IP | `5` failures on 1 user in `300s` | Escalates with brute-force tiers |
| `success_after_failures` | Successful SSH login chronologically preceded by repeated failures from the same IP | `5` failures within `300s` before success | **CRITICAL** (never flags login *before* failures) |
| `repeated_invalid_users` | Repeated attempts targeting non-existent usernames (collapses paired OpenSSH `Invalid user` + `Failed password` lines so 1 attempt counts once) | `3` invalid-user attempts in `300s` | **MEDIUM** (`3–9`), **HIGH** (`10+`) |

### Log Formats Supported (`ssh_analyzer/parser.py`)
- `Failed password / publickey / keyboard-interactive/pam for [invalid user] <user> from <ip> port <port>`
- `Accepted <method> for <user> from <ip> port <port>`
- Standalone `Invalid user <user> from <ip> port <port>`
- `PAM <N> more authentication failures; ... rhost=<ip> [user=<user>]`
- Single `authentication failure; ... rhost=<ip> [user=<user>]`
- `Disconnected from / Connection closed by / Connection reset by (invalid|authenticating) user ...`
- `Connection from <ip>` and `Did not receive identification string from <ip>`
- Both **ISO-8601** (with timezone offsets normalized to UTC) and classic **syslog** timestamps (leap-year validated)

---

# 📊 Transparent Risk Scoring Methodology

Implemented in [`ssh_analyzer/scoring.py`](file:///home/vivek/Downloads/Cyber/Bruteforce-detection-lab-main/ssh_analyzer/scoring.py). Scoring is **100% deterministic**: identical findings always yield identical scores and breakdowns.

### Formula

```text
raw_score = base_score
          + failed_attempts_points     (0–25)
          + rule_severity_points       (0–15)
          + username_spread_points     (0–10)
          + success_after_failures     (0 or 15)
          + evidence_strength_points   (0–10)

final_score = clamp(raw_score, 0, 100)
```

### Severity Bands

| Band | Risk Score Range |
| --- | --- |
| **LOW** | `0 – 24` |
| **MEDIUM** | `25 – 49` |
| **HIGH** | `50 – 74` |
| **CRITICAL** | `75 – 100` |

### Scoring Factors

| Factor | Max Points | Calculation |
| --- | --- | --- |
| **Rule Base Score** | `15 – 40` | `success_after_failures=40`, `ssh_brute_force=25`, `password_spraying=22`, `repeated_failures_for_username=20`, `repeated_invalid_users=15` |
| **Failed Attempts** | `25` | `0 → 0`, `1–4 → 5`, `5–9 → 10`, `10–19 → 18`, `20+ → 25` |
| **Rule Severity** | `15` | `LOW → 0`, `MEDIUM → 5`, `HIGH → 10`, `CRITICAL → 15` |
| **Username Spread** | `10` | `0–1 → 0`, `2 → 3`, `3–4 → 6`, `5+ → 10` |
| **Success After Failures** | `15` | `+15` only when a correlated successful login followed `>= 1` failure |
| **Evidence Strength** | `10` | `+2` raw log preserved, `+2` file/line traceable, `+2` SHA-256 fingerprinted, `+1` to `+4` event count |

### Anti-Double-Counting Protection
When `ssh_brute_force` and `password_spraying` trigger on the **same** 5 events, secondary alerts receive a `0`-point `correlation_check` note instead of stacking points. Aggregate IP summaries start at the **peak single finding score** and only add `+2` per genuinely **non-overlapping** evidence event (capped at `+10`).

---

# 🎯 MITRE ATT&CK Mapping

Implemented conservatively in [`ssh_analyzer/mitre.py`](file:///home/vivek/Downloads/Cyber/Bruteforce-detection-lab-main/ssh_analyzer/mitre.py). Techniques are **never** assigned blindly without supporting log evidence.

| Technique ID | Technique Name | Tactic | Assigned Only When |
| --- | --- | --- | --- |
| **`T1110`** | Brute Force | Credential Access | `>= 5` failures with failure evidence (or `>= 3` invalid-user attempts at `LOW` confidence) |
| **`T1110.001`** | Password Guessing | Credential Access | Repeated failures (`>= 3` / `>= 5`) targeting **one specific known account** |
| **`T1110.003`** | Password Spraying | Credential Access | Failures spanning **`>= 3` distinct known usernames** from one IP (excludes `"unknown"` & invalid-user scans) |
| **`T1078`** | Valid Accounts | Initial Access | `success_after_failures` has **`>= 3` preceding failures**, failure evidence, **and** an `accepted_login` evidence line — a normal login alone is **never** labeled `T1078` |

---

# 🗄️ SQLite Database Design

Built with Python's standard `sqlite3` module ([`ssh_analyzer/database.py`](file:///home/vivek/Downloads/Cyber/Bruteforce-detection-lab-main/ssh_analyzer/database.py)) with `PRAGMA foreign_keys = ON`, parameterized queries, `CHECK` constraints, `UNIQUE` dedup rules, and atomic transaction rollbacks.

```mermaid
erDiagram
    alerts ||--o{ alert_evidence : has
    alerts ||--o{ mitre_mappings : maps_to
    alerts ||--o| investigations : tracked_by
    investigations ||--o{ investigation_notes : contains
    investigations ||--o{ investigation_status_history : logs
```

| Table | Purpose |
| --- | --- |
| `alerts` | Core alert metadata, risk score (`0–100`), severity, lifecycle status |
| `alert_evidence` | Deduplicated supporting log lines (`source_file` stripped to basename) |
| `mitre_mappings` | Validated ATT&CK technique assignments, confidence & rationale |
| `investigations` | 1:1 incident ticket linked to an alert, assigned analyst, conclusion, `closed_at` |
| `investigation_notes` | Timestamped UTC analyst investigation notes |
| `investigation_status_history` | Complete audit trail of every status transition (`old → new`, actor, reason) |

---

# 🛠️ Technology Stack

- **Language:** Python 3.12+ (tested on Python `3.14.4`)
- **Web Framework:** Flask `3.1.3` (localhost-only, zero external CDNs)
- **Database:** SQLite (Python built-in `sqlite3`)
- **Visualization:** Pure inline SVG donut & timeline charts + responsive CSS bars
- **Testing:** `pytest 9.2.0`
- **Core Libraries:** Python stdlib (`re`, `ipaddress`, `hashlib`, `datetime`, `csv`, `json`, `hmac`, `secrets`, `dataclasses`, `sqlite3`)

---

# 📁 Project Structure

```text
Bruteforce-detection-lab-main/
├── ssh_analyzer/
│   ├── __init__.py          # Public package exports
│   ├── models.py            # AuthEvent, ParseResult, DetectionConfig, DetectionFinding
│   ├── parser.py            # Validated SSH/PAM parser, UTC normalization & dedup
│   ├── detector.py          # 5 configurable time-windowed threat detection rules
│   ├── scoring.py           # Deterministic 0-100 risk-scoring engine
│   ├── alerts.py            # Alert model, playbooks & formula-safe JSON/CSV exports
│   ├── mitre.py             # Conservative evidence-based MITRE ATT&CK mapper
│   └── database.py          # SQLite persistence, audit history & report exports
├── templates/
│   ├── base.html            # Shared offline SOC dashboard layout
│   ├── index.html           # KPIs, inline SVG charts, filters & log analyzer
│   ├── alert_detail.html    # Score breakdown, MITRE cards, evidence & investigation UI
│   ├── investigations.html  # Investigation queue & status filter
│   └── error.html           # Safe error pages (no stack traces)
├── samples/
│   ├── mixed_ssh_auth.log           # Synthetic multi-format log (RFC 5737 IPs)
│   └── overlapping_rotated_auth.log # Synthetic rotated overlap log
├── docs/screenshots/
│   ├── dashboard_overview.png
│   └── alert_detail.png
├── tests/
│   ├── test_parser.py           # 27 tests
│   ├── test_detector.py         # 23 tests
│   ├── test_scoring.py          # 23 tests
│   ├── test_alerts.py           # 21 tests
│   ├── test_mitre.py            # 10 tests
│   ├── test_database.py         #  8 tests
│   ├── test_dashboard.py        #  6 tests
│   ├── test_security_audit.py   #  9 tests
│   ├── test_detect_bruteforce.py#  5 tests (legacy CLI)
│   └── test_web_app.py          #  3 tests (legacy web regressions)
├── app.py                   # Flask SOC dashboard entrypoint (127.0.0.1:5000)
├── detect_bruteforce.py     # Backward-compatible legacy CLI detector
├── main.py                  # Alternative localhost entrypoint
├── sample_auth.log          # Original 12-line synthetic sample log
├── requirements.txt         # Flask & pytest
└── README.md
```

---

# 💻 Example Input & Output

### Sample Input (`sample_auth.log`)

```text
Apr  9 13:31:42 ubuntu sshd[1200]: Accepted password for analyst from 198.51.100.10 port 53120 ssh2
Apr  9 13:32:00 ubuntu sshd[1201]: Failed password for invalid user admin from 192.0.2.44 port 44550 ssh2
Apr  9 13:32:04 ubuntu sshd[1202]: Failed password for root from 192.0.2.44 port 44551 ssh2
Apr  9 13:32:09 ubuntu sshd[1203]: Failed password for invalid user test from 192.0.2.44 port 44552 ssh2
Apr  9 13:32:14 ubuntu sshd[1204]: Failed password for backup from 192.0.2.44 port 44553 ssh2
Apr  9 13:32:19 ubuntu sshd[1205]: Failed password for ubuntu from 192.0.2.44 port 44554 ssh2
Apr  9 13:32:27 ubuntu sshd[1206]: Accepted password for ubuntu from 192.0.2.44 port 44555 ssh2
Apr  9 13:34:10 ubuntu sshd[1301]: Failed password for deploy from 203.0.113.8 port 51200 ssh2
Apr  9 13:40:15 ubuntu sshd[1302]: Failed password for deploy from 203.0.113.8 port 51201 ssh2
Apr  9 13:41:50 ubuntu sshd[1401]: PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.99 user=service
Apr  9 13:45:00 ubuntu sshd[1501]: Disconnected from authenticating user guest 203.0.113.77 port 52000 [preauth]
This malformed sample line should be ignored safely by the parser.
```

### Sample Alert Output (Pipeline Summary)

```text
Alert SSH-130594645A75 [CRITICAL 99/100] (success_after_failures)
  -> T1078 (Valid Accounts) | Tactic: Initial Access | Confidence: HIGH
  -> T1110 (Brute Force)    | Tactic: Credential Access | Confidence: MEDIUM

Alert SSH-04D275A31B91 [HIGH 58/100] (ssh_brute_force)
  -> T1110 (Brute Force)       | Tactic: Credential Access | Confidence: MEDIUM
  -> T1110.003 (Password Spraying) | Tactic: Credential Access | Confidence: HIGH

Alert SSH-42990BD60BAE [HIGH 55/100] (password_spraying)
  -> T1110 (Brute Force)       | Tactic: Credential Access | Confidence: MEDIUM
  -> T1110.003 (Password Spraying) | Tactic: Credential Access | Confidence: HIGH

IP Risk Summary (anti-double-counting):
  192.0.2.44 -> 99/100 [CRITICAL] (peak=99, bonus=0, unique_events=6, findings=3)
```

---

# ✅ Testing & Security Audit Results

Executed inside `.venv`:

```text
.venv/bin/python -m pytest -v
============================== 135 passed in 0.75s ==============================
```

| Test Category | Coverage |
| --- | --- |
| Log Parsing & Validation | IPv4 (`ipaddress`), ISO/syslog/leap-year timestamps, malformed lines, multi-file overlap dedup |
| Threat Detection | Escalating boundaries (`4/5/9/10/19/20/25`), `300s` vs `301s` windows, paired invalid-user collapsing, PAM counts |
| Risk Scoring | `0–100` clamping, all 4 severity bands, missing evidence, anti-double-counting, determinism |
| Alerts & Exports | Deterministic IDs, status lifecycle, local path stripping, RFC-4180 CSV & CWE-1236 formula injection |
| MITRE ATT&CK | Evidence-gated `T1110`, `T1110.001`, `T1110.003`, `T1078`, duplicate prevention |
| SQLite Persistence | Foreign keys, transaction rollback, duplicate-safe re-ingestion, full audit trail |
| Security Audit | CSRF on all `7` POST routes, `405`/`413`/`404` handling, SQLi & XSS immunity, offline secret scan (`0` secrets found) |

Legacy CLI check: `text`, `json`, and `csv` outputs all verified (`exit 0`), with CWE-1236 CSV sanitization applied in both legacy and modern exporters.

---

# 💼 SOC Analyst L1 & Security Engineering Skills Demonstrated

- **Log Analysis & Normalization:** Parsing noisy OpenSSH/PAM logs into validated, UTC-normalized events with preserved raw evidence.
- **Detection Engineering:** Designing configurable sliding-window rules that minimize false positives and avoid burst under-counting.
- **Risk Prioritization:** Building transparent, deterministic `0–100` risk scores that prevent overlapping-rule alert inflation.
- **MITRE ATT&CK Alignment:** Conservatively mapping detections to `T1110`, `T1110.001`, `T1110.003`, and `T1078` with clear evidence & confidence.
- **Incident Triage & Case Management:** Managing alert lifecycles, analyst notes, conclusions, and immutable audit trails in SQLite.
- **Application Security (AppSec):** Implementing CSRF protection, CSP headers, HTML autoescaping, parameterized SQL, upload limits, and CWE-1236 CSV sanitization.
- **Software Quality:** Writing clean, modular, type-hinted Python backed by **135 automated pytest tests**.

---

# ⚠️ Limitations & Production Readiness

This tool is built as a **local educational SOC lab & portfolio project**, not an internet-exposed enterprise SIEM:

- **IPv4 focus:** IPv6 addresses are currently rejected by strict IPv4 validation.
- **No Geo-IP enrichment:** Does not claim geographic anomaly detection without real location data.
- **No user authentication / RBAC:** Designed for single-analyst use on `127.0.0.1`.
- **Local HTTP defaults:** `SESSION_COOKIE_SECURE` is unset for `http://127.0.0.1:5000`; set `SESSION_COOKIE_SECURE=True` and a persistent `SSH_ANALYZER_SECRET_KEY` behind HTTPS before any shared deployment.
- **Dev server:** Use `gunicorn`/`waitress` behind a reverse proxy for production traffic.
- **Offline dependency check:** Run `pip-audit` in an online environment to monitor live CVE advisories.
- **Allowlists & baselining:** Known scanners, jump hosts, and distributed multi-IP low-and-slow spraying are not yet handled.

---

# 🔮 Future Improvements

- IPv6 parsing and allowlist support for trusted admin/VPN CIDRs
- Distributed (multi-IP) low-and-slow password-spraying correlation
- Optional authenticated analyst login & role-based access control
- Geo-IP / ASN enrichment via offline MaxMind DB
- Direct `alert_id` lookup optimization for large SQLite databases
- GitHub Actions CI running `pytest` and `pip-audit` automatically

---

# 👨‍💻 Author & Transparency

## Vivek Kumar

Aspiring **Cyber Security / SOC Analyst** building practical, explainable defensive security tools in Python.

### Core Skills
`Python` • `Linux` • `SSH Security` • `Log Analysis` • `Threat Detection` • `MITRE ATT&CK` • `SQLite` • `Flask` • `AppSec` • `Pytest` • `Git`

> **AI Collaboration Note:** This repository was upgraded from the baseline SSH brute-force detection lab (`b4cb062`) in transparent phases on branch `upgrade/ssh-threat-detection` with AI pair-programming assistance (**Antigravity** generated the `ssh_analyzer/` modules, upgraded dashboard/templates, security audit fixes, tests, and this README draft). Review each module and the test suite carefully before presenting or customizing it in interviews.

---

# ⭐ Support

If you found this project helpful:

⭐ Star the repository

🍴 Fork the repository

📢 Share it with fellow learners

💼 Connect and collaborate

> "Raw logs are just noise until structured detection turns them into actionable security decisions."
