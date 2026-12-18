<!-- PROJECT HEADER -->
<div align="center">

# Security Incident Detection & Analysis

### A Rule-Based SOC Analytics Project

**A Python-based security event analyzer that ingests structured logs, detects suspicious activity, prioritizes findings, and generates incident reports.**

[![Project Website](https://img.shields.io/badge/Live_Project-Visit_Website-19A7A1?style=for-the-badge&logo=githubpages&logoColor=white)](https://rudragoel25-code.github.io/security-incident-detection/)
[![Source Code](https://img.shields.io/badge/Source_Code-GitHub-18344F?style=for-the-badge&logo=github)](https://github.com/rudragoel25-code/security-incident-detection)
[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Unit_Tests-5%20Passed-27865F?style=flat)](#testing)

<br>

**Rudra Goel** · **2500320100952** · **CSE 25**  
ABES Engineering College

</div>

---

## Overview

Security teams work with event records from authentication services, endpoints, firewalls, and network devices. This project demonstrates how those records can be converted into a structured incident queue for initial security triage.

The analyzer is written in Python and accepts **JSONL** or **CSV** event data. It evaluates each event against a set of configurable-in-code detection rules, groups selected activity by source IP, assigns a severity level, and generates two outputs:

- **JSON incident report** — findings, event counts, source IPs, affected hosts, evidence, and recommended analyst actions.
- **HTML dashboard** — a browser-readable summary of the generated findings.

The repository also includes a responsive project website, synthetic training data, unit tests, architecture visuals, and implementation documentation.

> **Current demonstration:** the committed sample dataset contains 16 synthetic events and produces 5 findings: 1 Critical, 3 High, and 1 Medium. These are controlled test results, not incidents observed on a live enterprise network.

## Project at a glance

| Area | Details |
|---|---|
| Project domain | Cybersecurity / Security Operations |
| Core language | Python 3.9+ |
| Input formats | JSONL and CSV |
| Detection approach | Rule-based matching and aggregation |
| Report formats | JSON and HTML |
| Test framework | Python `unittest` |
| Web interface | HTML, CSS and JavaScript |
| Virtual lab | VirtualBox with isolated guest systems (optional) |

## Live project website

Explore the project through the deployed website:

**[Open Security Incident Detection & Analysis](https://rudragoel25-code.github.io/security-incident-detection/)**

The website includes the project overview, SOC dashboard, severity distribution, searchable incident queue, architecture, detection coverage, implementation commands, and evidence gallery.

## Key features

- **Structured event ingestion** — reads newline-delimited JSON and CSV event records.
- **Authentication monitoring** — identifies repeated authentication failures grouped by source IP.
- **Network activity analysis** — flags a source contacting multiple destination ports.
- **Outbound-volume checks** — highlights unusually large outbound data totals.
- **Process and malware indicators** — matches configured suspicious process strings and malware-related terms.
- **Local IOC matching** — checks source and destination addresses against a small training indicator list.
- **Severity prioritization** — labels findings as Critical, High, Medium, or Low.
- **Incident reporting** — exports evidence and recommended analyst actions to JSON and creates an HTML dashboard.
- **Automated validation** — includes unit tests for the core detection paths.

## How it works

The analyzer follows a simple processing pipeline:

<div align="center">
  <img src="evidence/architecture.svg" alt="Project architecture: event input, normalization, detection and reporting" width="100%">
</div>

1. **Event input** — load JSONL or CSV records.
2. **Normalization** — read common fields such as event type, source IP, destination IP, host, process, and outbound bytes.
3. **Detection** — evaluate thresholds and indicator matches.
4. **Prioritization** — assign severity to each generated finding.
5. **Reporting** — write the JSON incident report and HTML dashboard for review.

## Detection rules

The current prototype implements the following detection conditions:

| Detection | Trigger condition | Default severity |
|---|---|---|
| Repeated authentication failures | At least 5 failures grouped by source IP | High |
| Possible port scan | At least 8 distinct destination ports from one source | Medium |
| High outbound volume | At least 5,000,000 outbound bytes grouped by source IP | High |
| Suspicious process indicator | Configured suspicious process or command-line token is present | High |
| Malware-related indicator | A configured malware-related term is present in event text | High |
| Local threat-intelligence match | Source or destination matches a local training IOC | Critical |

The values above are starter thresholds for the included dataset. They should be adjusted and tested against the environment in which the analyzer is used. A rule match is an alert for investigation; it is not, by itself, proof of compromise.

## Sample dashboard and results

The following visual is generated for the committed sample run.

<div align="center">
  <img src="evidence/incident-dashboard.svg" alt="SOC incident dashboard showing sample events, findings and severity" width="100%">
  <sub>Sample output: 16 events analyzed · 5 findings generated · 5 unit tests passed</sub>
</div>

The five findings in the sample run are:

| Finding | Severity | Events |
|---|---:|---:|
| Local training IOC match | Critical | 1 |
| Suspicious process indicator | High | 1 |
| Repeated authentication failures | High | 5 |
| Unusually high outbound data volume | High | 1 |
| Possible port scanning | Medium | 8 |

## Getting started

### Requirements

- Python **3.9 or newer**
- Git (to clone the repository)
- Windows, Linux, or macOS
- No third-party Python packages are required for the core analyzer

### 1. Clone the repository

```bash
git clone https://github.com/rudragoel25-code/security-incident-detection.git
cd security-incident-detection
```

### 2. Run the analyzer

From the repository root:

```bash
python src/soc_analyzer.py --input sample_logs/security_events.jsonl --output reports
```

On Windows, you can also use the Python launcher:

```powershell
py src/soc_analyzer.py --input sample_logs/security_events.jsonl --output reports
```

The command creates or updates:

- `reports/incident_report.json`
- `reports/dashboard.html`

Open `reports/dashboard.html` in a browser to review the results.

### 3. Run the unit tests

```bash
python -m unittest discover -s tests -v
```

Expected result for the included test suite:

<div align="center">
  <img src="evidence/test-results.svg" alt="Five Python unit tests passing" width="90%">
</div>

## Input event format

The analyzer accepts JSONL and CSV event records. The sample JSONL file uses fields such as:

| Field | Description |
|---|---|
| `timestamp` | Time at which the event was recorded |
| `event_type` | Event category, such as `auth_failure` or `connection_attempt` |
| `src_ip` | Source IP address |
| `dest_ip` | Destination IP address, when applicable |
| `dest_port` | Destination port, when applicable |
| `hostname` | Host associated with the event |
| `process` | Process or command indicator, when applicable |
| `bytes_out` | Outbound byte count, when applicable |
| `message` | Additional event context |

A simplified JSONL record looks like this:

```json
{"timestamp":"2026-12-15T09:00:01Z","event_type":"auth_failure","src_ip":"192.0.2.45","user":"analyst","hostname":"WIN-CLIENT01","message":"Login failed"}
```

The provided dataset is stored in `sample_logs/security_events.jsonl`.

## Generated outputs

| File | Purpose |
|---|---|
| `reports/incident_report.json` | Machine-readable findings, severity summary, evidence, and recommended actions |
| `reports/dashboard.html` | Browser-based incident summary |
| `evidence/sample_run.txt` | Recorded sample analyzer output |
| `evidence/unit_tests.txt` | Recorded unit-test output |
| `evidence/architecture.svg` | System workflow diagram |
| `evidence/incident-dashboard.svg` | Sample dashboard visual |
| `evidence/test-results.svg` | Unit-test result visual |

## Repository structure

```text
security-incident-detection/
│
├── index.html                       # Deployed project website
├── src/
│   └── soc_analyzer.py              # Event parser and detection engine
├── sample_logs/
│   └── security_events.jsonl        # Synthetic security events
├── rules/
│   └── detection_rules.json         # Starter detection thresholds
├── reports/
│   ├── incident_report.json         # Machine-readable findings
│   └── dashboard.html               # Generated HTML incident dashboard
├── tests/
│   └── test_soc_analyzer.py         # Automated detection tests
├── evidence/
│   ├── architecture.svg
│   ├── incident-dashboard.svg
│   ├── test-results.svg
│   ├── sample_run.txt
│   └── unit_tests.txt
├── docs/
│   ├── PROJECT_REPORT.md
│   ├── IMPLEMENTATION_GUIDE.md
│   └── INCIDENT_RESPONSE_TEMPLATE.md
├── README.md
└── GITHUB_SETUP.md
```

## Technology stack

| Technology | Role |
|---|---|
| Python | Event parsing, rule evaluation, aggregation, and report generation |
| JSONL / CSV | Input formats for structured event records |
| HTML, CSS, JavaScript | Project website and generated report interface |
| Python `unittest` | Automated testing of detection logic |
| GitHub Pages | Hosting the project website |
| VirtualBox | Optional isolated virtual lab for additional event collection |
| Wireshark / tcpdump | Optional inspection of authorized lab traffic |
| Splunk / ELK / Graylog | Optional SIEM integration targets |

The Python analyzer is the implemented core. SIEM, IDS/IPS, threat-intelligence, vulnerability-assessment, and case-management products are extension options and are not part of the default installation.

## Project documentation

- [Implementation Guide](docs/IMPLEMENTATION_GUIDE.md)
- [Project Report](docs/PROJECT_REPORT.md)
- [Incident Response Template](docs/INCIDENT_RESPONSE_TEMPLATE.md)
- [Sample JSON Incident Report](reports/incident_report.json)
- [HTML Incident Dashboard](reports/dashboard.html)

## Scope and limitations

- Detection is rule-based and uses fixed starter thresholds.
- The analyzer evaluates supplied event files; it is not a continuous endpoint monitoring agent.
- The local IOC list is for demonstration and does not query a live threat-intelligence service.
- The sample event dataset is synthetic.
- The core project does not automatically block network traffic, disable accounts, or isolate endpoints.
- Findings should be reviewed with supporting context before being treated as confirmed incidents.

Use the analyzer only with systems and logs you own or are explicitly authorized to inspect. For virtual lab exercises, use an isolated Host-only or Internal Network in VirtualBox.

## Author

**Rudra Goel**  
B.Tech — Computer Science and Engineering  
ABES Engineering College · CSE 25

- **GitHub:** [rudragoel25-code](https://github.com/rudragoel25-code)
- **Project repository:** [security-incident-detection](https://github.com/rudragoel25-code/security-incident-detection)
- **Live website:** [Security Incident Detection & Analysis](https://rudragoel25-code.github.io/security-incident-detection/)

---

<div align="center">
  <sub>Security Incident Detection & Analysis · Python · SOC Analytics</sub>
</div>
