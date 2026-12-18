# Security Incident Detection and Analysis

**Rudra Goel** · **2500320100952** · **CSE 25** · **ABES Engineering College**

> A defensive SOC analytics project that ingests structured security events, detects suspicious patterns, prioritizes findings, and produces incident reports.

## Project website

**Live project UI:** https://rudragoel25-code.github.io/security-incident-detection/

The site is served from `index.html` at the repository root. It presents the project overview, sample metrics, severity distribution, searchable incident queue, detection rules, architecture, implementation commands, and evidence gallery.

## Run locally

Requirements: Python 3.9+ (standard library only).

```bash
python src/soc_analyzer.py --input sample_logs/security_events.jsonl --output reports
python -m unittest discover -s tests -v
```

Open `reports/dashboard.html` for the generated HTML report. The machine-readable output is `reports/incident_report.json`.

## Detection coverage

- Repeated authentication failures (possible brute-force pattern)
- Connections to multiple destination ports (possible port scan)
- Unusually high outbound data volume
- Suspicious process / command indicators
- Malware-related training indicators
- Matches against a local documentation-only IOC list

## Repository layout

```text
index.html                     GitHub Pages project website
src/soc_analyzer.py            Event parser and detection engine
sample_logs/                   Synthetic JSONL security events
rules/                         Starter detection thresholds
reports/                       JSON results and generated HTML dashboard
tests/                          Automated detection tests
evidence/                       Architecture, dashboard and test visuals
docs/                           Project report and implementation guides
```

## Results and safety

The committed synthetic sample contains 16 events and exercises five detection paths (1 Critical, 3 High, 1 Medium). The five automated unit tests pass. These results are synthetic training output, not confirmed incidents from a live enterprise environment. Alerts require human validation; the prototype does not block traffic, disable accounts, or isolate endpoints.

Use only systems and logs you own or are explicitly authorized to inspect. Keep lab simulations on an isolated VirtualBox host-only network. Optional SIEM, IDS/IPS, threat-intelligence and case-management products are integration targets only unless separately installed and validated.

## Project links

- GitHub profile: https://github.com/rudragoel25-code
- Repository: https://github.com/rudragoel25-code/security-incident-detection
- GitHub Pages: https://rudragoel25-code.github.io/security-incident-detection/
