# Security Incident Detection and Analysis

**Rudra Goel | 2500320100952 | CSE 25 | ABES Engineering College**

A defensive SOC log analyzer. It reads JSONL/CSV events, detects suspicious patterns, prioritizes findings, and generates JSON and HTML reports. Python 3.9+; standard library only.

## Run

    python src/soc_analyzer.py --input sample_logs/security_events.jsonl --output reports
    python -m unittest discover -s tests -v

Open `reports/dashboard.html`; machine-readable evidence is `reports/incident_report.json`.

Detections: repeated authentication failures, possible port scanning, high outbound volume, suspicious process indicators, malware-related strings, and local training IOC matches.

Use only authorized systems/logs. Keep lab simulations on an isolated VirtualBox host-only network. Alerts are not proof of compromise; response actions require human approval.

## Project links
- GitHub profile: https://github.com/rudragoel25-code
- Project repository: https://github.com/rudragoel25-code/security-incident-detection
