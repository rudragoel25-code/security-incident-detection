# Security Incident Detection and Analysis

**Student:** Rudra Goel  
**Roll Number:** 2500320100952  
**Class:** CSE 25  
**Institution:** ABES Engineering College

## 1. Problem

Enterprise IT environments generate authentication, endpoint, firewall, network and application events. Manual review can make it difficult to identify suspicious patterns, prioritize urgent activity and preserve a consistent investigation record.

## 2. Goal

Demonstrate a repeatable first-level SOC workflow: ingest structured events, identify suspicious patterns, classify findings, and prepare output for analyst review.

## 3. Design

The Python analyzer reads JSONL or CSV records, groups selected event types by source IP, applies detection thresholds and writes a JSON report plus an HTML dashboard.

Repository layout:
- `src/soc_analyzer.py`: parser and detection engine
- `sample_logs/`: synthetic security events
- `rules/`: starter thresholds
- `tests/`: automated tests
- `reports/`: JSON and HTML output
- `evidence/`: sample run, test output and architecture/dashboard diagrams
- `docs/`: lab and incident response guides

## 4. Demonstration

Run from the repository root:

```bash
python src/soc_analyzer.py --input sample_logs/security_events.jsonl --output reports
python -m unittest discover -s tests -v
```

The synthetic dataset includes 16 events and exercises failed logins, multiple destination ports, outbound transfer volume, a suspicious process string and a documentation-range IOC.

## 5. Results

The sample run generated five findings:
- 1 Critical: local training IOC match
- 3 High: suspicious process, repeated authentication failures, and high outbound volume
- 1 Medium: possible port scanning

All five automated unit tests passed. These results are synthetic training output, not confirmed incidents in a live enterprise environment.

## 6. Limitations

The prototype uses fixed rule thresholds and does not provide continuous endpoint monitoring, live threat-intelligence lookups, machine-learning detection, or automatic containment. Each finding requires analyst validation.

## 7. Conclusion

The project demonstrates an academic SOC workflow covering event ingestion, rule-based detection, severity prioritization, and incident reporting. Optional SIEM/IDS integrations require separate installation and validation.

## Source Control

- GitHub profile: https://github.com/rudragoel25-code
- Project repository: https://github.com/rudragoel25-code/security-incident-detection
- Target branch: `main`
