# Implementation Guide

## Laptop setup and sizing
Run the Python core natively on Windows (Python 3.9+). Install Oracle VirtualBox and enable hardware virtualization. On a 16 GB RAM laptop, stage guests rather than running all at once: Ubuntu Server 3–4 GB, Kali 2–3 GB, optional Windows 3–4 GB; retain memory for the host. Use dynamic disks and an Internal/Host-only network. Avoid running full ELK/Splunk and multiple VMs simultaneously.

## Step 1 — Environment setup
1. Update Windows and install Python; verify `python --version`.
2. Install VirtualBox from its official source.
3. Download Ubuntu Server, Kali Linux, and optional Windows evaluation media from official sources.
4. Create an isolated Host-only/Internal Network.
5. Install Wireshark on host/Ubuntu; tcpdump is an alternative.
6. Extract this project and run the commands in README.

## Step 2 — Incident simulation and log collection
Begin with `sample_logs/security_events.jsonl`, a synthetic dataset with failed logins, port connection attempts, outbound volume, a suspicious process string, and a documentation-range IOC. For live telemetry, perform benign logins/logouts on your own VM, run a local web server, and capture only host-only VM traffic. Export only logs you are authorized to collect. Normalize timestamp, event_type, src_ip, dest_ip, dest_port, user, hostname, process, bytes_out, and message.

## Step 3 — Incident detection using SIEM concepts
Run the analyzer. It demonstrates ingestion, normalization, correlation, rule detection, prioritization, and reporting. Optional SIEM path: ingest exported lab logs into Splunk, ELK, or Graylog. On this 16 GB laptop, treat a full SIEM deployment as a separate staged exercise.

## Step 4 — Analysis and investigation
Validate timestamp, source/destination, user, host, and evidence count. Check whether the source is an approved scanner/admin. Correlate identity, endpoint, DNS, proxy, firewall, and IDS/IPS telemetry. Build a timeline and separate facts from hypotheses.

## Step 5 — Incident response and containment
Follow prepare, identify, contain, eradicate, recover, and lessons learned. Obtain authorization before isolating endpoints, disabling accounts, or blocking indicators. Preserve evidence and monitor for recurrence. This code recommends actions; it does not execute them.

## Step 6 — Post-incident reporting
Record incident ID/type/severity/time, affected assets, detection rule, evidence, timeline, impact, root-cause assessment, approvals, containment, recovery, and recommendations.

## Assignment tool mapping
- Splunk / ELK / Graylog: SIEM ingestion, correlation, dashboards.
- ThreatConnect / Anomali: threat-intelligence enrichment; local IOC is demo-only.
- Wireshark / tcpdump: authorized host-only packet inspection.
- TheHive: case management, tasks, evidence, closure notes.
- Nessus / OpenVAS: authorized vulnerability assessment of lab VMs.
- Snort / Suricata: IDS/IPS alert generation.
- ServiceNow: incident workflow, approvals, status, and SLA.

## Evidence checklist
Capture your own screenshots of VirtualBox network/VM settings, Python version, analyzer run, HTML dashboard, JSON report, unit tests, and any optional tools actually configured. Do not claim tools were installed if they were not.
