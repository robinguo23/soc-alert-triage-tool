# Automated SOC Alert Enrichment & Log Triage Tool

A lightweight Python security operations (SOC) automation utility designed to parse web server access logs, detect OWASP Top 10 attack patterns and brute-force attempts, enrich suspicious source IPs with threat intelligence, and output structured triage reports mapped to **MITRE ATT&CK**.

## Features
- **Attack Pattern Detection:** Identifies SQL Injection (`T1190`), Path Traversal / LFI (`T1083`), XSS probes (`T1059.007`), and authentication brute-force bursts (`T1110`).
- **Threat Intelligence Enrichment:** Integrates with the **AbuseIPDB API** (`ABUSEIPDB_API_KEY`) to score suspicious IPs, with an offline heuristic fallback for air-gapped testing.
- **Structured JSON Reporting:** Produces machine-readable `triage_report.json` output ready for SIEM ingestion or Tier-1 SOC escalation.

## Quick Start
```bash
python3 triage.py
