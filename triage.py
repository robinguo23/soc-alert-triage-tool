import json
import os
import re
import urllib.request
from collections import Counter
from datetime import datetime, timezone

LOG_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s-\s-\s\[(?P<time>[^\]]+)\]\s"(?P<method>\w+)\s(?P<path>[^\s]+)\s[^"]+"\s(?P<status>\d{3})'
)

ATTACK_SIGNATURES = [
    {
        "name": "SQL Injection Attempt",
        "mitre": "T1190 - Exploit Public-Facing Application",
        "severity": "HIGH",
        "regex": re.compile(r"(union\s+select|or\s+1=1|information_schema|--|%27)", re.I),
    },
    {
        "name": "Path Traversal / LFI Attempt",
        "mitre": "T1083 - File and Directory Discovery",
        "severity": "HIGH",
        "regex": re.compile(r"(\.\./|\.\.%2f|/etc/passwd|win\.ini)", re.I),
    },
    {
        "name": "XSS Probe",
        "mitre": "T1059.007 - Command and Scripting Interpreter: JavaScript",
        "severity": "MEDIUM",
        "regex": re.compile(r"(<script|%3cscript|onerror=|alert\()", re.I),
    },
]


def enrich_ip(ip: str) -> dict:
    """Enrich suspicious IP using AbuseIPDB API if API key is configured, otherwise return offline intel stub."""
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        return {
            "source": "offline-heuristic (set ABUSEIPDB_API_KEY for live lookup)",
            "abuse_confidence_score": 85 if not ip.startswith(("10.", "192.168.")) else 0,
            "is_private": ip.startswith(("10.", "192.168.")),
        }

    req = urllib.request.Request(
        f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
        headers={"Key": api_key, "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read().decode())["data"]
        return {
            "source": "AbuseIPDB",
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
        }


def triage_logs(log_file: str, brute_force_threshold: int = 5) -> dict:
    alerts = []
    failed_logins = Counter()

    with open(log_file, "r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            match = LOG_PATTERN.search(line)
            if not match:
                continue

            ip = match.group("ip")
            path = match.group("path")
            status = int(match.group("status"))

            if status == 401 and "login" in path.lower():
                failed_logins[ip] += 1

            for sig in ATTACK_SIGNATURES:
                if sig["regex"].search(path):
                    alerts.append({
                        "line": line_no,
                        "timestamp": match.group("time"),
                        "source_ip": ip,
                        "alert_type": sig["name"],
                        "severity": sig["severity"],
                        "mitre_attack": sig["mitre"],
                        "evidence": path,
                        "threat_intel": enrich_ip(ip),
                    })

    for ip, count in failed_logins.items():
        if count >= brute_force_threshold:
            alerts.append({
                "source_ip": ip,
                "alert_type": "Credential Brute-Force Activity",
                "severity": "HIGH",
                "mitre_attack": "T1110 - Brute Force",
                "evidence": f"{count} consecutive HTTP 401 responses on login endpoint",
                "threat_intel": enrich_ip(ip),
            })

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "log_source": log_file,
        "total_alerts": len(alerts),
        "alerts": alerts,
    }


if __name__ == "__main__":
    report = triage_logs("sample_access.log")
    with open("triage_report.json", "w", encoding="utf-8") as out:
        json.dump(report, out, indent=2)
    print(f"[+] Triage complete: {report['total_alerts']} alerts written to triage_report.json")
