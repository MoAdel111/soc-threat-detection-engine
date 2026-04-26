from collections import defaultdict
from config import (
    FAILED_LOGIN_THRESHOLD,
    REPEATED_404_THRESHOLD,
    SUSPICIOUS_REQUEST_THRESHOLD,
    ENABLED_DETECTIONS,
)


def create_alert(alert_type, severity, ip, description, evidence):
    return {
        "alert_type": alert_type,
        "severity": severity,
        "ip": ip,
        "description": description,
        "evidence": evidence,
    }


def detect_brute_force(events):
    alerts = []
    failed_logins = defaultdict(list)

    for event in events:
        if event.get("event_type") == "failed_login":
            failed_logins[event["ip"]].append(event)

    for ip, attempts in failed_logins.items():
        if len(attempts) >= FAILED_LOGIN_THRESHOLD:
            alerts.append(create_alert(
                "Brute Force Attempt",
                "High",
                ip,
                f"{ip} generated {len(attempts)} failed login attempts.",
                attempts
            ))

    return alerts


def detect_success_after_failures(events):
    alerts = []
    failed_ips = set()

    for event in events:
        if event.get("event_type") == "failed_login":
            failed_ips.add(event["ip"])

        if event.get("event_type") == "successful_login" and event["ip"] in failed_ips:
            alerts.append(create_alert(
                "Successful Login After Failures",
                "Critical",
                event["ip"],
                f"{event['ip']} had failed login attempts followed by a successful login.",
                [event]
            ))

    return alerts


def detect_root_or_admin_attempts(events):
    alerts = []

    for event in events:
        username = event.get("username", "").lower()

        if event.get("event_type") == "failed_login" and username in ["root", "admin", "administrator"]:
            alerts.append(create_alert(
                "Privileged Account Login Attempt",
                "Medium",
                event["ip"],
                f"Login attempt detected against privileged account: {username}.",
                [event]
            ))

    return alerts


def detect_web_attacks(events):
    alerts = []

    sql_patterns = ["' or '1'='1", "union select", "select * from", "drop table"]
    command_patterns = [";cat", "&&", "|", "wget ", "curl ", "whoami"]
    traversal_patterns = ["../", "..\\", "/etc/passwd", "boot.ini"]
    recon_paths = ["/admin", "/phpmyadmin", "/dashboard", "/login", "/wp-admin"]

    for event in events:
        if event.get("source") != "web":
            continue

        path = event.get("path", "").lower()
        ip = event.get("ip")

        if ENABLED_DETECTIONS.get("sql_injection") and any(p in path for p in sql_patterns):
            alerts.append(create_alert(
                "SQL Injection Attempt",
                "High",
                ip,
                "Possible SQL injection pattern detected in web request.",
                [event]
            ))

        if ENABLED_DETECTIONS.get("command_injection") and any(p in path for p in command_patterns):
            alerts.append(create_alert(
                "Command Injection Attempt",
                "High",
                ip,
                "Possible command injection pattern detected in web request.",
                [event]
            ))

        if ENABLED_DETECTIONS.get("path_traversal") and any(p in path for p in traversal_patterns):
            alerts.append(create_alert(
                "Path Traversal Attempt",
                "High",
                ip,
                "Possible path traversal attempt detected.",
                [event]
            ))

        if ENABLED_DETECTIONS.get("reconnaissance_activity") and any(path.startswith(p) for p in recon_paths):
            alerts.append(create_alert(
                "Reconnaissance Activity",
                "Medium",
                ip,
                "Possible web reconnaissance against sensitive paths.",
                [event]
            ))

    return alerts


def detect_repeated_404(events):
    alerts = []
    not_found = defaultdict(list)

    for event in events:
        if event.get("source") == "web" and event.get("status_code") == 404:
            not_found[event["ip"]].append(event)

    for ip, hits in not_found.items():
        if len(hits) >= REPEATED_404_THRESHOLD:
            alerts.append(create_alert(
                "Repeated 404 Errors",
                "Medium",
                ip,
                f"{ip} generated {len(hits)} 404 responses, which may indicate scanning or enumeration.",
                hits
            ))

    return alerts

def detect_endpoint_attacks(events):
    alerts = []

    endpoint_patterns = {
        "Suspicious PowerShell Encoded Command": {
            "severity": "High",
            "patterns": ["-encodedcommand", "-enc"]
        },
        "Credential Dumping Indicator": {
            "severity": "Critical",
            "patterns": ["mimikatz", "sekurlsa", "lsass"]
        },
        "Privilege Discovery": {
            "severity": "Medium",
            "patterns": ["whoami /priv", "whoami /groups"]
        },
        "Persistence Attempt": {
            "severity": "High",
            "patterns": ["currentversion\\run", "schtasks", "startup"]
        },
        "Ransomware Behavior": {
            "severity": "Critical",
            "patterns": ["vssadmin.exe delete shadows", "cipher.exe /w"]
        },
        "Defender Disabled": {
            "severity": "Critical",
            "patterns": ["disableantispyware", "disablerealtimemonitoring", "set-mppreference"]
        },
    }

    for event in events:
        if event.get("source") != "endpoint":
            continue

        command = event.get("command", "").lower()
        hostname = event.get("hostname", "unknown-host")

        for alert_type, rule in endpoint_patterns.items():
            if any(pattern in command for pattern in rule["patterns"]):
                alerts.append(create_alert(
                    alert_type,
                    rule["severity"],
                    hostname,
                    f"Suspicious endpoint activity detected on {hostname}.",
                    [event]
                ))

    return alerts


def run_all_detections(events):
    alerts = []

    if ENABLED_DETECTIONS.get("brute_force"):
        alerts.extend(detect_brute_force(events))

    if ENABLED_DETECTIONS.get("successful_login_after_failures"):
        alerts.extend(detect_success_after_failures(events))

    if ENABLED_DETECTIONS.get("root_or_admin_attempt"):
        alerts.extend(detect_root_or_admin_attempts(events))

    if ENABLED_DETECTIONS.get("web_attack_patterns"):
        alerts.extend(detect_web_attacks(events))

    if ENABLED_DETECTIONS.get("repeated_404"):
        alerts.extend(detect_repeated_404(events))

    alerts.extend(detect_endpoint_attacks(events))

    return alerts