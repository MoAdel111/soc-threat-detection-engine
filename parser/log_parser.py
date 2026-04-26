import re


def parse_auth_log(file_path):
    events = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            failed_match = re.search(
                r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) Failed password for (\w+) from ([\d\.]+)",
                line
            )

            accepted_match = re.search(
                r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) Accepted password for (\w+) from ([\d\.]+)",
                line
            )

            if failed_match:
                events.append({
                    "source": "auth",
                    "timestamp": failed_match.group(1),
                    "event_type": "failed_login",
                    "username": failed_match.group(2),
                    "ip": failed_match.group(3),
                    "raw_log": line.strip()
                })

            elif accepted_match:
                events.append({
                    "source": "auth",
                    "timestamp": accepted_match.group(1),
                    "event_type": "successful_login",
                    "username": accepted_match.group(2),
                    "ip": accepted_match.group(3),
                    "raw_log": line.strip()
                })

    return events


def parse_web_log(file_path):
    events = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            match = re.search(
                r"([\d\.]+).*?\[(.*?)\]\s+\"(GET|POST)\s+(.*?)\s+HTTP.*?\"\s+(\d+)",
                line
            )

            if match:
                events.append({
                    "source": "web",
                    "timestamp": match.group(2),
                    "event_type": "web_request",
                    "ip": match.group(1),
                    "method": match.group(3),
                    "path": match.group(4),
                    "status_code": int(match.group(5)),
                    "raw_log": line.strip()
                })

    return events

def parse_endpoint_log(file_path):
    events = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            parts = line.strip().split(" ", 3)

            if len(parts) < 4:
                continue

            timestamp = f"{parts[0]} {parts[1]}"
            hostname = parts[2]
            command = parts[3]

            events.append({
                "source": "endpoint",
                "timestamp": timestamp,
                "hostname": hostname,
                "command": command,
                "raw_log": line.strip()
            })

    return events