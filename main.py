import json
import argparse
from datetime import datetime

from config import AUTH_LOG_FILE, ALERTS_JSON_FILE, OUTPUT_DIR, DATA_DIR, REPORTS_DIR
from parser.log_parser import parse_auth_log, parse_web_log, parse_endpoint_log
from detection.rules import run_all_detections
from reports.pdf_report import generate_pdf_report


def ensure_output_folder():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def save_alerts_to_json(alerts):
    with open(ALERTS_JSON_FILE, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="SOC Log Analysis Engine - Analyze authentication, web, and endpoint logs."
    )

    parser.add_argument(
        "--auth",
        default=str(AUTH_LOG_FILE),
        help="Path to authentication log file"
    )

    parser.add_argument(
        "--web",
        default=str(DATA_DIR / "sample_web.log"),
        help="Path to web access log file"
    )

    parser.add_argument(
        "--endpoint",
        default=str(DATA_DIR / "sample_endpoint.log"),
        help="Path to endpoint log file"
    )

    return parser.parse_args()


def main():
    ensure_output_folder()
    args = parse_arguments()

    auth_events = parse_auth_log(args.auth)
    web_events = parse_web_log(args.web)
    endpoint_events = parse_endpoint_log(args.endpoint)

    all_events = auth_events + web_events + endpoint_events
    alerts = run_all_detections(all_events)

    save_alerts_to_json(alerts)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    dynamic_pdf_file = REPORTS_DIR / f"soc_report_{timestamp}.pdf"

    generate_pdf_report(
        alerts,
        all_events,
        dynamic_pdf_file
    )

    print("\nSOC Log Analysis Completed")
    print("--------------------------")
    print(f"Total Events Parsed: {len(all_events)}")
    print(f"Total Alerts Generated: {len(alerts)}")
    print(f"Alerts Saved To: {ALERTS_JSON_FILE}")
    print(f"PDF Report Saved To: {dynamic_pdf_file}")


if __name__ == "__main__":
    main()