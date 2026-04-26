from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "data"
OUTPUT_DIR = BASE_DIR / "output"
REPORTS_DIR = BASE_DIR / "reports"

AUTH_LOG_FILE = DATA_DIR / "sample_auth.log"
ALERTS_JSON_FILE = OUTPUT_DIR / "alerts.json"

FAILED_LOGIN_THRESHOLD = 3
REPEATED_404_THRESHOLD = 5
SUSPICIOUS_REQUEST_THRESHOLD = 5

ENABLED_DETECTIONS = {
    "brute_force": True,
    "successful_login_after_failures": True,
    "root_or_admin_attempt": True,
    "suspicious_ip_activity": True,
    "web_attack_patterns": True,
    "sql_injection": True,
    "command_injection": True,
    "path_traversal": True,
    "repeated_404": True,
    "reconnaissance_activity": True,
}