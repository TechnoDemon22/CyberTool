"""
Utility functions for CyberTool: target sanitization, validation,
network helpers, and settings management.
"""

import re
import ipaddress
import json
import os
import time
import logging
import urllib.parse
from datetime import datetime

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("CyberTool")

CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "settings.json")


def load_settings():
    """Loads configuration settings from config/settings.json with fallback defaults."""
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.warning(f"Failed to read settings.json: {e}. Using fallback defaults.")
    return {
        "scan_defaults": {"timeout": 5, "max_threads": 20, "rate_limit_delay": 0.2},
        "recon": {
            "dns_record_types": ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"],
            "crt_sh_lookup": True,
            "rdap_lookup": True,
            "common_subdomains": ["www", "mail", "api", "admin", "dev", "vpn", "remote", "app"]
        },
        "scanner": {
            "common_ports": [21, 22, 25, 53, 80, 443, 8080, 8443, 3306, 5432, 27017, 6379, 3389],
            "port_timeout": 1.5
        },
        "reporting": {
            "company_name": "CyberTool Security Audit",
            "report_output_dir": "reports/scans"
        }
    }


def clean_target(target_input: str) -> str:
    """
    Cleans and extracts domain or IP from user input (e.g., https://example.com/path -> example.com).
    """
    if not target_input:
        return ""
    target_clean = target_input.strip()
    # If scheme is missing, urlparse won't parse host cleanly, so handle it
    if "://" not in target_clean:
        target_clean = "http://" + target_clean
    try:
        parsed = urllib.parse.urlparse(target_clean)
        host = parsed.netloc or parsed.path
        # Remove port if present
        host = host.split(":")[0]
        # Remove trailing slashes
        host = host.rstrip("/")
        return host.lower()
    except Exception:
        # Fallback regex
        match = re.search(r"([a-zA-Z0-9\.\-]+)", target_input)
        return match.group(1).lower() if match else target_input.strip().lower()


def is_valid_ip(target: str) -> bool:
    """Checks whether the target is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def is_valid_domain(target: str) -> bool:
    """Validates domain name syntax according to RFC guidelines."""
    if not target or len(target) > 255:
        return False
    # Check if it's IP
    if is_valid_ip(target):
        return False
    domain_regex = re.compile(
        r"^(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )
    return bool(domain_regex.match(target))


def validate_target(target: str) -> tuple[bool, str]:
    """Validates if input is a valid domain or IP, returning (is_valid, error_msg)."""
    cleaned = clean_target(target)
    if not cleaned:
        return False, "Target cannot be empty."
    if is_valid_ip(cleaned) or is_valid_domain(cleaned) or cleaned == "localhost":
        return True, ""
    return False, f"Invalid domain or IP address format: '{cleaned}'"


def get_timestamp() -> str:
    """Returns ISO formatted current timestamp."""
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")


def rate_limit_sleep(seconds: float = 0.2):
    """Enforces rate limiting to prevent overwhelming target systems."""
    if seconds > 0:
        time.sleep(seconds)
