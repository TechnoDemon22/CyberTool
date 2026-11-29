"""
CyberTool Automation & Scheduled Integration
Designed for background workers, scheduled audits, and CI/CD pipelines.

Usage:
    python antigravity_integration.py --batch
    python antigravity_integration.py --target example.com
    python antigravity_integration.py --schedule [--interval HOURS]
"""

import sys
import os
import argparse
import time
import json

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.utils import logger, clean_target, validate_target, get_timestamp
from core.recon import dns_lookup, whois_lookup, get_ssl_cert_info, find_subdomains, get_ip_info, ssl_findings
from core.scanner import audit_http_headers, detect_technologies, port_scan, calculate_security_score
from core.reporter import generate_html_report, export_json_report


def run_target_audit(target: str, timeout: float = 3.0, threads: int = 20) -> dict:
    """Executes a full non-interactive security audit for a single target."""
    logger.info(f"Starting automated audit for {target}...")

    findings = []
    # 1. DNS & WHOIS
    dns_data = dns_lookup(target)
    whois_data = whois_lookup(target)

    # 2. SSL
    ssl_data = get_ssl_cert_info(target)
    findings.extend(ssl_findings(target, ssl_data))

    # 3. Subdomains
    sub_data = find_subdomains(target, max_threads=threads)

    # 4. Web Posture
    headers_data = audit_http_headers(target, timeout=timeout)
    findings.extend(headers_data.get("findings", []))
    tech_data = detect_technologies(target, timeout=timeout)

    # 5. Ports
    ports_data = port_scan(target, max_threads=threads, timeout=timeout)
    findings.extend(ports_data.get("risky_findings", []))

    # 6. Geolocation
    resolved_ip = ports_data.get("resolved_ip")
    ip_info = get_ip_info(resolved_ip) if resolved_ip else {}

    score, grade = calculate_security_score(findings)

    audit_payload = {
        "target": target,
        "timestamp": get_timestamp(),
        "scan_mode": "Automated Batch Audit",
        "summary": {
            "score": score,
            "grade": grade,
            "findings_count": len(findings)
        },
        "findings": findings,
        "recon": {
            "dns": dns_data,
            "whois": whois_data,
            "ssl": ssl_data,
            "subdomains": sub_data,
            "ip_info": ip_info
        },
        "scanner": {
            "headers": headers_data,
            "technologies": tech_data,
            "ports": ports_data
        }
    }

    # Generate persistent reports
    _, html_path = generate_html_report(audit_payload, save_to_disk=True)
    _, json_path = export_json_report(audit_payload, save_to_disk=True)

    logger.info(f"Audit completed for {target}: Score {score}/100 ({grade}) | Findings: {len(findings)}")
    logger.info(f"Report generated: {html_path}")

    # Check for Critical / High severity findings to trigger alerts
    high_critical = [f for f in findings if f.get("severity") in ("Critical", "High")]
    if high_critical:
        send_security_alert(target, high_critical)

    return audit_payload


def send_security_alert(target: str, critical_findings: list):
    """Dispatches security alert for urgent findings (e.g. console, Slack, or webhook)."""
    print(f"\n🚨 [CRITICAL ALERT] Security issues detected on {target}:")
    for idx, f in enumerate(critical_findings, 1):
        print(f"   {idx}. [{f['severity']}] {f['title']}")
        print(f"      Description: {f['description']}")
        print(f"      Remediation: {f['remediation']}")
    print("-" * 60)


def run_batch_audit():
    """Runs automated audits across all configured targets in config/targets.json."""
    targets_file = os.path.join(os.path.dirname(__file__), "config", "targets.json")
    if not os.path.exists(targets_file):
        logger.error("config/targets.json not found.")
        return

    with open(targets_file, "r", encoding="utf-8") as f:
        targets_list = json.load(f)

    logger.info(f"Loaded {len(targets_list)} targets for automated batch auditing.")
    for entry in targets_list:
        target = entry.get("target")
        if not entry.get("authorized", False):
            logger.warning(f"Skipping {target}: Not marked as authorized in config.")
            continue
        valid, msg = validate_target(target)
        if valid:
            run_target_audit(target)
        else:
            logger.warning(f"Skipping invalid target {target}: {msg}")


def main():
    parser = argparse.ArgumentParser(description="CyberTool Automated Security Recon & Audit")
    parser.add_argument("--batch", action="store_true", help="Execute batch scan across targets.json")
    parser.add_argument("--target", type=str, help="Execute single automated audit against specific target")
    parser.add_argument("--schedule", action="store_true", help="Audit targets.json now, then again every --interval hours")
    parser.add_argument("--interval", type=float, default=24.0, help="Hours between scheduled runs (default: 24)")

    args = parser.parse_args()

    if args.batch:
        run_batch_audit()
    elif args.target:
        clean = clean_target(args.target)
        valid, msg = validate_target(clean)
        if valid:
            run_target_audit(clean)
        else:
            print(f"Error: {msg}")
    elif args.schedule:
        print(f"🕒 Auditing configured targets now and every {args.interval:g} hours. Press Ctrl+C to stop.")
        try:
            while True:
                run_batch_audit()
                time.sleep(args.interval * 3600)
        except KeyboardInterrupt:
            print("Scheduled monitor stopped.")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
