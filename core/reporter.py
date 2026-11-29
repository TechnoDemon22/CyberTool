"""
Reporting Module for CyberTool:
- Renders executive-grade HTML reports via Jinja2
- Exports full audit findings to JSON
- Manages scan history and archive retrieval
"""

import os
import html
import json
import re
from datetime import datetime
from jinja2 import Environment, FileSystemLoader, select_autoescape
from core.utils import logger, get_timestamp

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES_DIR = os.path.join(BASE_DIR, "reports", "templates")
OUTPUT_DIR = os.path.join(BASE_DIR, "reports", "scans")

# Ensure output directory exists
os.makedirs(OUTPUT_DIR, exist_ok=True)
os.makedirs(TEMPLATES_DIR, exist_ok=True)


def sanitize_filename(name: str) -> str:
    """Sanitizes target name for safe filename usage."""
    return re.sub(r'[^a-zA-Z0-9_\-\.]', '_', name)


def generate_html_report(scan_data: dict, save_to_disk: bool = True) -> tuple[str, str]:
    """
    Renders the HTML report template using Jinja2.
    Returns (html_content, saved_filepath).
    """
    target = scan_data.get("target", "unknown")
    timestamp_str = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"scan_{sanitize_filename(target)}_{timestamp_str}.html"
    filepath = os.path.join(OUTPUT_DIR, filename)

    try:
        # Autoescape: the report shows data the scanned server controls (headers,
        # banners, DNS records), which must never run as HTML in the reader's browser.
        env = Environment(loader=FileSystemLoader(TEMPLATES_DIR), autoescape=select_autoescape(["html", "xml"]))
        template = env.get_template("scan_report.html")
        rendered_html = template.render(
            target=target,
            timestamp=scan_data.get("timestamp", get_timestamp()),
            summary=scan_data.get("summary", {}),
            findings=scan_data.get("findings", []),
            recon=scan_data.get("recon", {}),
            scanner=scan_data.get("scanner", {})
        )

        if save_to_disk:
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(rendered_html)
            logger.info(f"HTML report saved to {filepath}")
            return rendered_html, filepath

        return rendered_html, ""
    except Exception as e:
        logger.error(f"Error generating HTML report: {e}")
        # Fallback minimal HTML
        fallback_html = (
            f"<html><body><h1>Scan for {html.escape(str(target))}</h1>"
            f"<p>Error rendering full report: {html.escape(str(e))}</p>"
            f"<pre>{html.escape(json.dumps(scan_data, indent=2, default=str))}</pre></body></html>"
        )
        return fallback_html, ""


def export_json_report(scan_data: dict, save_to_disk: bool = True) -> tuple[str, str]:
    """
    Serializes scan results into formatted JSON.
    Returns (json_string, saved_filepath).
    """
    target = scan_data.get("target", "unknown")
    timestamp_str = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"scan_{sanitize_filename(target)}_{timestamp_str}.json"
    filepath = os.path.join(OUTPUT_DIR, filename)

    json_str = json.dumps(scan_data, indent=2, default=str)

    if save_to_disk:
        try:
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(json_str)
            logger.info(f"JSON report saved to {filepath}")
            return json_str, filepath
        except Exception as e:
            logger.error(f"Error saving JSON report: {e}")

    return json_str, ""


def list_saved_reports() -> list:
    """Lists all previously saved scan reports in reports/scans/."""
    reports = []
    if not os.path.exists(OUTPUT_DIR):
        return reports

    for fname in sorted(os.listdir(OUTPUT_DIR), reverse=True):
        if fname.endswith(".html") or fname.endswith(".json"):
            fpath = os.path.join(OUTPUT_DIR, fname)
            stat = os.stat(fpath)
            reports.append({
                "filename": fname,
                "filepath": fpath,
                "size_kb": round(stat.st_size / 1024, 1),
                "created": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                "type": "HTML" if fname.endswith(".html") else "JSON"
            })
    return reports
