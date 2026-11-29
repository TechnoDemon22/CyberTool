"""
CyberTool - Cybersecurity Reconnaissance & Security Posture Auditing Tool
Main Streamlit Application
"""

import os
import sys
import time
import streamlit as st

# Add project root to sys.path so core and ui imports work cleanly
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from core.utils import validate_target, clean_target, get_timestamp, logger
from core.recon import dns_lookup, whois_lookup, get_ssl_cert_info, find_subdomains, get_ip_info
from core.scanner import audit_http_headers, detect_technologies, port_scan, calculate_security_score
from ui.components.sidebar import render_sidebar
from ui.components.results import render_results
from ui.components.report import render_report_exporter

# Page Configuration
st.set_page_config(
    page_title="CyberTool | Recon & Security Audit",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Load CSS Styles
CSS_PATH = os.path.join(os.path.dirname(__file__), "styles.css")
if os.path.exists(CSS_PATH):
    with open(CSS_PATH, "r", encoding="utf-8") as f:
        st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)


def execute_audit_pipeline(target: str, config: dict) -> dict:
    """Executes the multi-stage reconnaissance and security posture audit."""
    progress_bar = st.progress(0, text="Initializing security audit engine...")
    scan_mode = config.get("scan_mode", "")
    timeout = config.get("timeout", 3.0)
    threads = config.get("threads", 20)
    ports = config.get("ports", [80, 443])

    findings = []
    recon_data = {"dns": {}, "whois": {}, "ssl": {}, "subdomains": {}, "ip_info": {}}
    scanner_data = {"headers": {}, "technologies": {}, "ports": {}}

    is_full = "Full Security Audit" in scan_mode
    is_recon = "Reconnaissance" in scan_mode or is_full
    is_web = "Web Security Posture" in scan_mode or is_full
    is_ports = "Port & Service Discovery" in scan_mode or is_full

    # Step 1: DNS & OSINT Recon
    if is_recon:
        progress_bar.progress(15, text=f"🔍 Performing DNS enumeration for {target}...")
        recon_data["dns"] = dns_lookup(target)
        
        progress_bar.progress(30, text=f"📜 Querying WHOIS & RDAP registration for {target}...")
        recon_data["whois"] = whois_lookup(target)

    # Step 2: SSL/TLS Certificate Analysis
    if is_recon or is_web:
        progress_bar.progress(45, text=f"🔐 Analyzing SSL/TLS certificate & cipher suites...")
        recon_data["ssl"] = get_ssl_cert_info(target)
        if recon_data["ssl"].get("is_expired"):
            findings.append({
                "title": "Expired SSL/TLS Certificate",
                "severity": "Critical",
                "description": f"The certificate for {target} expired on {recon_data['ssl'].get('valid_to')}.",
                "remediation": "Renew and replace the SSL/TLS certificate immediately."
            })
        elif recon_data["ssl"].get("days_remaining") is not None and recon_data["ssl"].get("days_remaining") <= 14:
            findings.append({
                "title": f"SSL/TLS Certificate Expiring Soon ({recon_data['ssl'].get('days_remaining')} Days)",
                "severity": "Medium",
                "description": "Certificate will expire in fewer than 14 days, risking service disruption.",
                "remediation": "Renew the certificate before expiration."
            })

    # Step 3: Subdomain Discovery
    if is_recon:
        progress_bar.progress(60, text=f"🔎 Enumerating subdomains via CRT.sh & DNS...")
        recon_data["subdomains"] = find_subdomains(target, max_threads=threads)

    # Step 4: Web Posture & Headers
    if is_web:
        progress_bar.progress(75, text=f"🛡️ Auditing HTTP defense headers & server disclosures...")
        scanner_data["headers"] = audit_http_headers(target, timeout=timeout)
        findings.extend(scanner_data["headers"].get("findings", []))

        progress_bar.progress(85, text=f"🔬 Fingerprinting web technologies & frameworks...")
        scanner_data["technologies"] = detect_technologies(target, timeout=timeout)

    # Step 5: Port & Service Discovery
    if is_ports:
        progress_bar.progress(90, text=f"🔌 Probing open service ports ({len(ports)} targets)...")
        scanner_data["ports"] = port_scan(target, ports=ports, max_threads=threads, timeout=timeout)
        findings.extend(scanner_data["ports"].get("risky_findings", []))
    else:
        # Resolve IP for display if not scanned
        import socket
        try:
            scanner_data["ports"]["resolved_ip"] = socket.gethostbyname(target)
        except Exception:
            scanner_data["ports"]["resolved_ip"] = None

    # Step 6: IP Geolocation
    resolved_ip = scanner_data["ports"].get("resolved_ip")
    if resolved_ip:
        recon_data["ip_info"] = get_ip_info(resolved_ip)

    # Step 7: Score & Posture Synthesis
    progress_bar.progress(100, text="✨ Synthesizing final security posture score...")
    time.sleep(0.3)
    progress_bar.empty()

    score, grade = calculate_security_score(findings)

    return {
        "target": target,
        "timestamp": get_timestamp(),
        "scan_mode": scan_mode,
        "summary": {
            "score": score,
            "grade": grade,
            "findings_count": len(findings)
        },
        "findings": findings,
        "recon": recon_data,
        "scanner": scanner_data
    }


def main():
    # Header Banner
    st.markdown(
        """
        <div class="cyber-header">
            <div>
                <span class="cyber-title">🛡️ CyberTool</span>
                <span style="font-size: 14px; color: #94a3b8; margin-left: 10px;">Defensive Reconnaissance & Security Posture Audit</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    # Sidebar
    config = render_sidebar()

    # Session State
    if "scan_data" not in st.session_state:
        st.session_state["scan_data"] = None

    # Trigger Scan
    if config["run_scan"]:
        target_raw = config["target_input"]
        target = config["clean_target"]

        is_valid, err_msg = validate_target(target)
        if not is_valid:
            st.error(f"❌ {err_msg}")
        elif not config["authorized"]:
            st.warning("⚠️ **Legal Safeguard:** You must confirm you are authorized to audit this target before proceeding. Please check the authorization box in the sidebar.")
        else:
            with st.spinner(f"Initiating security audit for {target}..."):
                st.session_state["scan_data"] = execute_audit_pipeline(target, config)
                st.success(f"Audit completed successfully for {target}!")

    # Display Results if Available
    if st.session_state["scan_data"]:
        render_results(st.session_state["scan_data"])
        st.markdown("---")
        render_report_exporter(st.session_state["scan_data"])
    else:
        # Welcome & Instructions screen
        st.markdown(
            """
            <div class="cyber-card" style="margin-top: 15px;">
                <h3 style="color: #38bdf8; margin-top: 0;">Welcome to CyberTool Pro</h3>
                <p style="color: #cbd5e1; font-size: 15px;">
                    CyberTool is an automated reconnaissance and security posture auditing platform engineered for ethical hackers, system administrators, and security analysts to inspect and fortify external-facing infrastructure.
                </p>
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 15px; margin-top: 20px;">
                    <div style="background: #0f172a; padding: 15px; border-radius: 8px; border: 1px solid #1e293b;">
                        <h4 style="color: #38bdf8; margin: 0 0 8px 0;">🌐 OSINT & Recon</h4>
                        <p style="font-size: 13px; color: #94a3b8; margin: 0;">Comprehensive DNS record enumeration, WHOIS/RDAP registration lookups, and Certificate Transparency log querying.</p>
                    </div>
                    <div style="background: #0f172a; padding: 15px; border-radius: 8px; border: 1px solid #1e293b;">
                        <h4 style="color: #38bdf8; margin: 0 0 8px 0;">🔒 Web Posture</h4>
                        <p style="font-size: 13px; color: #94a3b8; margin: 0;">Deep inspection of HTTP security headers (HSTS, CSP, X-Frame-Options), cookie security flags, and server technology fingerprinting.</p>
                    </div>
                    <div style="background: #0f172a; padding: 15px; border-radius: 8px; border: 1px solid #1e293b;">
                        <h4 style="color: #38bdf8; margin: 0 0 8px 0;">🔌 Port Discovery</h4>
                        <p style="font-size: 13px; color: #94a3b8; margin: 0;">Concurrent socket-based service auditing for database exposure, legacy unencrypted protocols, and service banners.</p>
                    </div>
                    <div style="background: #0f172a; padding: 15px; border-radius: 8px; border: 1px solid #1e293b;">
                        <h4 style="color: #38bdf8; margin: 0 0 8px 0;">📊 Executive Reporting</h4>
                        <p style="font-size: 13px; color: #94a3b8; margin: 0;">Instant generation of standalone executive HTML reports and machine-readable JSON exports with remediation guidance.</p>
                    </div>
                </div>
                <div style="margin-top: 25px; padding: 12px; background: rgba(59, 130, 246, 0.1); border-left: 3px solid #3b82f6; border-radius: 4px; font-size: 13px; color: #93c5fd;">
                    👉 <strong>Getting Started:</strong> Select a target preset (like <code>example.com</code> or <code>127.0.0.1</code>) or enter your own domain/IP in the sidebar, check the authorization confirmation, and click <strong>Execute Audit</strong>.
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )


if __name__ == "__main__":
    main()
