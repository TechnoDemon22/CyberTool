"""
Sidebar component for CyberTool Streamlit dashboard:
- Target input and quick-fill samples
- Audit mode selection
- Scan configuration options
- Mandatory ethical and legal authorization safeguards
"""

import json
import os
import streamlit as st
from core.utils import clean_target, load_settings

CONFIG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "config")
TARGETS_FILE = os.path.join(CONFIG_DIR, "targets.json")


def load_sample_targets():
    """Loads sample targets for user convenience."""
    if os.path.exists(TARGETS_FILE):
        try:
            with open(TARGETS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return []


def render_sidebar():
    """
    Renders sidebar UI controls and returns user selection dictionary.
    """
    st.sidebar.markdown(
        """
        <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 20px;">
            <span style="font-size: 26px;">🛡️</span>
            <div>
                <div style="font-size: 18px; font-weight: 800; color: #38bdf8;">CyberTool Pro</div>
                <div style="font-size: 11px; color: #94a3b8;">Defensive Recon & Audit</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.sidebar.subheader("🎯 Target Specification")

    # Quick target templates
    samples = load_sample_targets()
    sample_options = ["Custom Input"] + [f"{s.get('name')} ({s.get('target')})" for s in samples]
    selected_sample = st.sidebar.selectbox("Quick Presets (Safe Demos)", sample_options, index=0)

    default_target = ""
    if selected_sample != "Custom Input":
        idx = sample_options.index(selected_sample) - 1
        default_target = samples[idx].get("target", "")

    target_input = st.sidebar.text_input(
        "Target Domain or IP",
        value=default_target,
        placeholder="e.g. example.com or 127.0.0.1",
        help="Enter the domain name or IPv4 address to audit."
    )

    st.sidebar.markdown("---")
    st.sidebar.subheader("⚙️ Scan Configuration")

    scan_mode = st.sidebar.selectbox(
        "Audit Mode",
        [
            "Full Security Audit (Recon + Web + Ports)",
            "Passive Reconnaissance Only (DNS + WHOIS + SSL)",
            "Web Security Posture (Headers + Tech + SSL)",
            "Port & Service Discovery Only"
        ]
    )

    with st.sidebar.expander("🛠️ Advanced Settings", expanded=False):
        timeout = st.slider("Request Timeout (seconds)", min_value=1.0, max_value=10.0, value=3.0, step=0.5)
        threads = st.slider("Scan Threads / Concurrency", min_value=5, max_value=50, value=20, step=5)
        
        port_preset = st.selectbox(
            "Port Profile",
            ["Standard Services (24 ports)", "Web Services Only (80, 443, 8000, 8080, 8443)", "Extended Ports (50 ports)"]
        )

        enable_crtsh = st.checkbox("Passive Certificate Logs (crt.sh)", value=True)
        enable_sub_brute = st.checkbox("DNS Subdomain Resolution", value=True)

    st.sidebar.markdown("---")
    st.sidebar.subheader("⚖️ Legal & Authorization")
    
    st.sidebar.markdown(
        """
        <div style="font-size: 11px; color: #cbd5e1; line-height: 1.4; margin-bottom: 10px; background: rgba(239, 68, 68, 0.1); padding: 8px; border-radius: 6px; border: 1px solid rgba(239, 68, 68, 0.3);">
            ⚠️ <strong>Notice:</strong> This tool is intended solely for security posture assessment on systems you own or have explicit written permission to audit.
        </div>
        """,
        unsafe_allow_html=True
    )

    authorized = st.sidebar.checkbox(
        "I confirm I am authorized to audit this target.",
        value=False,
        help="You must check this box to confirm compliance with cyber laws."
    )

    run_scan = st.sidebar.button("🚀 Execute Audit", use_container_width=True)

    # Determine port list based on profile
    if port_preset == "Web Services Only (80, 443, 8000, 8080, 8443)":
        ports = [80, 443, 8000, 8080, 8443, 8888]
    elif port_preset == "Extended Ports (50 ports)":
        ports = [
            21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587,
            993, 995, 1080, 1433, 1521, 1723, 2049, 2082, 2083, 2086, 2087, 3000, 3128,
            3306, 3389, 4000, 5000, 5432, 5900, 6379, 8000, 8080, 8081, 8443, 8888, 9000,
            9200, 9443, 11211, 27017, 27018, 50000
        ]
    else:
        ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 1433, 1521, 3306, 3389, 5432, 6379, 8000, 8080, 8443, 8888, 27017]

    return {
        "target_input": target_input,
        "clean_target": clean_target(target_input),
        "scan_mode": scan_mode,
        "timeout": timeout,
        "threads": threads,
        "ports": ports,
        "enable_crtsh": enable_crtsh,
        "enable_sub_brute": enable_sub_brute,
        "authorized": authorized,
        "run_scan": run_scan
    }
