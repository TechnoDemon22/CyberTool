"""
Results view component for CyberTool Streamlit dashboard:
- Executive summary metrics & grade
- Interactive findings with remediation advice
- Reconnaissance, DNS, and WHOIS tables
- HTTP security headers & web tech analysis
- Open ports & services table
- Subdomain discovery overview
"""

import html

import streamlit as st
import pandas as pd


def esc(value) -> str:
    """Escapes text for the HTML blocks below: much of it comes from the scanned server."""
    return html.escape(str(value if value is not None else ""))


def render_results(scan_data: dict):
    """Renders comprehensive, tabbed scan findings in the main dashboard."""
    if not scan_data:
        st.info("No scan results to display. Enter a target and run an audit from the sidebar.")
        return

    summary = scan_data.get("summary", {})
    findings = scan_data.get("findings", [])
    recon = scan_data.get("recon", {})
    scanner = scan_data.get("scanner", {})
    target = scan_data.get("target", "Target")

    score = summary.get("score", 100)
    grade = summary.get("grade", "A")

    # Score color logic
    if score >= 85:
        score_color = "#4ade80"  # emerald
    elif score >= 70:
        score_color = "#facc15"  # yellow
    elif score >= 50:
        score_color = "#fb923c"  # orange
    else:
        score_color = "#f87171"  # red

    # Top Executive Banner
    st.markdown(
        f"""
        <div class="cyber-card" style="display: flex; justify-content: space-between; align-items: center; border-left: 5px solid {score_color};">
            <div>
                <div style="font-size: 13px; text-transform: uppercase; color: #94a3b8; letter-spacing: 0.05em;">Security Posture Assessment</div>
                <div style="font-size: 24px; font-weight: 800; color: #fff; margin: 4px 0;">{esc(target)}</div>
                <div style="font-size: 13px; color: #cbd5e1;">Resolved IP: <code style="color: #38bdf8;">{esc(scanner.get('ports', {}).get('resolved_ip') or 'N/A')}</code> | Audit Timestamp: {esc(scan_data.get('timestamp'))}</div>
            </div>
            <div style="text-align: right;">
                <div style="font-size: 12px; color: #94a3b8; text-transform: uppercase;">Overall Grade</div>
                <div style="font-size: 32px; font-weight: 900; color: {score_color};">{esc(grade)}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    # 4 Quick Metrics
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Posture Score", f"{score}/100")
    with col2:
        st.metric("Identified Findings", len(findings))
    with col3:
        st.metric("Open Services", scanner.get("ports", {}).get("open_count", 0))
    with col4:
        st.metric("Subdomains Found", recon.get("subdomains", {}).get("count", 0))

    st.markdown("---")

    # Tabbed Interface
    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "🚨 Findings & Remediation",
        "🌐 Recon & OSINT",
        "🛡️ Web & Security Headers",
        "🔌 Ports & Services",
        "🔍 Subdomains"
    ])

    # TAB 1: FINDINGS
    with tab1:
        st.subheader("Identified Security Findings & Recommendations")
        if not findings:
            st.success("🎉 No major security posture vulnerabilities detected!")
        else:
            # Filter findings by severity
            severities = ["All", "High", "Medium", "Low", "Informational"]
            selected_sev = st.segmented_control("Filter by Severity", severities, default="All") if hasattr(st, "segmented_control") else st.radio("Filter Severity", severities, horizontal=True)

            filtered_findings = findings if selected_sev == "All" else [f for f in findings if f.get("severity") == selected_sev]

            for item in filtered_findings:
                sev = str(item.get("severity", "Low"))
                known = ("critical", "high", "medium", "low", "informational")
                badge_class = f"badge-{sev.lower()}" if sev.lower() in known else "badge-low"
                
                with st.container():
                    st.markdown(
                        f"""
                        <div class="cyber-card">
                            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                                <span style="font-weight: 700; font-size: 16px; color: #f8fafc;">{esc(item.get('title'))}</span>
                                <span class="{badge_class}">{esc(sev)}</span>
                            </div>
                            <div style="font-size: 14px; color: #94a3b8; margin-bottom: 12px;">{esc(item.get('description'))}</div>
                            <div style="background: rgba(6, 182, 212, 0.08); border-left: 3px solid #06b6d4; padding: 10px 14px; border-radius: 4px; font-size: 13px; color: #e2e8f0;">
                                <strong>💡 Recommended Remediation:</strong> {esc(item.get('remediation'))}
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True
                    )

    # TAB 2: RECON & OSINT
    with tab2:
        st.subheader("Domain & Network Intelligence")
        col_w1, col_w2 = st.columns(2)

        whois_data = recon.get("whois", {})
        with col_w1:
            st.markdown("#### 📜 Registration & WHOIS")
            st.write(f"**Registrar:** {whois_data.get('registrar', 'Unknown')}")
            st.write(f"**Created On:** {whois_data.get('creation_date', 'Unknown')}")
            st.write(f"**Expires On:** {whois_data.get('expiration_date', 'Unknown')}")
            st.write(f"**Country:** {whois_data.get('country', 'Unknown')}")
            st.write(f"**Data Source:** {whois_data.get('raw_source', 'None')}")

        geo_data = recon.get("ip_info", {})
        with col_w2:
            st.markdown("#### 📍 Geolocation & Network")
            st.write(f"**IP Address:** {geo_data.get('ip', 'N/A')}")
            st.write(f"**Country:** {geo_data.get('country', 'N/A')}")
            st.write(f"**City:** {geo_data.get('city', 'N/A')}")
            st.write(f"**ISP / Organization:** {geo_data.get('org', 'N/A')}")
            st.write(f"**Autonomous System (ASN):** {geo_data.get('asn', 'N/A')}")

        st.markdown("#### 📡 DNS Records")
        dns_records = recon.get("dns", {}).get("records", {})
        if dns_records:
            dns_rows = []
            for rtype, vals in dns_records.items():
                for v in vals:
                    dns_rows.append({"Record Type": rtype, "Value": v})
            if dns_rows:
                st.dataframe(pd.DataFrame(dns_rows), use_container_width=True)
        else:
            st.info("No DNS records resolved.")

        st.markdown("#### ✉️ Email Authentication (Anti-Spoofing)")
        st.write(f"**SPF Record:** `{recon.get('dns', {}).get('spf') or 'Missing'}`")
        st.write(f"**DMARC Record:** `{recon.get('dns', {}).get('dmarc') or 'Missing'}`")

        # SSL/TLS Certificate Info
        ssl_info = recon.get("ssl", {})
        if ssl_info.get("has_ssl"):
            st.markdown("#### 🔐 SSL/TLS Certificate Details")
            c1, c2, c3 = st.columns(3)
            with c1:
                st.metric("TLS Version", ssl_info.get("tls_version", "N/A"))
            with c2:
                days = ssl_info.get("days_remaining", 0)
                st.metric("Days Remaining", f"{days} days" if days is not None else "N/A")
            with c3:
                st.metric("Active Cipher", ssl_info.get("cipher", "N/A")[:18])

            with st.expander("View Full Certificate Details"):
                st.json(ssl_info)

    # TAB 3: WEB & SECURITY HEADERS
    with tab3:
        st.subheader("HTTP Defense Headers & Technologies")
        web_audit = scanner.get("headers", {})

        c_stat1, c_stat2 = st.columns(2)
        with c_stat1:
            st.write(f"**Status Code:** `{web_audit.get('status_code') or 'N/A'}`")
            st.write(f"**HTTPS Supported:** `{'Yes' if web_audit.get('is_https') else 'No'}`")
            st.write(f"**HTTPS Enforced:** `{'Yes (301 Redirect)' if web_audit.get('https_enforced') else 'No'}`")
        with c_stat2:
            techs = scanner.get("technologies", {}).get("technologies", [])
            st.write(f"**Technologies Detected:** {len(techs)}")
            for t in techs:
                st.markdown(f"- **{t['category']}:** `{t['name']}` ({t['details']})")

        st.markdown("#### 🛡️ Security Headers Status")
        h_col1, h_col2 = st.columns(2)
        with h_col1:
            st.markdown("##### ✅ Present Headers")
            present = web_audit.get("present_headers", [])
            if present:
                for h in present:
                    st.success(f"**{h['header']}**")
            else:
                st.write("None configured.")

        with h_col2:
            st.markdown("##### ❌ Missing Recommended Headers")
            missing = web_audit.get("missing_headers", [])
            if missing:
                for h in missing:
                    st.error(f"**{h}**")
            else:
                st.write("All audited security headers are present!")

        # Information Leaks
        leaks = web_audit.get("info_disclosure", [])
        if leaks:
            st.markdown("##### ⚠️ Server Information Leaks")
            for l in leaks:
                st.warning(f"Header `{l['header']}`: `{l['value']}`")

        with st.expander("View Raw Response Headers"):
            st.json(web_audit.get("response_headers", {}))

    # TAB 4: PORTS & SERVICES
    with tab4:
        st.subheader("Port & Service Audit")
        ports_data = scanner.get("ports", {})
        open_ports = ports_data.get("open_ports", [])

        st.write(f"**Total Ports Scanned:** {ports_data.get('total_scanned', 0)} | **Open:** {len(open_ports)}")

        if open_ports:
            df_ports = pd.DataFrame(open_ports)
            st.dataframe(df_ports, use_container_width=True)
        else:
            st.success("No open ports found within the scanned port set.")

        risks = ports_data.get("risky_findings", [])
        if risks:
            st.markdown("##### ⚠️ High-Risk Open Port Observations")
            for r in risks:
                st.warning(f"**{r['title']}**: {r['description']}")

    # TAB 5: SUBDOMAINS
    with tab5:
        st.subheader("Discovered Subdomains")
        subs_data = recon.get("subdomains", {})
        sub_list = subs_data.get("subdomains", [])

        st.write(f"**Discovered Subdomains:** {subs_data.get('count', 0)}")
        if sub_list:
            df_subs = pd.DataFrame(sub_list)
            st.dataframe(df_subs, use_container_width=True)
            
            # Download subdomains as text
            sub_text = "\n".join([f"{s['subdomain']},{s['resolved_ip']}" for s in sub_list])
            st.download_button(
                label="📥 Download Subdomain List (CSV)",
                data=sub_text,
                file_name=f"subdomains_{target}.csv",
                mime="text/csv"
            )
        else:
            st.info("No subdomains discovered.")
