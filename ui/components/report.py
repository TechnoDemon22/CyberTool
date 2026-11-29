"""
Report management & export component for CyberTool Streamlit dashboard:
- Instant HTML / JSON report downloads
- Archive browser for previously generated audit reports
"""

import os
import streamlit as st
from core.reporter import generate_html_report, export_json_report, list_saved_reports


def render_report_exporter(scan_data: dict):
    """Renders export buttons and historical report browser."""
    st.subheader("📑 Report Export & History")

    if scan_data:
        target = scan_data.get("target", "target")
        html_content, html_path = generate_html_report(scan_data, save_to_disk=True)
        json_content, json_path = export_json_report(scan_data, save_to_disk=True)

        col1, col2 = st.columns(2)
        with col1:
            st.download_button(
                label="📥 Download Executive HTML Report",
                data=html_content,
                file_name=f"CyberTool_Audit_{target}.html",
                mime="text/html",
                use_container_width=True
            )
            if html_path:
                st.caption(f"Saved locally: `{os.path.basename(html_path)}`")

        with col2:
            st.download_button(
                label="📥 Export Machine-Readable JSON",
                data=json_content,
                file_name=f"CyberTool_Audit_{target}.json",
                mime="application/json",
                use_container_width=True
            )
            if json_path:
                st.caption(f"Saved locally: `{os.path.basename(json_path)}`")

    st.markdown("---")
    st.markdown("#### 📂 Scan History & Stored Reports")

    reports = list_saved_reports()
    if reports:
        for r in reports[:10]:
            with st.container():
                c1, c2, c3 = st.columns([3, 1, 1])
                c1.write(f"📄 **{r['filename']}** ({r['created']})")
                c2.write(f"`{r['size_kb']} KB`")
                with c3:
                    try:
                        with open(r['filepath'], "r", encoding="utf-8") as f:
                            data = f.read()
                        mime_type = "text/html" if r['type'] == "HTML" else "application/json"
                        st.download_button("Download", data=data, file_name=r['filename'], mime=mime_type, key=r['filename'])
                    except Exception:
                        st.caption("Unavailable")
    else:
        st.info("No saved audit reports in reports/scans directory yet.")
