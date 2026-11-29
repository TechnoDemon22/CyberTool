# 🛡️ CyberTool - Reconnaissance & Security Posture Auditing Tool

A modular, extensible, and defensive cybersecurity auditing framework built for security researchers, system administrators, and DevSecOps teams. It provides comprehensive passive and active reconnaissance, HTTP defense header auditing, SSL/TLS certificate intelligence, port/service scanning, and executive reporting via an interactive dark-themed Streamlit dashboard.

![CyberTool auditing a deliberately misconfigured local test server](docs/dashboard.png)

---

## 📋 Features

### 1. 🌐 Reconnaissance & OSINT (`core/recon.py`)
- **DNS Record Enumeration**: Queries `A`, `AAAA`, `MX`, `NS`, `TXT`, `SOA`, `CNAME`.
- **Email Security Auditing**: Analyzes `SPF` records and `DMARC` policies (`v=DMARC1`) to detect email spoofing vulnerabilities.
- **WHOIS & RDAP**: Domain registration dates, registrar, expiration, and status with resilient ICANN/RDAP REST fallback.
- **SSL/TLS Certificate Intelligence**: Extracts certificate validity, issuer, subject, expiration countdown, active TLS protocol version, and cipher suites. Flags expired, self-signed and otherwise untrusted certificates the way a browser would.
- **Passive & Active Subdomain Discovery**:
  - Passive discovery via Certificate Transparency logs (crt.sh API).
  - Multi-threaded DNS resolution of common subdomain prefixes.
- **IP Geolocation & ASN**: Resolves hosting provider, ASN, city, and country for target IP addresses.

### 2. 🛡️ Security Posture & Web Auditing (`core/scanner.py`)
- **HTTP Security Headers**: Checks for the presence and configuration of:
  - `Strict-Transport-Security` (HSTS)
  - `Content-Security-Policy` (CSP)
  - `X-Frame-Options` (Clickjacking defense)
  - `X-Content-Type-Options` (MIME sniffing defense)
  - `Referrer-Policy` & `Permissions-Policy`
- **Information Disclosure Detection**: Identifies sensitive software version leakage in `Server`, `X-Powered-By`, and `X-AspNet-Version` headers.
- **Cookie Security Flags**: Evaluates `Secure`, `HttpOnly`, and `SameSite` flags on session cookies.
- **HTTPS Enforcement**: Verifies whether unencrypted HTTP (port 80) automatically issues a 301 redirect to HTTPS.
- **Web Technology Fingerprinting**: Detects web servers (Nginx, Apache, IIS), CDNs (Cloudflare, AWS CloudFront, Fastly), CMS platforms (WordPress, Drupal, Joomla), and modern frontend frameworks.

### 3. 🔌 Multi-Threaded Port Scanner (`core/scanner.py`)
- Fast native Python `socket` port scanner with `ThreadPoolExecutor` concurrency.
- Built-in banner grabbing and risk detection for exposed databases (MySQL, Postgres, Mongo, Redis) and legacy cleartext protocols (FTP, Telnet).

### 4. 📊 Executive Reporting Engine (`core/reporter.py`)
- Automatically calculates a **Security Posture Score (0-100)** and **Letter Grade (A through F)** based on weighted finding severities.
- Renders responsive, standalone executive HTML reports with custom cyberpunk dark styling.
- Exports machine-readable structured JSON reports for CI/CD integration.
- Includes remediation guidance for every detected issue.

### 5. 🖥️ Streamlit Web Dashboard (`ui/app.py`)
- Modern, dark-themed responsive cybersecurity dashboard.
- Live progress bar showing real-time scan stages.
- Tabbed results breakdown (Executive Summary, OSINT, Web Headers, Open Ports, Discovered Subdomains).
- Direct one-click download buttons for HTML reports, JSON data, and Subdomain CSVs.
- Mandatory ethical authorization safeguards built into the interface.

---

## 🗂️ Project Structure

```
Cybertool/
├── core/
│   ├── __init__.py
│   ├── recon.py               # DNS, WHOIS/RDAP, SSL, Subdomains, Geolocation
│   ├── scanner.py             # Security headers, cookies, tech stack, port scanning
│   ├── reporter.py            # Jinja2 HTML report generator and JSON exporter
│   └── utils.py               # Target validation, sanitization, config loader, logging
│
├── ui/
│   ├── __init__.py
│   ├── app.py                 # Streamlit web application dashboard
│   ├── styles.css             # Cyberpunk dark mode styling
│   └── components/
│       ├── __init__.py
│       ├── sidebar.py         # Target input, scan modes, ethical consent checkbox
│       ├── results.py         # Tabbed results display & metrics cards
│       └── report.py          # Report export & archive browser
│
├── config/
│   ├── settings.json          # Default scan settings, header rules, and port sets
│   └── targets.json           # Sample authorized target presets
│
├── reports/
│   ├── scans/                 # Saved HTML and JSON reports (created on first run, kept out of git)
│   └── templates/
│       └── scan_report.html   # Jinja2 executive audit report template
│
├── antigravity_integration.py # CLI batch scanning & scheduling integration
├── requirements.txt           # Python dependencies
├── LICENSE                    # MIT License
└── README.md                  # Documentation and ethical guidelines
```

---

## 🚀 Installation & Running

### Prerequisites
- Python 3.10+
- Dependencies installed via `pip install -r requirements.txt`

---

## 🖥️ Running CyberTool

Install the dependencies once:
```bash
pip install -r requirements.txt
```

### Option 1: Terminal Command
```bash
streamlit run ui/app.py
```
Then open `http://localhost:8501` in your browser.

### Option 2: Windows Batch Launcher
Double-click:
```
Launch_CyberTool.bat
```
It starts the dashboard and opens your browser at `http://localhost:8501`.

### Option 3: CyberTool.exe Launcher
Build a double-click launcher with PyInstaller:
```bash
pip install pyinstaller
pyinstaller CyberTool.spec
```
Move `dist/CyberTool.exe` into the project folder, next to `ui/`. It runs the dashboard with the Python installed on your PC, so the dependencies above still need to be installed.

### How to Scan:
1. Select a preset target or enter a custom target domain/IP in the sidebar.
2. Select your audit mode (Full Security Audit, Passive Recon, Web Posture, or Ports).
3. Confirm the legal authorization checkbox: *"I confirm I am authorized to audit this target."*
4. Click **🚀 Execute Audit** to start the scan.
5. Review findings, browse the tabs, and download the executive HTML or JSON report.

---

## ⚙️ Automated & Batch Scans (`antigravity_integration.py`)

Run headless audits from the command line:

- **Run audit on a single target:**
  ```bash
  python antigravity_integration.py --target example.com
  ```

- **Run batch audits on all targets in `config/targets.json`:**
  ```bash
  python antigravity_integration.py --batch
  ```

- **Re-audit every target on a schedule** (every 24 hours by default; Ctrl+C stops it):
  ```bash
  python antigravity_integration.py --schedule --interval 24
  ```

---

## ⚖️ Legal & Ethical Safeguards

> [!IMPORTANT]
> **Defensive Security & Authorization Only:**
> Unauthorized scanning, probing, or attacking computer systems without prior explicit permission from the owner is illegal under the Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act, and relevant international cyber legislation.
>
> CyberTool is engineered strictly for **defensive assessment**, asset inventory, vulnerability auditing, and security posture improvement on systems you own or have explicit authorization to assess.

---

## 📄 License

MIT, see [LICENSE](LICENSE).
