"""
Security Posture & Vulnerability Audit Scanner for CyberTool:
- HTTP Security Headers Auditing
- Web Technology Fingerprinting & Information Disclosure Detection
- Cookie Security Flags Check
- Fast Multi-Threaded Port & Service Availability Scanner
- Security Posture Grading (A-F) & Remediation Engine
"""

import socket
import ssl
import urllib.error
import urllib.request
import urllib.parse
import http.client
from concurrent.futures import ThreadPoolExecutor, as_completed
from core.utils import logger, clean_target, is_valid_ip, is_valid_domain, load_settings

# Well-known service port mappings
SERVICE_MAP = {
    21: "FTP",
    22: "SSH",
    23: "Telnet (Insecure)",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    465: "SMTPS",
    587: "SMTP Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MS-SQL",
    1521: "Oracle DB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy/Web",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt",
    27017: "MongoDB"
}


def audit_http_headers(target: str, timeout: float = 5.0) -> dict:
    """
    Audits HTTP security headers, cookie flags, and server information disclosure.
    Returns findings, headers detected, and status.
    """
    settings = load_settings()
    configured_rules = settings.get("scanner", {}).get("security_headers", {})

    audit_result = {
        "status_code": None,
        "final_url": None,
        "is_https": False,
        "https_enforced": False,
        "response_headers": {},
        "set_cookies": [],
        "missing_headers": [],
        "present_headers": [],
        "info_disclosure": [],
        "cookie_issues": [],
        "findings": []
    }

    # Normalize URLs
    http_url = f"http://{target}"
    https_url = f"https://{target}"

    # 1. Test HTTPS and HTTP redirection
    req_headers = {
        "User-Agent": settings.get("scan_defaults", {}).get("user_agent", "CyberTool-Auditor/1.0"),
        "Accept": "*/*"
    }

    response = None
    target_url = https_url

    # Try HTTPS first
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(https_url, headers=req_headers)
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            audit_result["is_https"] = True
            audit_result["status_code"] = resp.status
            audit_result["final_url"] = resp.geturl()
            audit_result["response_headers"] = dict(resp.headers)
            # dict() keeps one copy of each header, so read every Set-Cookie separately
            audit_result["set_cookies"] = resp.headers.get_all("Set-Cookie") or []
            response = resp
    except Exception as e_https:
        # Fallback to HTTP
        try:
            req = urllib.request.Request(http_url, headers=req_headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                audit_result["status_code"] = resp.status
                audit_result["final_url"] = resp.geturl()
                audit_result["response_headers"] = dict(resp.headers)
                audit_result["set_cookies"] = resp.headers.get_all("Set-Cookie") or []
                audit_result["is_https"] = resp.geturl().startswith("https://")
                response = resp
        except Exception as e_http:
            audit_result["findings"].append({
                "title": "Web Server Unreachable",
                "severity": "Informational",
                "description": f"Could not establish HTTP/HTTPS connection: {e_http}",
                "remediation": "Verify that port 80/443 is open and serving web traffic."
            })
            return audit_result

    # 2. Check if HTTP redirects to HTTPS. This only matters when port 80 answers:
    #    an HTTPS-only server with port 80 closed serves nothing in plaintext.
    http_answers = False
    try:
        class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None  # Prevent auto-redirect to inspect redirect location

        opener = urllib.request.build_opener(NoRedirectHandler)
        req_redirect = urllib.request.Request(http_url, headers=req_headers)
        try:
            with opener.open(req_redirect, timeout=timeout):
                http_answers = True  # plain HTTP served a page without redirecting
        except urllib.error.HTTPError as e:
            http_answers = True
            if e.code in (301, 302, 307, 308):
                location = e.headers.get("Location", "")
                if location.startswith("https://"):
                    audit_result["https_enforced"] = True
    except Exception:
        pass  # port 80 closed or unreachable

    if http_answers and not audit_result["https_enforced"] and audit_result["is_https"]:
        audit_result["findings"].append({
            "title": "Plaintext HTTP Not Automatically Redirected to HTTPS",
            "severity": "Medium",
            "description": "Port 80 (HTTP) does not issue a 301 Permanent Redirect to HTTPS, risking downgrade attacks.",
            "remediation": "Configure web server to redirect all HTTP traffic to HTTPS (301 Permanent Redirect)."
        })

    # 3. Analyze Security Headers
    headers_lower = {k.lower(): (k, v) for k, v in audit_result["response_headers"].items()}

    for header_name, rule in configured_rules.items():
        h_lower = header_name.lower()
        if h_lower in headers_lower:
            orig_name, val = headers_lower[h_lower]
            audit_result["present_headers"].append({"header": orig_name, "value": val})

            # Check weak values
            if h_lower == "x-frame-options" and val.upper() not in ("DENY", "SAMEORIGIN"):
                audit_result["findings"].append({
                    "title": f"Weak X-Frame-Options Setting ({val})",
                    "severity": "Low",
                    "description": f"X-Frame-Options is set to '{val}', which may not prevent clickjacking in modern browsers.",
                    "remediation": "Set 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN'."
                })
        else:
            audit_result["missing_headers"].append(header_name)
            audit_result["findings"].append({
                "title": f"Missing Security Header: {header_name}",
                "severity": rule.get("severity", "Medium"),
                "description": rule.get("description", "Security header is missing."),
                "remediation": rule.get("remediation", "Add the missing header in web server configuration.")
            })

    # 4. Check Information Disclosure (Server, X-Powered-By)
    for leak_header in ["server", "x-powered-by", "x-aspnet-version", "x-generator"]:
        if leak_header in headers_lower:
            orig_name, val = headers_lower[leak_header]
            audit_result["info_disclosure"].append({"header": orig_name, "value": val})
            audit_result["findings"].append({
                "title": f"Information Disclosure in '{orig_name}' Header",
                "severity": "Low",
                "description": f"The web server exposes detailed software/technology information: '{val}'.",
                "remediation": f"Disable or mask the '{orig_name}' header in your server/framework configuration to prevent reconnaissance."
            })

    # 5. Check every cookie for Secure, HttpOnly and SameSite. Read the attributes
    #    after the first ';' so a value like "pref=secure_mode" doesn't count as Secure.
    for c in audit_result["set_cookies"]:
        cookie_name = c.split("=")[0].strip()
        attributes = {part.split("=")[0].strip().lower() for part in c.split(";")[1:]}
        issues = []
        if "secure" not in attributes and audit_result["is_https"]:
            issues.append("Missing 'Secure' flag")
        if "httponly" not in attributes:
            issues.append("Missing 'HttpOnly' flag")
        if "samesite" not in attributes:
            issues.append("Missing 'SameSite' attribute")

        if issues:
            audit_result["cookie_issues"].append({"cookie": cookie_name, "issues": issues})
            audit_result["findings"].append({
                "title": f"Insecure Cookie Flags: {cookie_name}",
                "severity": "Medium" if any("httponly" in i.lower() for i in issues) else "Low",
                "description": f"Cookie '{cookie_name}' lacks essential defense flags: {', '.join(issues)}.",
                "remediation": "Ensure all sensitive session cookies have 'Secure', 'HttpOnly', and 'SameSite=Lax/Strict' attributes."
            })

    return audit_result


def detect_technologies(target: str, timeout: float = 5.0) -> dict:
    """
    Fingerprints web server, frameworks, CMS, and CDN technologies
    from HTTP response headers and basic HTML metadata.
    """
    detected = []
    url = f"https://{target}"

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CyberTool/1.0"}
        )
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            html_snippet = resp.read(8192).decode("utf-8", errors="ignore").lower()

            # 1. Server detection
            server = headers.get("server", "")
            if "nginx" in server.lower():
                detected.append({"category": "Web Server", "name": "Nginx", "details": server})
            elif "apache" in server.lower():
                detected.append({"category": "Web Server", "name": "Apache HTTP Server", "details": server})
            elif "cloudflare" in server.lower():
                detected.append({"category": "CDN / Proxy", "name": "Cloudflare", "details": server})
            elif "microsoft-iis" in server.lower():
                detected.append({"category": "Web Server", "name": "Microsoft IIS", "details": server})
            elif server:
                detected.append({"category": "Web Server", "name": server, "details": server})

            # 2. Frameworks / Backend
            powered = headers.get("x-powered-by", "").lower()
            if "php" in powered:
                detected.append({"category": "Programming Language", "name": "PHP", "details": headers.get("x-powered-by")})
            if "express" in powered:
                detected.append({"category": "Web Framework", "name": "Express.js / Node.js", "details": headers.get("x-powered-by")})
            if "asp.net" in powered:
                detected.append({"category": "Web Framework", "name": "ASP.NET", "details": headers.get("x-powered-by")})

            # 3. CDN / Proxy Headers
            if "cf-ray" in headers:
                detected.append({"category": "CDN", "name": "Cloudflare Edge", "details": "CF-Ray header present"})
            if "x-amz-cf-id" in headers:
                detected.append({"category": "CDN", "name": "Amazon CloudFront", "details": "x-amz-cf-id header present"})
            if "x-fastly-request-id" in headers:
                detected.append({"category": "CDN", "name": "Fastly CDN", "details": "Fastly header present"})

            # 4. CMS / Front-end signatures
            if "wp-content" in html_snippet or "wp-includes" in html_snippet:
                detected.append({"category": "CMS", "name": "WordPress", "details": "HTML contains wp-content/wp-includes"})
            if "drupal" in html_snippet:
                detected.append({"category": "CMS", "name": "Drupal", "details": "Drupal meta/script signatures"})
            if "joomla" in html_snippet:
                detected.append({"category": "CMS", "name": "Joomla", "details": "Joomla signature detected"})
            if "__next" in html_snippet:
                detected.append({"category": "Frontend Framework", "name": "Next.js / React", "details": "Next.js root element detected"})
            if "v-app" in html_snippet or "vue" in html_snippet:
                detected.append({"category": "Frontend Framework", "name": "Vue.js", "details": "Vue signature detected"})

    except Exception as e:
        logger.debug(f"Technology detection error for {target}: {e}")

    # Remove duplicates
    unique = []
    seen = set()
    for item in detected:
        key = (item["category"], item["name"])
        if key not in seen:
            seen.add(key)
            unique.append(item)

    return {"count": len(unique), "technologies": unique}


def scan_single_port(ip: str, port: int, timeout: float = 1.2) -> dict:
    """Probes a single TCP port and grabs banner if available."""
    result = {
        "port": port,
        "service": SERVICE_MAP.get(port, "Unknown"),
        "state": "Closed",
        "banner": None
    }
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        result["state"] = "Open"

        # Attempt safe banner grabbing
        try:
            s.settimeout(0.8)
            # For HTTP/HTTPS send HEAD request
            if port in (80, 8080, 8000, 8888):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
            elif port not in (443, 8443):
                # Generic newline probe
                s.sendall(b"\r\n")
            banner_data = s.recv(512)
            if banner_data:
                # Clean banner
                clean_banner = banner_data.decode("utf-8", errors="ignore").strip().splitlines()[0][:120]
                result["banner"] = clean_banner
        except Exception:
            pass

    except (socket.timeout, ConnectionRefusedError, OSError):
        result["state"] = "Closed"
    finally:
        s.close()
    return result


def port_scan(target: str, ports: list = None, max_threads: int = 20, timeout: float = 1.2) -> dict:
    """
    Scans specified TCP ports concurrently using Python sockets.
    Returns open ports, services, and banners.
    """
    settings = load_settings()
    if ports is None:
        ports = settings.get("scanner", {}).get("common_ports", [
            21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995,
            1433, 1521, 3306, 3389, 5432, 6379, 8000, 8080, 8443, 8888, 27017
        ])

    # Resolve IP
    try:
        resolved_ip = socket.gethostbyname(target)
    except Exception as e:
        return {
            "target": target,
            "resolved_ip": None,
            "error": f"Failed to resolve target: {e}",
            "open_ports": [],
            "total_scanned": 0
        }

    open_ports = []
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {executor.submit(scan_single_port, resolved_ip, p, timeout): p for p in ports}
        for future in as_completed(futures):
            res = future.result()
            if res["state"] == "Open":
                open_ports.append(res)

    open_ports.sort(key=lambda x: x["port"])

    # Check for risky open ports
    risky_findings = []
    for p in open_ports:
        port_num = p["port"]
        if port_num in (21, 23):
            risky_findings.append({
                "title": f"Unencrypted Legacy Protocol Open on Port {port_num} ({p['service']})",
                "severity": "High",
                "description": f"Port {port_num} ({p['service']}) transmits credentials in cleartext.",
                "remediation": f"Disable {p['service']} and migrate to secure encrypted alternatives like SSH or SFTP."
            })
        elif port_num in (3306, 5432, 1433, 1521, 27017, 6379):
            risky_findings.append({
                "title": f"Database Port Directly Exposed to the Internet ({p['service']}:{port_num})",
                "severity": "High",
                "description": f"Database server port {port_num} is publicly reachable.",
                "remediation": "Restrict database access to internal VPC/VPN networks using firewall rules."
            })
        elif port_num == 3389:
            risky_findings.append({
                "title": "Remote Desktop Protocol (RDP) Exposed (Port 3389)",
                "severity": "Medium",
                "description": "Port 3389 (RDP) is accessible, exposing the system to brute force and RDP vulnerabilities.",
                "remediation": "Place RDP behind a VPN, enforce MFA, and enable Network Level Authentication (NLA)."
            })

    return {
        "target": target,
        "resolved_ip": resolved_ip,
        "open_ports": open_ports,
        "total_scanned": len(ports),
        "open_count": len(open_ports),
        "risky_findings": risky_findings
    }


def calculate_security_score(findings: list) -> tuple[int, str]:
    """
    Calculates a 0-100 Security Posture Score and Letter Grade (A, B, C, D, F)
    based on identified findings and their severities.
    """
    score = 100
    weights = {
        "Critical": 25,
        "High": 15,
        "Medium": 8,
        "Low": 3,
        "Informational": 0
    }

    for f in findings:
        severity = f.get("severity", "Low")
        deduction = weights.get(severity, 3)
        score = max(0, score - deduction)

    if score >= 90:
        grade = "A (Excellent)"
    elif score >= 80:
        grade = "B (Good)"
    elif score >= 65:
        grade = "C (Fair)"
    elif score >= 50:
        grade = "D (Poor)"
    else:
        grade = "F (Critical Risks)"

    return score, grade
