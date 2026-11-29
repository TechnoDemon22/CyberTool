"""
Reconnaissance module for CyberTool:
- DNS Record Enumeration (A, AAAA, MX, NS, TXT, SOA, CNAME, SPF/DMARC)
- WHOIS & RDAP Registration Lookup
- SSL/TLS Certificate Intelligence
- Subdomain Discovery (Passive CRT.sh + Wordlist DNS resolution)
- IP Geolocation & Reverse DNS
"""

import socket
import ssl
import json
import urllib.request
import urllib.parse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from core.utils import logger, clean_target, is_valid_ip, is_valid_domain, rate_limit_sleep, load_settings

# Check for dnspython
try:
    import dns.resolver
    import dns.zone
    import dns.query
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

# Check for python-whois
try:
    import whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False


def dns_lookup(domain: str, record_types: list = None) -> dict:
    """
    Performs comprehensive DNS enumeration for domain.
    Queries A, AAAA, MX, NS, TXT, SOA, CNAME records and checks DMARC/SPF.
    """
    if record_types is None:
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]

    results = {
        "domain": domain,
        "records": {},
        "spf": None,
        "dmarc": None,
        "errors": []
    }

    if is_valid_ip(domain):
        # Reverse DNS lookup for IP
        try:
            hostname, aliases, _ = socket.gethostbyaddr(domain)
            results["records"]["PTR"] = [hostname] + aliases
        except Exception as e:
            results["records"]["PTR"] = [f"Reverse DNS failed: {str(e)}"]
        return results

    if HAS_DNSPYTHON:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3.0
        resolver.lifetime = 3.0

        for rtype in record_types:
            try:
                answers = resolver.resolve(domain, rtype)
                results["records"][rtype] = [str(rdata) for rdata in answers]
            except dns.resolver.NoAnswer:
                pass
            except dns.resolver.NXDOMAIN:
                results["errors"].append(f"Domain {domain} does not exist (NXDOMAIN).")
                break
            except Exception as e:
                # Type not found or timeout
                pass

        # Check DMARC
        try:
            dmarc_answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
            dmarc_records = [str(rdata).strip('"') for rdata in dmarc_answers]
            for r in dmarc_records:
                if r.startswith("v=DMARC1"):
                    results["dmarc"] = r
                    break
        except Exception:
            results["dmarc"] = "Missing (No DMARC record found at _dmarc." + domain + ")"

        # Check SPF in TXT records
        if "TXT" in results["records"]:
            for r in results["records"]["TXT"]:
                clean_r = r.strip('"')
                if clean_r.startswith("v=spf1"):
                    results["spf"] = clean_r
                    break
        if not results["spf"]:
            results["spf"] = "Missing (No SPF record found in TXT records)"

    else:
        # Fallback using standard library socket
        try:
            _, _, ips = socket.gethostbyname_ex(domain)
            results["records"]["A"] = ips
        except Exception as e:
            results["errors"].append(f"DNS Resolution error: {str(e)}")

        results["records"]["Note"] = ["dnspython not installed. Basic A-record resolution only."]

    return results


def whois_lookup(domain: str) -> dict:
    """
    Performs domain registration lookup via python-whois or fallback to RDAP REST API.
    """
    results = {
        "domain": domain,
        "registrar": "Unknown",
        "creation_date": "Unknown",
        "expiration_date": "Unknown",
        "updated_date": "Unknown",
        "status": [],
        "name_servers": [],
        "country": "Unknown",
        "raw_source": "None",
        "error": None
    }

    if is_valid_ip(domain):
        # For IP addresses, use RDAP IP endpoint
        return rdap_ip_lookup(domain)

    # 1. Try python-whois if available
    if HAS_WHOIS:
        try:
            w = whois.whois(domain)
            if w and w.domain_name:
                results["registrar"] = w.registrar or "Unknown"
                
                # Format dates
                def format_date(d):
                    if isinstance(d, list):
                        d = d[0]
                    if isinstance(d, datetime):
                        return d.strftime("%Y-%m-%d %H:%M:%S")
                    return str(d) if d else "Unknown"

                results["creation_date"] = format_date(w.creation_date)
                results["expiration_date"] = format_date(w.expiration_date)
                results["updated_date"] = format_date(w.updated_date)
                results["status"] = w.status if isinstance(w.status, list) else ([w.status] if w.status else [])
                results["name_servers"] = [str(ns).lower() for ns in (w.name_servers or [])]
                results["country"] = getattr(w, "country", "Unknown") or "Unknown"
                results["raw_source"] = "python-whois"
                return results
        except Exception as e:
            logger.debug(f"python-whois failed: {e}. Falling back to RDAP.")

    # 2. Resilient Fallback: ICANN / IANA RDAP REST API (no port 43 issues)
    try:
        url = f"https://rdap.org/domain/{urllib.parse.quote(domain)}"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "CyberTool/1.0 (+https://github.com/TechnoDemon22/CyberTool)"}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                results["raw_source"] = "RDAP (rdap.org)"
                
                # Parse RDAP events for dates
                for event in data.get("events", []):
                    action = event.get("eventAction")
                    date_val = event.get("eventDate")
                    if action == "registration":
                        results["creation_date"] = date_val
                    elif action == "expiration":
                        results["expiration_date"] = date_val
                    elif action == "last changed":
                        results["updated_date"] = date_val

                # Parse entities for registrar
                for entity in data.get("entities", []):
                    roles = entity.get("roles", [])
                    if "registrar" in roles:
                        vcard = entity.get("vcardArray", [])
                        if len(vcard) > 1:
                            for prop in vcard[1]:
                                if prop[0] == "fn":
                                    results["registrar"] = prop[3]
                                    break

                # Parse status & nameservers
                results["status"] = data.get("status", [])
                results["name_servers"] = [ns.get("ldhName", "") for ns in data.get("nameservers", []) if ns.get("ldhName")]
                return results
    except Exception as e:
        results["error"] = f"WHOIS/RDAP query failed: {str(e)}"

    return results


def rdap_ip_lookup(ip: str) -> dict:
    """RDAP query for IP addresses (ARIN/RIPE/APNIC)."""
    results = {
        "ip": ip,
        "net_name": "Unknown",
        "organization": "Unknown",
        "country": "Unknown",
        "allocated": "Unknown",
        "source": "RDAP",
        "error": None
    }
    try:
        url = f"https://rdap.org/ip/{urllib.parse.quote(ip)}"
        req = urllib.request.Request(url, headers={"User-Agent": "CyberTool/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                results["net_name"] = data.get("name", "Unknown")
                results["country"] = data.get("country", "Unknown")
                for event in data.get("events", []):
                    if event.get("eventAction") == "registration":
                        results["allocated"] = event.get("eventDate", "Unknown")
                for entity in data.get("entities", []):
                    vcard = entity.get("vcardArray", [])
                    if len(vcard) > 1:
                        for prop in vcard[1]:
                            if prop[0] == "fn":
                                results["organization"] = prop[3]
                                break
    except Exception as e:
        results["error"] = str(e)
    return results


def get_ssl_cert_info(target: str, port: int = 443) -> dict:
    """
    Retrieves and parses SSL/TLS certificate details:
    Subject, Issuer, Validity Period, SANs, TLS Version, and Cipher Suite.

    Connects with full verification first, the way a browser would. If the
    certificate is rejected (expired, self-signed, wrong host...), the reason is
    kept in "verify_error", and the TLS version and cipher are still read over
    an unverified connection.
    """
    cert_info = {
        "has_ssl": False,
        "verified": None,
        "verify_error": None,
        "subject": {},
        "issuer": {},
        "valid_from": None,
        "valid_to": None,
        "days_remaining": None,
        "is_expired": False,
        "subject_alt_names": [],
        "tls_version": None,
        "cipher": None,
        "error": None
    }

    # 1. Verified handshake: is the certificate trusted, and what does it say?
    try:
        verify_ctx = ssl.create_default_context()
        # Python 3.13+ adds checks browsers don't make; match browsers instead
        verify_ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        with socket.create_connection((target, port), timeout=3.0) as sock:
            with verify_ctx.wrap_socket(sock, server_hostname=target) as ssock:
                cert_info["has_ssl"] = True
                cert_info["verified"] = True
                cert_info["tls_version"] = ssock.version()
                cipher_tuple = ssock.cipher()
                cert_info["cipher"] = cipher_tuple[0] if cipher_tuple else "Unknown"
                _read_cert_fields(cert_info, ssock.getpeercert() or {})
                return cert_info
    except ssl.SSLCertVerificationError as e:
        cert_info["has_ssl"] = True
        cert_info["verified"] = False
        cert_info["verify_error"] = e.verify_message or str(e)
        cert_info["is_expired"] = e.verify_code == 10  # X509_V_ERR_CERT_HAS_EXPIRED
    except Exception as e:
        cert_info["error"] = str(e)  # no TLS on this port, or unreachable
        return cert_info

    # 2. The certificate was rejected: still report the protocol and cipher in use
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((target, port), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                cert_info["tls_version"] = ssock.version()
                cipher_tuple = ssock.cipher()
                cert_info["cipher"] = cipher_tuple[0] if cipher_tuple else "Unknown"
    except Exception as e:
        cert_info["error"] = str(e)

    return cert_info


def _read_cert_fields(cert_info: dict, cert: dict):
    """Copies subject, issuer, validity dates and SANs from a verified certificate."""
    for item in cert.get("subject", ()):
        for key, val in item:
            cert_info["subject"][key] = val
    for item in cert.get("issuer", ()):
        for key, val in item:
            cert_info["issuer"][key] = val

    date_fmt = "%b %d %H:%M:%S %Y %Z"
    cert_info["valid_from"] = cert.get("notBefore")
    not_after = cert.get("notAfter")
    if not_after:
        cert_info["valid_to"] = not_after
        try:
            expire_dt = datetime.strptime(not_after, date_fmt)
            delta = expire_dt - datetime.utcnow()
            cert_info["days_remaining"] = delta.days
            cert_info["is_expired"] = delta.days < 0
        except Exception:
            pass

    cert_info["subject_alt_names"] = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]


def ssl_findings(target: str, cert_info: dict) -> list:
    """Turns certificate problems into findings. Used by the dashboard and the CLI."""
    if cert_info.get("is_expired"):
        when = f" on {cert_info['valid_to']}" if cert_info.get("valid_to") else ""
        return [{
            "title": "Expired SSL/TLS Certificate",
            "severity": "Critical",
            "description": f"The certificate for {target} expired{when}.",
            "remediation": "Renew and replace the SSL/TLS certificate immediately."
        }]
    if cert_info.get("verified") is False:
        return [{
            "title": "Untrusted SSL/TLS Certificate",
            "severity": "High",
            "description": f"Browsers will reject the certificate for {target}: {cert_info.get('verify_error')}.",
            "remediation": "Serve a certificate from a trusted authority (Let's Encrypt is free) that covers this hostname, with its full chain."
        }]
    days = cert_info.get("days_remaining")
    if days is not None and days <= 14:
        return [{
            "title": f"SSL/TLS Certificate Expiring Soon ({days} Days)",
            "severity": "Medium",
            "description": "Certificate will expire in fewer than 14 days, risking service disruption.",
            "remediation": "Renew the certificate before expiration."
        }]
    return []


def find_subdomains(domain: str, wordlist: list = None, max_threads: int = 15,
                    use_crtsh: bool = None, use_wordlist: bool = True) -> dict:
    """
    Subdomain discovery combining:
    1. Passive Certificate Transparency logs (crt.sh API)
    2. Active DNS wordlist resolution

    Either step can be switched off. Defaults come from the "recon" section of
    config/settings.json (crt_sh_lookup, common_subdomains).
    """
    if is_valid_ip(domain):
        return {"subdomains": [], "count": 0, "method": "Skipped for IP address"}

    recon_cfg = load_settings().get("recon", {})
    if use_crtsh is None:
        use_crtsh = recon_cfg.get("crt_sh_lookup", True)
    if not wordlist:
        wordlist = recon_cfg.get("common_subdomains") or [
            "www", "mail", "api", "admin", "dev", "staging", "vpn", "remote",
            "app", "cloud", "portal", "test", "auth", "cdn"]
    if not use_wordlist:
        wordlist = []

    discovered = {}  # subdomain -> ip

    # 1. Passive lookup via crt.sh
    if use_crtsh:
        try:
            url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
            with urllib.request.urlopen(req, timeout=6) as response:
                if response.status == 200:
                    data = json.loads(response.read().decode("utf-8", errors="ignore"))
                    for item in data:
                        name_value = item.get("name_value", "")
                        for sub in name_value.split("\n"):
                            sub = sub.strip().lower()
                            if "*" not in sub and sub.endswith("." + domain):
                                discovered[sub] = "Discovered via CRT.sh"
        except Exception as e:
            logger.debug(f"CRT.sh lookup timed out or failed: {e}")

    # 2. Active DNS resolution of the wordlist
    def resolve_sub(sub_prefix):
        sub_fqdn = f"{sub_prefix}.{domain}"
        try:
            ip = socket.gethostbyname(sub_fqdn)
            return sub_fqdn, ip
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = [executor.submit(resolve_sub, word) for word in wordlist]
        for future in as_completed(futures):
            res = future.result()
            if res:
                fqdn, ip = res
                discovered[fqdn] = ip

    # Resolve IPs for any crt.sh discovered subdomains (sample up to 20 to avoid slowing down)
    crt_subs = [s for s, val in discovered.items() if val == "Discovered via CRT.sh"][:20]
    for sub in crt_subs:
        try:
            ip = socket.gethostbyname(sub)
            discovered[sub] = ip
        except Exception:
            pass

    return {
        "subdomains": [{"subdomain": k, "resolved_ip": v} for k, v in sorted(discovered.items())],
        "count": len(discovered)
    }


def get_ip_info(ip: str) -> dict:
    """Gets geographical and ASN information for an IP address using public endpoint."""
    info = {
        "ip": ip,
        "country": "Unknown",
        "city": "Unknown",
        "org": "Unknown",
        "asn": "Unknown"
    }
    if not is_valid_ip(ip) or ip.startswith("127.") or ip.startswith("192.168.") or ip.startswith("10."):
        info["org"] = "Private / Loopback Address"
        return info

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,message,country,city,org,as,query"
        req = urllib.request.Request(url, headers={"User-Agent": "CyberTool/1.0"})
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("status") == "success":
                info["country"] = data.get("country", "Unknown")
                info["city"] = data.get("city", "Unknown")
                info["org"] = data.get("org", "Unknown")
                info["asn"] = data.get("as", "Unknown")
    except Exception:
        pass
    return info
