"""
ingestion.py - Vulnerability Scan Data Ingestion Module

Extracts and parses vulnerability scan data from various file formats:
  - Metasploit CSV exports (hosts, services, notes)
  - XML scan reports (Nmap, OpenVAS, Nessus)
  - JSON vulnerability reports
  - Text/log evidence files (Nmap NSE, Hydra, Nikto, WPScan, testssl)
  - CSV with flexible/unknown schemas

Filters for High and Critical severity findings and normalizes them
into a unified Finding dataclass.
"""

import csv
import io
import json
import os
import re
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

try:
    import defusedxml.ElementTree as ET
except ImportError:
    import xml.etree.ElementTree as ET


@dataclass
class Finding:
    """Represents a single vulnerability finding from a scan."""
    id: str
    title: str
    severity: str  # "High" or "Critical"
    description: str
    affected_asset: str  # IP/hostname/service/port
    evidence: str  # raw evidence snippet
    cvss_score: float = 0.0
    cve_ids: list[str] = field(default_factory=list)
    source_file: str = ""
    source_type: str = ""  # "csv", "xml", "json", "txt"


# ───────────────────────────────────────────────────────────────
# Severity helpers
# ───────────────────────────────────────────────────────────────
SEVERITY_KEYWORDS = {"high", "critical"}

# Known vulnerability patterns in Nmap NSE / evidence output
# Maps pattern → (title, severity, description)
VULN_PATTERNS = [
    # VULNERABLE state markers from Nmap NSE
    (r"State:\s*VULNERABLE", None),  # generic catch
    # Specific CVE-bearing vulns
    (r"ssl[- ]?poodle|CVE-2014-3566", "SSL POODLE Vulnerability", "Critical",
     "SSLv3 POODLE vulnerability allows man-in-the-middle attackers to obtain cleartext data via padding-oracle attack"),
    (r"ssl[- ]?dh[- ]?params|Diffie-Hellman.*Insufficient.*Strength|WEAK DH GROUP",
     "Weak Diffie-Hellman Key Exchange", "High",
     "TLS services use Diffie-Hellman groups of insufficient strength, susceptible to passive eavesdropping"),
    (r"ssl[- ]?ccs[- ]?injection|CVE-2014-0224", "OpenSSL CCS Injection", "Critical",
     "OpenSSL CCS injection vulnerability allows MITM attackers to hijack sessions"),
    (r"heartbleed|CVE-2014-0160", "Heartbleed", "Critical",
     "OpenSSL Heartbleed vulnerability allows remote attackers to read memory contents"),
    (r"http-sql-injection|Possible sqli", "Possible SQL Injection", "High",
     "Web application may be vulnerable to SQL injection attacks"),
    (r"http-csrf|CSRF vulnerabilities|Found the following possible CSRF",
     "Cross-Site Request Forgery (CSRF)", "High",
     "Web application forms lack CSRF protection tokens"),
    (r"http-vuln-cve2010-0738|/jmx-console.*Authentication was not required",
     "JMX Console Unauthenticated Access", "Critical",
     "JBoss JMX Console is accessible without authentication, allowing remote code execution"),
    (r"http-internal-ip-disclosure|Internal IP Leaked",
     "Internal IP Address Disclosure", "High",
     "Web server leaks internal IP addresses in HTTP responses"),
    (r"SSLv3:", "SSLv3 Protocol Enabled", "High",
     "Server supports deprecated SSLv3 protocol vulnerable to POODLE and other attacks"),
    (r"TLSv1\.0:", "TLS 1.0 Protocol Enabled", "High",
     "Server supports deprecated TLS 1.0 protocol with known vulnerabilities"),
    (r"Broken cipher RC4|RC4.*deprecated", "Weak RC4 Cipher Supported", "High",
     "Server supports broken RC4 cipher which is deprecated by RFC 7465"),
    (r"3DES vulnerable to SWEET32|64-bit block cipher 3DES", "3DES SWEET32 Vulnerability", "High",
     "Server uses 64-bit block cipher 3DES vulnerable to SWEET32 birthday attack"),
    (r"Ciphersuite uses MD5", "MD5 Used in TLS Ciphersuite", "High",
     "TLS cipher suite uses MD5 for message integrity which is cryptographically broken"),
    (r"Potentially risky methods:\s*TRACE", "HTTP TRACE Method Enabled", "High",
     "Server supports HTTP TRACE method which can be exploited for Cross-Site Tracing (XST) attacks"),
    (r"ftp.*anonymous|anonymous.*ftp|Anonymous.*login.*allowed",
     "Anonymous FTP Access", "High",
     "FTP server allows anonymous login, potentially exposing sensitive files"),
    (r"SSTP is supported", "SSTP VPN Protocol Detected", "High",
     "Secure Socket Tunneling Protocol detected, may expose VPN infrastructure to attacks"),
    (r"http-enum.*Potentially interesting folder|/reportserver.*401 Unauthorized",
     "Sensitive Directories Exposed", "High",
     "Web enumeration found potentially sensitive directories accessible on the server"),
    (r"Not valid before.*Not valid after.*20[12][0-9].*\n",
     None, None, None),  # Will be handled specially for expired certs
    (r"Key exchange.*dh 1024.*lower strength", "Weak DH Key Exchange (1024-bit)", "High",
     "DH key exchange uses 1024-bit key which is below recommended minimum of 2048-bit"),
    (r"hydra.*login:|hydra.*password:", "Credential Brute-Force Results", "Critical",
     "Hydra brute-force tool found valid credentials"),
    (r"nikto.*OSVDB|nikto.*vulnerability", "Nikto Web Vulnerability", "High",
     "Nikto web scanner detected a vulnerability"),
    (r"wpscan.*vulnerability|WordPress.*vulnerable", "WordPress Vulnerability", "High",
     "WPScan detected a vulnerability in WordPress installation"),
]


def _normalize_severity(raw: str) -> str | None:
    """Return 'High' or 'Critical' if the raw value matches, else None."""
    if not raw:
        return None
    val = raw.strip().lower()
    if val in ("critical", "4", "urgent", "very high"):
        return "Critical"
    if val in ("high", "3", "severe", "important"):
        return "High"
    # Check if the string contains severity keywords
    if "critical" in val:
        return "Critical"
    if "high" in val:
        return "High"
    return None


def _extract_cves(text: str) -> list[str]:
    """Extract CVE IDs from text."""
    if not text:
        return []
    return list(set(re.findall(r"CVE-\d{4}-\d+", text, re.IGNORECASE)))


def _extract_ip(text: str) -> str:
    """Extract first IP address from text."""
    match = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", text)
    return match.group(1) if match else "unknown"


def _check_expired_cert(data: str) -> bool:
    """Check if SSL certificate data indicates an expired cert."""
    match = re.search(r"Not valid after:\s*(\d{4})-(\d{2})-(\d{2})", data)
    if match:
        year = int(match.group(1))
        # Certs expiring before 2026 are likely expired
        if year <= 2025:
            return True
    return False


# ───────────────────────────────────────────────────────────────
# Metasploit CSV Parser
# ───────────────────────────────────────────────────────────────

def _parse_msf_notes_csv(filepath: str, hosts_info: dict | None = None) -> list[Finding]:
    """Parse Metasploit notes CSV export for vulnerability findings.

    The notes CSV has columns: Time, Host, Service, Port, Protocol, Type, Data
    Vulnerability data is in NSE script outputs within the Data column.
    """
    findings = []
    seen = set()  # Deduplicate findings

    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            return findings

        # Normalize field names (case-insensitive matching)
        field_map = {}
        for fn in reader.fieldnames:
            fl = fn.strip().lower()
            if fl in ("time", "timestamp", "date"):
                field_map["time"] = fn
            elif fl in ("host", "ip", "address", "ip_address"):
                field_map["host"] = fn
            elif fl in ("service", "svc", "service_name"):
                field_map["service"] = fn
            elif fl in ("port", "portid"):
                field_map["port"] = fn
            elif fl in ("protocol", "proto"):
                field_map["protocol"] = fn
            elif fl in ("type", "note_type", "ntype"):
                field_map["type"] = fn
            elif fl in ("data", "output", "info", "details", "description"):
                field_map["data"] = fn

        for row in reader:
            host = row.get(field_map.get("host", "Host"), "").strip().strip('"')
            service = row.get(field_map.get("service", "Service"), "").strip().strip('"')
            port = row.get(field_map.get("port", "Port"), "").strip().strip('"')
            proto = row.get(field_map.get("protocol", "Protocol"), "").strip().strip('"')
            note_type = row.get(field_map.get("type", "Type"), "").strip().strip('"')
            data = row.get(field_map.get("data", "Data"), "").strip().strip('"')

            if not data or not host:
                continue

            # Skip non-vulnerability entries
            if note_type.startswith("host.last_boot") or note_type.startswith("host.os."):
                continue

            asset = host
            if port:
                asset = f"{host}:{port}"
                if service:
                    asset += f" ({service})"

            # Check each vulnerability pattern
            for pattern_entry in VULN_PATTERNS:
                if len(pattern_entry) == 2:
                    # Generic pattern, skip
                    continue
                pattern, title, severity, description = pattern_entry
                if re.search(pattern, data, re.IGNORECASE | re.DOTALL):
                    # Create dedup key
                    dedup_key = f"{title}|{host}|{port}"
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)

                    cves = _extract_cves(data)
                    cvss = 0.0
                    if severity == "Critical":
                        cvss = 9.0
                    elif severity == "High":
                        cvss = 7.5

                    # Boost CVSS for specific known CVEs
                    if "CVE-2014-3566" in cves:
                        cvss = 7.5
                    if "CVE-2014-0160" in cves:
                        cvss = 9.8

                    findings.append(Finding(
                        id=f"msf-{len(findings)}",
                        title=title,
                        severity=severity,
                        description=description,
                        affected_asset=asset,
                        evidence=data[:1000],
                        cvss_score=cvss,
                        cve_ids=cves,
                        source_file=os.path.basename(filepath),
                        source_type="csv",
                    ))

            # Check for expired SSL certificates
            if "ssl-cert" in note_type and _check_expired_cert(data):
                dedup_key = f"expired-cert|{host}|{port}"
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    findings.append(Finding(
                        id=f"msf-cert-{len(findings)}",
                        title="Expired SSL/TLS Certificate",
                        severity="High",
                        description="The SSL/TLS certificate on this host has expired, "
                                    "which can lead to trust issues and potential MITM attacks.",
                        affected_asset=asset,
                        evidence=data[:1000],
                        cvss_score=7.0,
                        source_file=os.path.basename(filepath),
                        source_type="csv",
                    ))

    return findings


def _parse_msf_services_csv(filepath: str) -> dict:
    """Parse Metasploit services CSV to build host/service inventory.

    Returns a dict mapping IP -> list of open services.
    """
    inventory = {}
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            return inventory

        for row in reader:
            # Flexible field matching
            host = ""
            port = ""
            proto = ""
            name = ""
            state = ""
            info = ""

            for key, val in row.items():
                kl = key.strip().lower()
                vl = val.strip().strip('"') if val else ""
                if kl in ("host", "ip", "address"):
                    host = vl
                elif kl in ("port", "portid"):
                    port = vl
                elif kl in ("proto", "protocol"):
                    proto = vl
                elif kl in ("name", "service", "service_name"):
                    name = vl
                elif kl in ("state", "status"):
                    state = vl
                elif kl in ("info", "version", "product", "details"):
                    info = vl

            if host and state == "open":
                if host not in inventory:
                    inventory[host] = []
                inventory[host].append({
                    "port": port, "proto": proto,
                    "name": name, "info": info,
                })

    return inventory


def _parse_msf_hosts_csv(filepath: str) -> dict:
    """Parse Metasploit hosts CSV to build host info map."""
    hosts = {}
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            return hosts

        for row in reader:
            addr = ""
            os_name = ""
            purpose = ""

            for key, val in row.items():
                kl = key.strip().lower()
                vl = val.strip().strip('"') if val else ""
                if kl in ("address", "host", "ip"):
                    addr = vl
                elif kl in ("os_name", "os", "operating_system"):
                    os_name = vl
                elif kl in ("purpose", "role", "type"):
                    purpose = vl

            if addr:
                hosts[addr] = {"os": os_name, "purpose": purpose}

    return hosts


# ───────────────────────────────────────────────────────────────
# Generic CSV Parser (schema-independent)
# ───────────────────────────────────────────────────────────────

def _parse_generic_csv(filepath: str) -> list[Finding]:
    """Parse any CSV with flexible field names.

    Tries to identify severity/risk columns and extract high/critical findings.
    """
    findings = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        try:
            reader = csv.DictReader(f)
            if not reader.fieldnames:
                return findings
        except Exception:
            return findings

        # Map columns by purpose
        severity_col = None
        title_col = None
        desc_col = None
        host_col = None
        port_col = None
        evidence_col = None
        cvss_col = None
        cve_col = None

        sev_names = {"severity", "risk", "level", "priority", "threat", "risk_factor",
                      "risk_level", "criticality", "impact"}
        title_names = {"title", "name", "vulnerability", "alert", "plugin_name",
                        "finding", "issue", "vuln_name", "check"}
        desc_names = {"description", "desc", "summary", "detail", "details",
                       "synopsis", "info", "output", "data"}
        host_names = {"host", "ip", "address", "target", "ip_address", "asset",
                       "affected_host", "hostname"}
        port_names = {"port", "portid", "service_port"}
        evidence_names = {"evidence", "output", "plugin_output", "proof",
                           "solution", "data", "raw"}
        cvss_names = {"cvss", "cvss_score", "cvss3_score", "cvss_base_score",
                       "score", "cvss3_base_score"}
        cve_names = {"cve", "cve_id", "cves", "vulnerability_id"}

        for fn in reader.fieldnames:
            fl = fn.strip().lower()
            if fl in sev_names and not severity_col:
                severity_col = fn
            elif fl in title_names and not title_col:
                title_col = fn
            elif fl in desc_names and not desc_col:
                desc_col = fn
            elif fl in host_names and not host_col:
                host_col = fn
            elif fl in port_names and not port_col:
                port_col = fn
            elif fl in evidence_names and not evidence_col:
                evidence_col = fn
            elif fl in cvss_names and not cvss_col:
                cvss_col = fn
            elif fl in cve_names and not cve_col:
                cve_col = fn

        if not severity_col and not title_col:
            # Check if this might be an MSF notes file
            type_col = None
            data_col = None
            for fn in reader.fieldnames:
                fl = fn.strip().lower()
                if fl in ("type", "note_type", "ntype"):
                    type_col = fn
                if fl in ("data", "output"):
                    data_col = fn
            if type_col and data_col:
                return _parse_msf_notes_csv(filepath)
            return findings

        for row in reader:
            sev_val = row.get(severity_col, "") if severity_col else ""
            severity = _normalize_severity(sev_val)

            # If no severity column or no match, check CVSS
            if not severity and cvss_col:
                try:
                    cvss_f = float(row.get(cvss_col, "0"))
                    if cvss_f >= 9.0:
                        severity = "Critical"
                    elif cvss_f >= 7.0:
                        severity = "High"
                except (ValueError, TypeError):
                    pass

            if not severity:
                continue

            title = row.get(title_col, f"Finding-{len(findings)}") if title_col else f"Finding-{len(findings)}"
            desc = row.get(desc_col, "") if desc_col else ""
            host = row.get(host_col, "unknown") if host_col else "unknown"
            port = row.get(port_col, "") if port_col else ""
            evidence = row.get(evidence_col, desc) if evidence_col else desc

            asset = host
            if port:
                asset = f"{host}:{port}"

            cvss = 0.0
            if cvss_col:
                try:
                    cvss = float(row.get(cvss_col, "0"))
                except (ValueError, TypeError):
                    pass

            cves = []
            if cve_col:
                cve_raw = row.get(cve_col, "")
                cves = [c.strip() for c in cve_raw.split(",") if c.strip()]
            if not cves:
                cves = _extract_cves(desc + " " + evidence)

            findings.append(Finding(
                id=f"csv-{len(findings)}",
                title=str(title).strip()[:200],
                severity=severity,
                description=str(desc).strip()[:500],
                affected_asset=str(asset).strip(),
                evidence=str(evidence).strip()[:1000],
                cvss_score=cvss,
                cve_ids=cves,
                source_file=os.path.basename(filepath),
                source_type="csv",
            ))

    return findings


# ───────────────────────────────────────────────────────────────
# Text / Log File Parser
# ───────────────────────────────────────────────────────────────

def _parse_text_evidence(filepath: str) -> list[Finding]:
    """Parse text/log evidence files for vulnerability findings.

    Reads raw output from tools like Nmap, Hydra, Nikto, WPScan, testssl
    and extracts actionable vulnerability findings.
    """
    findings = []
    seen = set()
    fname = os.path.basename(filepath)

    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    if not content.strip():
        return findings

    # Extract IP from filename (common pattern: IP_service_port_type.txt)
    ip = _extract_ip(fname)
    if ip == "unknown":
        ip = _extract_ip(content[:500])

    for pattern_entry in VULN_PATTERNS:
        if len(pattern_entry) == 2:
            continue
        pattern, title, severity, description = pattern_entry
        if severity is None:
            continue

        matches = list(re.finditer(pattern, content, re.IGNORECASE | re.DOTALL))
        if not matches:
            continue

        # Deduplicate per file
        dedup_key = f"{title}|{fname}"
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        # Extract context around the match
        match = matches[0]
        start = max(0, match.start() - 100)
        end = min(len(content), match.end() + 300)
        evidence = content[start:end]

        cves = _extract_cves(evidence)
        cvss = 9.0 if severity == "Critical" else 7.5

        # Try to extract port from filename
        port_match = re.search(r"_(\d+)_", fname)
        port = port_match.group(1) if port_match else ""

        asset = ip
        if port:
            asset = f"{ip}:{port}"

        findings.append(Finding(
            id=f"txt-{len(findings)}",
            title=title,
            severity=severity,
            description=description,
            affected_asset=asset,
            evidence=evidence[:1000],
            cvss_score=cvss,
            cve_ids=cves,
            source_file=fname,
            source_type="txt",
        ))

    # Check for Hydra brute force results specifically
    if "hydra" in fname.lower() or "[21][ftp]" in content:
        login_matches = re.findall(
            r"\[(\d+)\]\[(.*?)\]\s*host:\s*(\S+)\s+login:\s*(\S+)\s+password:\s*(\S*)",
            content, re.IGNORECASE
        )
        if login_matches:
            for port_m, svc, host_m, login, passwd in login_matches:
                dedup_key = f"hydra-cred|{host_m}|{port_m}|{login}"
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    findings.append(Finding(
                        id=f"hydra-{len(findings)}",
                        title=f"Brute-Forced Credentials Found ({svc})",
                        severity="Critical",
                        description=f"Hydra brute-force tool discovered valid {svc} credentials: "
                                    f"login={login}, password={passwd or '[blank]'}",
                        affected_asset=f"{host_m}:{port_m} ({svc})",
                        evidence=content[:500],
                        cvss_score=9.5,
                        source_file=fname,
                        source_type="txt",
                    ))

    # Check for FTP anonymous access in custom test files
    if "anonymous" in fname.lower() or "anon" in fname.lower():
        if "230" in content or "Login successful" in content.lower() or "logged in" in content.lower():
            dedup_key = f"ftp-anon|{ip}"
            if dedup_key not in seen:
                seen.add(dedup_key)
                findings.append(Finding(
                    id=f"ftp-anon-{len(findings)}",
                    title="FTP Anonymous Login Allowed",
                    severity="High",
                    description="FTP server accepts anonymous login credentials, "
                                "potentially exposing sensitive files to unauthorized users.",
                    affected_asset=f"{ip}:21 (ftp)",
                    evidence=content[:1000],
                    cvss_score=7.5,
                    source_file=fname,
                    source_type="txt",
                ))

    return findings


# ───────────────────────────────────────────────────────────────
# XML Parsers (Nmap, OpenVAS, Nessus, generic)
# ───────────────────────────────────────────────────────────────

def _parse_nmap_xml(tree_root, source_file: str) -> list[Finding]:
    """Parse Nmap XML output for high/critical findings."""
    findings = []
    for host in tree_root.iter("host"):
        addr_el = host.find("address")
        ip = addr_el.get("addr", "unknown") if addr_el is not None else "unknown"

        for port_el in host.iter("port"):
            proto = port_el.get("protocol", "")
            portid = port_el.get("portid", "")
            service_el = port_el.find("service")
            service_name = service_el.get("name", "") if service_el is not None else ""

            for script in port_el.iter("script"):
                script_id = script.get("id", "")
                output = script.get("output", "")

                severity = None
                if "CRITICAL" in output.upper():
                    severity = "Critical"
                elif "HIGH" in output.upper():
                    severity = "High"
                elif "VULNERABLE" in output.upper():
                    severity = "High"

                cves = _extract_cves(output)
                if cves and not severity:
                    severity = "High"

                if severity:
                    findings.append(Finding(
                        id=f"nmap-{script_id}-{portid}",
                        title=f"{script_id} on {service_name or proto}/{portid}",
                        severity=severity,
                        description=output[:500],
                        affected_asset=f"{ip}:{portid} ({service_name})",
                        evidence=output[:1000],
                        cve_ids=cves,
                        source_file=source_file,
                        source_type="xml",
                    ))
    return findings


def _find_child_ci(elem, *tag_names):
    """Find a child element by case-insensitive tag name match."""
    for child in elem:
        for tag in tag_names:
            if child.tag.lower() == tag.lower():
                return child
    return None


def _findtext_ci(elem, *tag_names):
    """Get text of a child element by case-insensitive tag name match."""
    child = _find_child_ci(elem, *tag_names)
    if child is not None and child.text:
        return child.text.strip()
    return ""


def _collect_deep_text(elem):
    """Recursively collect all text from an element and its children."""
    parts = []
    if elem.text:
        parts.append(elem.text.strip())
    for child in elem:
        child_text = _collect_deep_text(child)
        if child_text:
            parts.append(child_text)
        if child.tail:
            parts.append(child.tail.strip())
    return " ".join(parts)


def _parse_generic_xml(tree_root, source_file: str) -> list[Finding]:
    """Fallback: walk XML and look for severity indicators.

    Supports case-insensitive tag matching and rich custom XML formats
    (e.g. SecurityAssessmentReport with Vulnerability/Severity/Title/CVSS elements).
    """
    findings = []
    idx = 0
    for elem in tree_root.iter():
        # -- Try attributes first (case-sensitive, legacy) --
        sev_val = (elem.get("severity") or elem.get("risk") or
                   elem.get("threat") or elem.get("risk_factor") or "")

        # -- Try child elements case-insensitively --
        if not sev_val:
            sev_val = _findtext_ci(
                elem, "severity", "risk", "threat", "risk_factor",
                "Severity", "Risk", "Threat", "RiskFactor",
            )

        severity = _normalize_severity(sev_val)
        if not severity:
            continue

        # Title
        title = (elem.get("name") or elem.get("title") or
                 _findtext_ci(elem, "title", "name", "Title", "Name",
                              "VulnerabilityID", "vulnerabilityid") or
                 f"Finding-{idx}")

        # Description
        description = (_findtext_ci(elem, "description", "Description",
                                     "summary", "Summary", "detail", "Detail") or
                       elem.get("description", ""))

        # Affected asset — try multiple sources
        asset = (_findtext_ci(elem, "host", "Host", "ip", "IP",
                               "target", "Target", "AffectedAsset",
                               "affected_asset") or
                 elem.get("host", ""))

        # If no direct asset, look in FoundIn children for endpoints/files
        if not asset:
            found_in = _find_child_ci(elem, "FoundIn", "foundin")
            if found_in is not None:
                parts = []
                for child in found_in:
                    txt = child.text.strip() if child.text else ""
                    path = child.get("path", "") or child.get("protocol", "")
                    if path:
                        parts.append(path)
                    elif txt:
                        parts.append(txt)
                asset = "; ".join(parts[:3]) if parts else "unknown"

        if not asset:
            asset = "unknown"

        # CVSS score
        cvss = 0.0
        cvss_text = _findtext_ci(elem, "cvss", "CVSS", "cvss_score",
                                  "CVSSScore", "cvss_base_score")
        if cvss_text:
            try:
                cvss = float(cvss_text)
            except (ValueError, TypeError):
                pass

        # Evidence — look in multiple places
        evidence_parts = []
        for evidence_tag in ("ProofOfConcept", "proofofconcept",
                             "AttackScenario", "attackscenario",
                             "VulnerableCode", "vulnerablecode",
                             "TestResults", "testresults",
                             "Evidence", "evidence"):
            ev_elem = _find_child_ci(elem, evidence_tag)
            if ev_elem is not None:
                ev_text = _collect_deep_text(ev_elem)
                if ev_text:
                    evidence_parts.append(ev_text)

        evidence = " | ".join(evidence_parts) if evidence_parts else description

        # CVE extraction
        all_text = f"{description} {evidence}"
        cves = _extract_cves(all_text)

        findings.append(Finding(
            id=f"xml-{idx}",
            title=str(title).strip()[:200],
            severity=severity,
            description=str(description).strip()[:500],
            affected_asset=str(asset).strip(),
            evidence=str(evidence).strip()[:1000],
            cvss_score=cvss,
            cve_ids=cves,
            source_file=source_file,
            source_type="xml",
        ))
        idx += 1

    return findings


def parse_xml_file(filepath: str) -> list[Finding]:
    """Parse an XML scan file and return high/critical findings."""
    try:
        tree = ET.parse(filepath)
    except Exception:
        return []
    root = tree.getroot()
    tag = root.tag.lower()

    if tag == "nmaprun":
        return _parse_nmap_xml(root, os.path.basename(filepath))
    if root.find(".//ReportHost") is not None:
        return _parse_generic_xml(root, os.path.basename(filepath))
    return _parse_generic_xml(root, os.path.basename(filepath))


# ───────────────────────────────────────────────────────────────
# JSON Parser
# ───────────────────────────────────────────────────────────────

def _parse_json_findings(data, source_file: str) -> list[Finding]:
    """Parse JSON vulnerability data with flexible schema handling."""
    findings_list: list[dict] = []

    if isinstance(data, list):
        findings_list = data
    elif isinstance(data, dict):
        for key in ("vulnerabilities", "findings", "results", "alerts",
                     "issues", "hosts", "site"):
            if key in data:
                val = data[key]
                if isinstance(val, list):
                    findings_list = val
                    break
                elif isinstance(val, dict):
                    for sub_key in ("alerts", "vulnerabilities", "findings"):
                        if sub_key in val and isinstance(val[sub_key], list):
                            findings_list = val[sub_key]
                            break
                    if findings_list:
                        break
        if not findings_list and isinstance(data, dict):
            findings_list = [data]

    results = []
    for item in findings_list:
        if not isinstance(item, dict):
            continue

        # Flexible severity extraction
        raw_sev = ""
        for k in ("severity", "risk", "level", "priority", "threat",
                   "risk_factor", "risk_level", "riskdesc"):
            if k in item and item[k]:
                raw_sev = str(item[k])
                break

        severity = _normalize_severity(raw_sev)
        if not severity:
            cvss = 0
            for k in ("cvss_score", "cvss", "score", "cvss3_score"):
                if k in item:
                    try:
                        cvss = float(item[k])
                        break
                    except (ValueError, TypeError):
                        pass
            if cvss >= 9.0:
                severity = "Critical"
            elif cvss >= 7.0:
                severity = "High"
            else:
                continue

        title = ""
        for k in ("name", "title", "vulnerability", "alert",
                   "plugin_name", "finding", "issue"):
            if k in item and item[k]:
                title = str(item[k])
                break
        if not title:
            title = f"Finding-{len(results)}"

        desc = ""
        for k in ("description", "desc", "summary", "detail", "details"):
            if k in item and item[k]:
                desc = str(item[k])
                break

        asset = "unknown"
        for k in ("host", "ip", "target", "url", "affected_asset", "address"):
            if k in item and item[k]:
                asset = str(item[k])
                break
        port = item.get("port", "")
        if port:
            asset = f"{asset}:{port}"

        evidence = ""
        for k in ("evidence", "plugin_output", "output", "solution", "proof"):
            if k in item and item[k]:
                evidence = str(item[k])
                break
        if not evidence:
            evidence = desc

        cvss_score = 0.0
        for k in ("cvss_score", "cvss", "cvss3_score", "cvss_base_score", "score"):
            if k in item:
                try:
                    cvss_score = float(item[k])
                    break
                except (ValueError, TypeError):
                    pass

        cves = []
        for k in ("cve", "cve_id", "cves"):
            if k in item:
                cve_val = item[k]
                if isinstance(cve_val, list):
                    cves = [str(c) for c in cve_val]
                elif isinstance(cve_val, str):
                    cves = [c.strip() for c in cve_val.split(",")]
                break
        if not cves:
            cves = _extract_cves(desc + " " + evidence)

        results.append(Finding(
            id=f"json-{len(results)}",
            title=title.strip()[:200],
            severity=severity,
            description=desc.strip()[:500],
            affected_asset=asset.strip(),
            evidence=evidence.strip()[:1000],
            cvss_score=cvss_score,
            cve_ids=cves,
            source_file=source_file,
            source_type="json",
        ))

    return results


def parse_json_file(filepath: str) -> list[Finding]:
    """Parse a JSON scan/report file."""
    with open(filepath, "r", encoding="utf-8") as f:
        data = json.load(f)
    return _parse_json_findings(data, os.path.basename(filepath))


def parse_csv_file(filepath: str) -> list[Finding]:
    """Parse a CSV file, auto-detecting if it's MSF notes or generic."""
    fname = os.path.basename(filepath).lower()

    # Detect MSF exports by filename or header
    if "notes" in fname:
        return _parse_msf_notes_csv(filepath)

    # Try generic CSV
    return _parse_generic_csv(filepath)


# ───────────────────────────────────────────────────────────────
# Orchestration
# ───────────────────────────────────────────────────────────────

def _parse_single_file(fpath: str) -> list[Finding]:
    """Parse a single file based on its extension."""
    ext = Path(fpath).suffix.lower()
    fname = os.path.basename(fpath).lower()

    try:
        if ext == ".xml":
            return parse_xml_file(fpath)
        elif ext == ".json":
            return parse_json_file(fpath)
        elif ext == ".csv":
            return parse_csv_file(fpath)
        elif ext in (".txt", ".log"):
            return _parse_text_evidence(fpath)
    except Exception as e:
        print(f"  [WARNING] Failed to parse {os.path.basename(fpath)}: {e}")

    return []


def parse_zip(zip_path: str) -> list[Finding]:
    """Extract a ZIP file and parse all files within it."""
    if not os.path.isfile(zip_path):
        raise FileNotFoundError(f"ZIP file not found: {zip_path}")

    all_findings: list[Finding] = []
    processed_files: list[str] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(tmpdir)

        for root, _dirs, files in os.walk(tmpdir):
            for fname in files:
                fpath = os.path.join(root, fname)
                ext = Path(fname).suffix.lower()

                if ext in (".xml", ".json", ".csv", ".txt", ".log"):
                    findings = _parse_single_file(fpath)
                    all_findings.extend(findings)
                    if findings:
                        processed_files.append(fname)

    # Deduplicate and sort
    all_findings = _deduplicate_findings(all_findings)
    severity_order = {"Critical": 0, "High": 1}
    all_findings.sort(key=lambda f: (severity_order.get(f.severity, 2), -f.cvss_score))

    print(f"  [INFO] Processed {len(processed_files)} file(s) with findings, "
          f"found {len(all_findings)} High/Critical finding(s)")
    return all_findings


def parse_directory(dir_path: str) -> list[Finding]:
    """Parse all supported files in a directory recursively."""
    all_findings: list[Finding] = []
    processed = 0

    for root, _dirs, files in os.walk(dir_path):
        for fname in files:
            fpath = os.path.join(root, fname)
            findings = _parse_single_file(fpath)
            all_findings.extend(findings)
            if findings:
                processed += 1

    all_findings = _deduplicate_findings(all_findings)
    severity_order = {"Critical": 0, "High": 1}
    all_findings.sort(key=lambda f: (severity_order.get(f.severity, 2), -f.cvss_score))

    print(f"  [INFO] Processed {processed} file(s) with findings, "
          f"found {len(all_findings)} High/Critical finding(s)")
    return all_findings


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Remove duplicate findings based on title + normalized IP.

    Deduplicates across CSV and text evidence sources by normalizing
    the asset to just IP:port (stripping service name suffixes).
    """
    seen = {}
    unique = []
    for f in findings:
        # Normalize asset to IP:port (strip service label like "(http)")
        asset = f.affected_asset
        # Extract just IP and port portion
        asset_norm = re.sub(r"\s*\(.*?\)\s*$", "", asset).strip()
        key = f"{f.title}|{asset_norm}"

        if key not in seen:
            seen[key] = f
            unique.append(f)
        else:
            # Keep the one with more evidence/info
            existing = seen[key]
            if len(f.evidence) > len(existing.evidence):
                idx = unique.index(existing)
                unique[idx] = f
                seen[key] = f
    return unique
