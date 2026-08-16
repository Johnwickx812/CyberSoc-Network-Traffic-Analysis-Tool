"""Web Attack Detector — Normalizes input URIs and runs signature checks for SQLi, XSS, Command Injection, LFI/RFI, and Webshells."""

from __future__ import annotations

import logging
import re
import urllib.parse

from app.analyzers.findings import AnalystFinding, flow_label

logger = logging.getLogger(__name__)

# Patterns for Web Attacks (checked against normalized strings)
SQLI_PATTERNS = [
    re.compile(r"(\bselect\b.*\bfrom\b|\bunion\b.*\bselect\b|'\s*or\s*'\d+'='|\bdrop\b\s+\btable\b|\bsleep\s*\(|\bbenchmark\s*\(|'\s*or\s*1\s*=\s*1|\binformation_schema\b)"),
]

XSS_PATTERNS = [
    re.compile(r"(<script[^>]*>|javascript:|onerror\s*=|onload\s*=|eval\s*\(|alert\s*\(|<img[^>]+src[^\>]+onerror)"),
]

CMD_INJECTION_PATTERNS = [
    re.compile(r"(;\s*cat\s+/etc/passwd|\|\s*cat\s+/etc/passwd|`.*`|\$\(.*\)|powershell\s+-enc|cmd\.exe\s+/c|\bbash\s+-i\b|nc\s+-e\s+/bin/bash)"),
]

LFI_PATTERNS = [
    re.compile(r"(\.\./\.\./|\.\.\\\.\.\\|/etc/passwd|c:\\boot\.ini|file://|php://filter|expect://)"),
]

WEBSHELL_PATTERNS = [
    re.compile(r"(\b(c99|r57|b374k|wso|fx29|shell)\.php\b|cmd=(id|whoami|ipconfig|ls|cat)|pass=.*exec\(|\bpassthru\b|\bsystem\b\()"),
]


def normalize_http_value(val: str) -> str:
    """Normalize input URI or parameter: URL decode, lowercase, and sanitize path."""
    try:
        decoded = urllib.parse.unquote(val)
    except Exception:
        decoded = val
    normalized = decoded.lower()
    # Replace backslashes with forward slashes for path normalization, collapse duplicates
    normalized = normalized.replace("\\", "/")
    normalized = re.sub(r"/{2,}", "/", normalized)
    return normalized


class WebAttackDetector:
    """Analyzes HTTP requests and payloads with input normalization for obfuscation variants."""

    def detect(self, http_analysis: dict, packets: list) -> list[AnalystFinding]:
        findings: list[AnalystFinding] = []
        requests = http_analysis.get("all_requests", []) or []

        # Map response codes by matching transaction timestamp/host/uri if possible
        response_codes = {}
        for pkt in packets:
            http = pkt.layers.get("http")
            if http:
                uri = http.get("request_uri") or http.get("http_request_uri") or ""
                resp_code = http.get("response_code") or http.get("http_response_code")
                if uri and resp_code:
                    response_codes[uri] = str(resp_code)

        for req in requests:
            uri_raw = req.get("uri", "")
            method = req.get("method", "")
            user_agent = req.get("user_agent", "")
            src = req.get("src", "unknown")
            dst = req.get("dst", "unknown")
            host = req.get("host", "")

            if not uri_raw:
                continue

            # Normalize input URI
            uri_norm = normalize_http_value(uri_raw)

            # Check status code
            status_code = response_codes.get(uri_raw)
            status_desc = f"Response code: {status_code}" if status_code else "Response code not observed in capture"
            is_blocked = status_code in ("403", "404", "401")
            
            # Reduce confidence if blocked/failed
            base_confidence = "Low Confidence" if is_blocked else "High Confidence"
            exploit_status = "Blocked/Mitigated" if is_blocked else "Potential Exploitation Attempt (Status Unknown)"
            confidence_val = 30 if is_blocked else 85
            if status_code == "200":
                exploit_status = "Likely Successful/Completed Attempt (Status 200 OK)"
                confidence_val = 95

            # 1. SQL Injection
            for pat in SQLI_PATTERNS:
                if pat.search(uri_norm):
                    findings.append(AnalystFinding(
                        finding="SQL Injection Attempt Detected",
                        category="web_attack",
                        evidence=[
                            f"HTTP {method} request URI matched SQLi pattern after normalization",
                            f"Original URI: {uri_raw[:120]}",
                            f"Normalized URI: {uri_norm[:120]}",
                            status_desc,
                        ],
                        flows_involved=[flow_label(src, dst, 80)],
                        ioc_references=[src],
                        confidence=base_confidence,
                        analyst_explanation=(
                            f"Host {src} issued an HTTP request containing SQL syntax structure to {dst}. "
                            f"Status check: {exploit_status}. Verify backend application database logs for anomalies."
                        ),
                        mitre_techniques=["T1190"],
                        correlated_indicators=["sqli_pattern_match"],
                        rule_id="HTTP_SQLI_V2",
                        rule_version="2.0",
                        detection_type="HEURISTIC",
                        confidence_score=confidence_val,
                        limitations="Heuristic signature matching cannot verify backend evaluation success without server side verification."
                    ))
                    break

            # 2. Cross-Site Scripting (XSS)
            for pat in XSS_PATTERNS:
                if pat.search(uri_norm):
                    findings.append(AnalystFinding(
                        finding="Cross-Site Scripting (XSS) Attempt Detected",
                        category="web_attack",
                        evidence=[
                            f"HTTP {method} request URI matched XSS pattern after normalization",
                            f"Original URI: {uri_raw[:120]}",
                            f"Normalized URI: {uri_norm[:120]}",
                            status_desc,
                        ],
                        flows_involved=[flow_label(src, dst, 80)],
                        ioc_references=[src],
                        confidence=base_confidence,
                        analyst_explanation=(
                            f"Host {src} sent client-side script tags or active event handlers to {dst}. "
                            f"Status check: {exploit_status}. Verify input sanitization limits before escalation."
                        ),
                        mitre_techniques=["T1189"],
                        correlated_indicators=["xss_pattern_match"],
                        rule_id="HTTP_XSS_V2",
                        rule_version="2.0",
                        detection_type="HEURISTIC",
                        confidence_score=confidence_val,
                        limitations="Browser side security controls (CSP, sanitizers) may render script execution inactive."
                    ))
                    break

            # 3. Command Injection
            for pat in CMD_INJECTION_PATTERNS:
                if pat.search(uri_norm):
                    findings.append(AnalystFinding(
                        finding="OS Command Injection Attempt Detected",
                        category="web_attack",
                        evidence=[
                            f"HTTP {method} request URI matched Command Injection pattern after normalization",
                            f"Original URI: {uri_raw[:120]}",
                            f"Normalized URI: {uri_norm[:120]}",
                            status_desc,
                        ],
                        flows_involved=[flow_label(src, dst, 80)],
                        ioc_references=[src],
                        confidence=base_confidence,
                        analyst_explanation=(
                            f"Host {src} sent request containing command concatenation characters or system binaries targeting {dst}. "
                            f"Status check: {exploit_status}. Review system process execution logs for confirmation."
                        ),
                        mitre_techniques=["T1059"],
                        correlated_indicators=["command_injection_pattern"],
                        rule_id="HTTP_CMD_INJ_V2",
                        rule_version="2.0",
                        detection_type="HEURISTIC",
                        confidence_score=confidence_val,
                        limitations="Payload presence does not verify OS execution confirmation or privilege validation."
                    ))
                    break

            # 4. Path Traversal / LFI
            for pat in LFI_PATTERNS:
                if pat.search(uri_norm):
                    findings.append(AnalystFinding(
                        finding="Path Traversal / LFI Attempt Detected",
                        category="web_attack",
                        evidence=[
                            f"HTTP {method} request URI matched LFI pattern after normalization",
                            f"Original URI: {uri_raw[:120]}",
                            f"Normalized URI: {uri_norm[:120]}",
                            status_desc,
                        ],
                        flows_involved=[flow_label(src, dst, 80)],
                        ioc_references=[src],
                        confidence=base_confidence,
                        analyst_explanation=(
                            f"Host {src} attempted path traversal escape characters targeting {dst}. "
                            f"Status check: {exploit_status}. Verify server filesystem access logs."
                        ),
                        mitre_techniques=["T1083", "T1005"],
                        correlated_indicators=["path_traversal_pattern"],
                        rule_id="HTTP_LFI_V2",
                        rule_version="2.0",
                        detection_type="HEURISTIC",
                        confidence_score=confidence_val,
                        limitations="Filesystem access permissions restrict resource reading even if traversal succeeds."
                    ))
                    break

            # 5. Webshell Interaction
            for pat in WEBSHELL_PATTERNS:
                if pat.search(uri_norm):
                    findings.append(AnalystFinding(
                        finding="Potential Webshell Interaction Detected",
                        category="web_attack",
                        evidence=[
                            f"HTTP request URI matched Webshell signature after normalization",
                            f"Original URI: {uri_raw[:120]}",
                            f"Normalized URI: {uri_norm[:120]}",
                            status_desc,
                        ],
                        flows_involved=[flow_label(src, dst, 80)],
                        ioc_references=[src, dst],
                        confidence=base_confidence,
                        analyst_explanation=(
                            f"Client {src} communicated with potential webshell script endpoint on {dst}. "
                            f"Status check: {exploit_status}. Perform emergency host forensics."
                        ),
                        mitre_techniques=["T1505.003"],
                        correlated_indicators=["webshell_pattern_match"],
                        rule_id="WEBSHELL_CONN_V2",
                        rule_version="2.0",
                        detection_type="HEURISTIC",
                        confidence_score=confidence_val,
                        limitations="Traffic checks cannot verify code existence on target server without active system query."
                    ))
                    break

            # Web Scan Tool User Agents
            scanner_uas = ["nikto", "sqlmap", "gobuster", "dirbuster", "acunetix", "nmap", "zgrab"]
            if any(s in user_agent.lower() for s in scanner_uas):
                findings.append(AnalystFinding(
                    finding="Web Vulnerability Scanner Activity",
                    category="reconnaissance",
                    evidence=[
                        f"HTTP User-Agent matched scanner signature: {user_agent}",
                        f"Target host: {host or dst}",
                    ],
                    flows_involved=[flow_label(src, dst, 80)],
                    ioc_references=[src],
                    confidence="High Confidence",
                    analyst_explanation=(
                        f"Source {src} generated scanner traffic matching automated vulnerability scanning user agents. "
                        f"Confirm authorization of scan source before blocking."
                    ),
                    mitre_techniques=["T1595.002"],
                    correlated_indicators=["scanner_user_agent"],
                    rule_id="WEB_SCAN_UA_V1",
                    rule_version="1.0",
                    detection_type="SIGNATURE",
                    confidence_score=80,
                    limitations="User-Agent headers can be customized or spoofed to mimic scanner applications."
                ))

        return findings
