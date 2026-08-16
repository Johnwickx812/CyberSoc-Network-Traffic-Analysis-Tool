"""Deterministic attack narrative generator — no LLMs."""

from __future__ import annotations


def generate_narrative(
    timeline: list[dict] | None,
    iocs: dict | None,
    findings: list[dict],
    threat_intel: dict | None,
    dns_analysis: dict | None,
    http_analysis: dict | None,
    ftp_analysis: dict | None,
) -> dict:
    steps: list[str] = []
    step_num = 0

    # DNS resolution events
    if dns_analysis and dns_analysis.get("queries"):
        top_domains = dns_analysis.get("top_queried_domains", [])
        if top_domains:
            step_num += 1
            domain = top_domains[0]["domain"]
            src = _first_internal_host(dns_analysis.get("queries", []))
            host_label = f"Internal host {src}" if src else "A host"
            steps.append(
                f"{step_num}. {host_label} resolved domain {domain}."
            )

    # HTTP communication
    if http_analysis and http_analysis.get("total_requests", 0) > 0:
        hosts = http_analysis.get("hosts", [])
        if hosts:
            step_num += 1
            dst = hosts[0]
            steps.append(
                f"{step_num}. The host established HTTP communication with {dst}."
            )

    # FTP credentials
    if ftp_analysis and ftp_analysis.get("credential_exposures"):
        step_num += 1
        user = ftp_analysis["credential_exposures"][0].get("user", "unknown")
        steps.append(
            f"{step_num}. FTP credentials were transmitted in plaintext (user: {user})."
        )

    # Payload downloads
    payload_findings = [f for f in findings if f.get("category") == "payload_download"]
    if payload_findings or (http_analysis and http_analysis.get("payload_downloads")):
        step_num += 1
        steps.append(f"{step_num}. A potential payload download was observed.")

    # Beaconing
    beacon_findings = [f for f in findings if f.get("category") == "beaconing"]
    if beacon_findings:
        step_num += 1
        bf = beacon_findings[0]
        evidence = bf.get("evidence", [""])[0] if bf.get("evidence") else ""
        steps.append(
            f"{step_num}. Repeated outbound communications indicate potential beaconing behavior"
            + (f" ({evidence})." if evidence else ".")
        )

    # Port scanning
    scan_findings = [f for f in findings if f.get("category") == "port_scanning"]
    if scan_findings:
        step_num += 1
        steps.append(
            f"{step_num}. Network reconnaissance patterns consistent with potential port scanning were observed."
        )

    # Lateral movement
    lateral = [f for f in findings if f.get("category") == "lateral_movement"]
    if lateral:
        step_num += 1
        steps.append(
            f"{step_num}. Internal host-to-host connections on administrative ports suggest potential lateral movement."
        )

    # Brute force
    brute = [f for f in findings if f.get("category") == "brute_force"]
    if brute:
        step_num += 1
        steps.append(
            f"{step_num}. High-volume connections to authentication services may indicate brute-force activity."
        )

    # Data exfiltration
    exfil = [f for f in findings if f.get("category") == "data_exfiltration"]
    if exfil:
        step_num += 1
        steps.append(
            f"{step_num}. Large outbound data volumes to external destinations were observed."
        )

    # Threat intelligence
    ti = threat_intel or {}
    if ti.get("malicious_count", 0) > 0:
        step_num += 1
        providers = ", ".join(ti.get("providers_configured", []))
        steps.append(
            f"{step_num}. Threat intelligence sources ({providers}) flagged "
            f"{ti['malicious_count']} indicator(s) as suspicious."
        )

    # Timeline supplement — add up to 3 notable events not already covered
    if timeline:
        notable = [
            e for e in timeline
            if e.get("severity") in ("High", "Critical", "Medium")
            or "Suspicious" in e.get("event", "")
            or "Credential" in e.get("event", "")
        ]
        for event in notable[:3]:
            if step_num >= 8:
                break
            event_text = event.get("event", "")
            if not any(event_text[:30] in s for s in steps):
                step_num += 1
                time_str = event.get("time_str", "")
                steps.append(f"{step_num}. At {time_str}, {event_text}.")

    technical_narrative = "\n\n".join(steps) if steps else ""
    executive_narrative = _build_executive_narrative(steps, findings, ti)
    analyst_assessment = _build_assessment(findings, ti)

    return {
        "steps": steps,
        "executive_narrative": executive_narrative,
        "technical_narrative": technical_narrative,
        "analyst_assessment": analyst_assessment,
        "conclusion": analyst_assessment,
    }


def _build_executive_narrative(
    steps: list[str],
    findings: list[dict],
    threat_intel: dict | None,
) -> str:
    if not steps and not findings:
        return "Insufficient evidence to confirm malicious activity."

    parts = ["The following activity was observed in this network capture:"]
    for step in steps[:5]:
        parts.append(step)

    high = [f for f in findings if f.get("confidence_label") == "High"
            or f.get("confidence") == "High Confidence"]
    if high:
        parts.append(
            f"\n{len(high)} finding(s) reached high confidence based on correlated evidence."
        )
    elif findings:
        parts.append(
            f"\n{len(findings)} behavioral indicator(s) were identified at varying confidence levels."
        )

    if threat_intel and threat_intel.get("malicious_count", 0) > 0:
        parts.append(
            "Threat intelligence corroborated suspicious indicators in this capture."
        )

    return " ".join(parts)


def _build_assessment(findings: list[dict], threat_intel: dict | None) -> str:
    if not findings:
        return "Insufficient evidence to confirm malicious activity."

    high_conf = [f for f in findings if f.get("confidence_label") == "High"]
    ti_hits = (threat_intel or {}).get("malicious_count", 0) > 0
    categories = {f.get("category") for f in findings}

    if high_conf and ti_hits and "beaconing" in categories:
        return (
            "The activity is consistent with possible command-and-control communications. "
            "Correlated beaconing behavior and threat intelligence hits support further investigation. "
            "No malware family attribution is made."
        )
    if high_conf and "credential_theft" in categories:
        return (
            "Credential exposure was confirmed in network traffic. "
            "Immediate credential rotation is recommended regardless of malware attribution."
        )
    if high_conf:
        return (
            "Multiple high-confidence indicators suggest suspicious activity requiring analyst review. "
            "Insufficient evidence to confirm a specific threat or malware family."
        )
    if findings:
        return (
            "Some behavioral indicators were observed but evidence is insufficient to confirm "
            "malicious activity. Continued monitoring and correlation with endpoint data is recommended."
        )
    return "Insufficient evidence to confirm malicious activity."


def _first_internal_host(queries: list[dict]) -> str | None:
    for q in queries:
        src = q.get("src")
        if src and _is_private(src):
            return src
    return None


def _is_private(ip: str | None) -> bool:
    if not ip or not isinstance(ip, str):
        return False
    parts = (ip or "").split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or a == 127
