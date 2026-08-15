"""Executive summary generator."""

from __future__ import annotations


def generate_executive_summary(
    network: dict | None,
    dns: dict | None,
    http: dict | None,
    ftp: dict | None,
    malware: dict | None,
    risk: dict | None,
) -> str:
    parts: list[str] = []

    if network:
        host_count = network.get("unique_hosts_count", 0)
        ext_contacts = len(network.get("top_destinations", []))
        duration = network.get("duration_seconds", 0)
        parts.append(
            f"This network capture contains {network.get('total_packets', 0):,} packets "
            f"across {host_count} unique hosts over {duration:.0f} seconds."
        )
        if ext_contacts:
            internal_hosts = [h for h in network.get("unique_hosts", []) if h.startswith("10.") or h.startswith("192.168.")]
            if internal_hosts:
                parts.append(
                    f"The host {internal_hosts[0]} contacted {ext_contacts} external destination(s)."
                )

    suspicious_count = 0
    if http:
        suspicious_count += len(http.get("suspicious_urls", []))
        if http.get("payload_downloads"):
            parts.append(
                f"Multiple suspicious HTTP requests were observed, including "
                f"{len(http['payload_downloads'])} potential payload download(s)."
            )

    if ftp and ftp.get("credential_exposures"):
        parts.append(
            f"FTP credentials were transmitted in plaintext ({len(ftp['credential_exposures'])} occurrence(s))."
        )

    if dns:
        dga = len(dns.get("potential_dga_domains", []))
        if dga:
            parts.append(f"{dga} domain(s) exhibit characteristics consistent with domain generation algorithms (DGA).")

    if malware:
        findings = malware.get("findings", [])
        high_conf = [f for f in findings if f.get("confidence") in ("High", "Critical")]
        if high_conf:
            parts.append(
                f"{len(high_conf)} high-confidence behavioral indicator(s) suggest potentially malicious activity."
            )
        elif findings:
            parts.append(
                f"{len(findings)} behavioral indicator(s) were identified requiring further investigation."
            )

    if risk:
        classification = risk.get("classification", "Informational")
        score = risk.get("score", 0)
        if classification in ("High", "Critical"):
            parts.append(f"Overall risk assessment: {classification} ({score:.0f}/100). Immediate investigation is recommended.")
        elif classification == "Medium":
            parts.append(f"Overall risk assessment: Medium ({score:.0f}/100). Review of flagged indicators is recommended.")
        else:
            parts.append(f"Overall risk assessment: {classification} ({score:.0f}/100). No immediate action required.")

    if not parts:
        return "Analysis complete. No significant findings detected in this network capture."

    return " ".join(parts)
