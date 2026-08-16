"""Executive summary generator — plain language, no unsupported claims."""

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
        duration = network.get("duration_seconds", 0)
        internal = network.get("internal_hosts_count", 0)
        external = network.get("external_hosts_count", 0)
        parts.append(
            f"This capture contains {network.get('total_packets', 0):,} packets "
            f"across {host_count} unique hosts ({internal} internal, {external} external) "
            f"over {duration:.0f} seconds."
        )

    if ftp and ftp.get("credential_exposures"):
        parts.append(
            f"FTP credentials were transmitted in plaintext "
            f"({len(ftp['credential_exposures'])} occurrence(s)). "
            f"This is a confirmed security issue regardless of malware attribution."
        )

    if http and http.get("credential_transmissions"):
        parts.append(
            f"Suspicious credential patterns were observed in {len(http['credential_transmissions'])} "
            f"HTTP request(s)."
        )

    if dns:
        dga = len(dns.get("potential_dga_domains", []))
        if dga:
            parts.append(
                f"{dga} domain(s) show characteristics that may be consistent with "
                f"domain generation algorithms (DGA). Further DNS analysis is recommended."
            )

    if malware:
        assessment = malware.get("assessment", "")
        if assessment:
            parts.append(assessment)
        else:
            high = [f for f in malware.get("findings", [])
                    if f.get("confidence") == "High Confidence"]
            if high:
                parts.append(
                    f"{len(high)} high-confidence behavioral indicator(s) require analyst review. "
                    f"No malware family attribution is made without corroborating evidence."
                )
            elif malware.get("findings"):
                parts.append(
                    f"{len(malware['findings'])} low-to-medium confidence indicator(s) were noted. "
                    f"Insufficient evidence to confirm malicious activity."
                )
            else:
                parts.append("Insufficient evidence to confirm malicious activity.")

    if risk:
        classification = risk.get("classification", "Informational")
        score = risk.get("score", 0)
        if classification in ("High", "Critical"):
            parts.append(
                f"Overall risk: {classification} ({score:.0f}/100). "
                f"Prioritized investigation is recommended."
            )
        elif classification == "Medium":
            parts.append(
                f"Overall risk: Medium ({score:.0f}/100). "
                f"Review flagged indicators when resources permit."
            )
        elif classification == "Low":
            parts.append(f"Overall risk: Low ({score:.0f}/100). Routine monitoring is sufficient.")
        else:
            parts.append(f"Overall risk: Informational ({score:.0f}/100).")

    if not parts:
        return (
            "Analysis complete. Insufficient evidence to confirm malicious activity. "
            "No significant findings detected in this network capture."
        )

    return " ".join(parts)
