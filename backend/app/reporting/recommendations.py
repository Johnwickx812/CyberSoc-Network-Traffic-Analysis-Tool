"""Analyst recommendations based on findings."""

from __future__ import annotations


def generate_recommendations(
    malware: dict | None,
    risk: dict | None,
    threat_intel: dict | None,
    ftp: dict | None,
    http: dict | None,
) -> list[dict]:
    recs: list[dict] = []
    priority = 1

    if threat_intel and threat_intel.get("malicious_count", 0) > 0:
        recs.append({
            "priority": priority,
            "action": "Validate threat intelligence hits",
            "detail": (
                f"{threat_intel['malicious_count']} IOC(s) returned suspicious reputation from "
                f"{', '.join(threat_intel.get('providers_configured', []))}. "
                "Cross-reference with internal asset inventory before blocking."
            ),
        })
        priority += 1

    if malware:
        high = [f for f in malware.get("findings", []) if f.get("confidence") == "High Confidence"]
        for f in high[:3]:
            recs.append({
                "priority": priority,
                "action": f"Investigate: {f.get('finding', 'Unknown')}",
                "detail": f.get("analyst_explanation", ""),
            })
            priority += 1

    if ftp and ftp.get("credential_exposures"):
        recs.append({
            "priority": priority,
            "action": "Rotate exposed FTP credentials",
            "detail": (
                f"{len(ftp['credential_exposures'])} plaintext FTP credential(s) observed. "
                "Force password reset and migrate to SFTP/FTPS."
            ),
        })
        priority += 1

    if http and http.get("credential_transmissions"):
        recs.append({
            "priority": priority,
            "action": "Review HTTP credential exposure",
            "detail": "Credentials detected in HTTP URL parameters. Audit affected applications.",
        })
        priority += 1

    if risk and risk.get("classification") in ("High", "Critical"):
        recs.append({
            "priority": priority,
            "action": "Escalate for incident response review",
            "detail": risk.get("explanation", ""),
        })
        priority += 1

    if not recs:
        recs.append({
            "priority": 1,
            "action": "No immediate action required",
            "detail": (
                "Insufficient evidence to confirm malicious activity. "
                "Retain the PCAP for reference and continue routine monitoring."
            ),
        })

    return recs
