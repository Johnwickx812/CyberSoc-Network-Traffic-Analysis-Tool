"""MITRE ATT&CK technique mapping module."""

from __future__ import annotations

from dataclasses import dataclass, field

TECHNIQUE_CATALOG: dict[str, dict[str, str]] = {
    "T1071": {
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
        "tactic": "Command and Control",
    },
    "T1071.001": {
        "technique_id": "T1071.001",
        "technique_name": "Web Protocols",
        "tactic": "Command and Control",
    },
    "T1071.004": {
        "technique_id": "T1071.004",
        "technique_name": "DNS",
        "tactic": "Command and Control",
    },
    "T1571": {
        "technique_id": "T1571",
        "technique_name": "Non-Standard Port",
        "tactic": "Command and Control",
    },
    "T1046": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
    },
    "T1110": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
    },
    "T1021": {
        "technique_id": "T1021",
        "technique_name": "Remote Services",
        "tactic": "Lateral Movement",
    },
    "T1041": {
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
    },
    "T1048": {
        "technique_id": "T1048",
        "technique_name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
    },
    "T1105": {
        "technique_id": "T1105",
        "technique_name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
    },
    "T1552": {
        "technique_id": "T1552",
        "technique_name": "Unsecured Credentials",
        "tactic": "Credential Access",
    },
    "T1078": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Defense Evasion",
    },
    "T1547": {
        "technique_id": "T1547",
        "technique_name": "Boot or Logon Autostart Execution",
        "tactic": "Persistence",
    },
}

CATEGORY_TECHNIQUE_MAP: dict[str, list[str]] = {
    "beaconing": ["T1071"],
    "credential_theft": ["T1552", "T1078"],
    "dns_tunneling": ["T1071.004"],
    "http_tunneling": ["T1071.001"],
    "port_scanning": ["T1046"],
    "data_exfiltration": ["T1041", "T1048"],
    "payload_download": ["T1105"],
    "brute_force": ["T1110"],
    "lateral_movement": ["T1021"],
    "persistence": ["T1547", "T1071"],
    "coordinated_communication": ["T1071"],
}


def technique_detail(technique_id: str) -> dict:
    """Return full technique object; unknown IDs get minimal structure."""
    if technique_id in TECHNIQUE_CATALOG:
        return dict(TECHNIQUE_CATALOG[technique_id])
    return {
        "technique_id": technique_id,
        "technique_name": technique_id,
        "tactic": "Unknown",
    }


def map_techniques_for_finding(finding: dict) -> list[dict]:
    """Map a single finding to MITRE technique objects."""
    techniques: list[dict] = []
    seen: set[str] = set()

    for tid in finding.get("mitre_techniques", []):
        if tid not in seen:
            techniques.append(technique_detail(tid))
            seen.add(tid)

    category = finding.get("category", "")
    for tid in CATEGORY_TECHNIQUE_MAP.get(category, []):
        if tid not in seen:
            techniques.append(technique_detail(tid))
            seen.add(tid)

    return techniques


def enrich_findings_with_mitre(findings: list[dict]) -> list[dict]:
    """Attach mitre_mappings to each finding."""
    enriched = []
    for finding in findings:
        f = dict(finding)
        f["mitre_mappings"] = map_techniques_for_finding(finding)
        enriched.append(f)
    return enriched


def map_mitre_techniques(findings: list[dict]) -> list[dict]:
    """Build aggregated MITRE ATT&CK report from findings."""
    technique_map: dict[str, dict] = {}

    for finding in findings:
        mappings = map_techniques_for_finding(finding)
        for tech in mappings:
            tid = tech["technique_id"]
            if tid not in technique_map:
                technique_map[tid] = {
                    **tech,
                    "findings": [],
                    "confidence_levels": [],
                }
            technique_map[tid]["findings"].append(finding.get("finding", ""))
            technique_map[tid]["confidence_levels"].append(
                finding.get("confidence_label") or finding.get("confidence", "")
            )

    return sorted(technique_map.values(), key=lambda t: t["technique_id"])


def map_supplemental_techniques(
    ftp_analysis: dict | None,
    smtp_analysis: dict | None,
) -> list[dict]:
    """Add MITRE techniques from protocol-specific credential exposure."""
    supplemental: list[dict] = []
    if ftp_analysis and ftp_analysis.get("credential_exposures"):
        supplemental.append({
            **technique_detail("T1078"),
            "findings": ["FTP Plaintext Credential Exposure"],
            "confidence_levels": ["High"],
            "source": "ftp_analysis",
        })
        supplemental.append({
            **technique_detail("T1552"),
            "findings": ["FTP Plaintext Credential Exposure"],
            "confidence_levels": ["High"],
            "source": "ftp_analysis",
        })
    if smtp_analysis and smtp_analysis.get("credential_harvesting"):
        supplemental.append({
            **technique_detail("T1078"),
            "findings": ["SMTP Credential Harvesting Indicators"],
            "confidence_levels": ["Medium"],
            "source": "smtp_analysis",
        })
    return supplemental


def build_mitre_report(
    findings: list[dict],
    ftp_analysis: dict | None = None,
    smtp_analysis: dict | None = None,
) -> list[dict]:
    """Full MITRE report including supplemental protocol findings."""
    report = map_mitre_techniques(findings)
    existing_ids = {t["technique_id"] for t in report}
    for sup in map_supplemental_techniques(ftp_analysis, smtp_analysis):
        tid = sup["technique_id"]
        if tid in existing_ids:
            for entry in report:
                if entry["technique_id"] == tid:
                    entry["findings"].extend(sup["findings"])
        else:
            report.append(sup)
            existing_ids.add(tid)
    return sorted(report, key=lambda t: t["technique_id"])
