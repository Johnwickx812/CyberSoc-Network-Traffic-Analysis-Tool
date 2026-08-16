"""Dedicated correlation engine to group findings into security incidents."""

from __future__ import annotations

import logging
import uuid

logger = logging.getLogger(__name__)


class CorrelationEngine:
    """Consolidates host findings into high-level correlated Incident records."""

    def correlate(
        self,
        investigation_id: str,
        findings: list[dict],
        ioc_dict: dict,
        timeline: list[dict],
    ) -> list[dict]:
        incidents: list[dict] = []
        host_findings: dict[str, list[dict]] = {}

        # Group findings by source host (IP)
        for f in findings:
            src = f.get("source_ip") or "External/Unknown Source"
            host_findings.setdefault(src, []).append(f)

        for host, f_list in host_findings.items():
            categories = {f.get("category", "") for f in f_list}
            finding_ids = [f.get("id") or str(uuid.uuid4()) for f in f_list]
            related_iocs = list({ioc for f in f_list for ioc in f.get("ioc_references", [])})

            first_seen = min(f.get("first_seen", "") or f.get("timestamp", "") or "0" for f in f_list)
            last_seen = max(f.get("last_seen", "") or f.get("timestamp", "") or "0" for f in f_list)

            # Rule-based Incident Aggregation
            if "beaconing" in categories and ("dns_tunneling" in categories or "http_tunneling" in categories):
                incidents.append(self._create_incident(
                    investigation_id=investigation_id,
                    title=f"Host Compromise — Command & Control (C2) Activity on {host}",
                    severity="CRITICAL",
                    risk_score=95.0,
                    confidence="High",
                    status="OPEN",
                    first_seen=first_seen,
                    last_seen=last_seen,
                    affected_hosts=[host],
                    source_ips=[host],
                    destination_ips=list({f.get("destination_ip") for f in f_list if f.get("destination_ip")}),
                    findings=finding_ids,
                    iocs=related_iocs,
                    mitre_techniques=["T1071", "T1571", "T1041"],
                    summary=(
                        f"Host {host} exhibited correlated signs of C2 beaconing and data tunneling anomalies. "
                        f"This pattern represents an active communication channel to external infrastructure."
                    ),
                    recommendations=(
                        f"1. Isolate host {host} from the network immediately.\n"
                        f"2. Inspect active process tree and network sockets for unauthorized services.\n"
                        f"3. Block target destination IPs in external firewalls."
                    )
                ))

            elif "port_scanning" in categories and "lateral_movement" in categories:
                incidents.append(self._create_incident(
                    investigation_id=investigation_id,
                    title=f"Host Reconnaissance — Scan & Lateral Movement Activity on {host}",
                    severity="HIGH",
                    risk_score=85.0,
                    confidence="High",
                    status="OPEN",
                    first_seen=first_seen,
                    last_seen=last_seen,
                    affected_hosts=[host],
                    source_ips=[host],
                    destination_ips=list({f.get("destination_ip") for f in f_list if f.get("destination_ip")}),
                    findings=finding_ids,
                    iocs=related_iocs,
                    mitre_techniques=["T1046", "T1021"],
                    summary=(
                        f"Host {host} performed network reconnaissance followed by multiple administrative connection attempts "
                        f"to internal systems. This is indicative of lateral movement staging."
                    ),
                    recommendations=(
                        f"1. Review credentials used by {host} on administrative ports.\n"
                        f"2. Inspect endpoint logs for Nmap, Nessus, or scripting tool executions."
                    )
                ))

            elif "crypto_mining" in categories or "lotl_activity" in categories:
                incidents.append(self._create_incident(
                    investigation_id=investigation_id,
                    title=f"Resource Hijacking — Cryptomining & OS Living-off-the-Land on {host}",
                    severity="MEDIUM",
                    risk_score=65.0,
                    confidence="High",
                    status="OPEN",
                    first_seen=first_seen,
                    last_seen=last_seen,
                    affected_hosts=[host],
                    source_ips=[host],
                    destination_ips=list({f.get("destination_ip") for f in f_list if f.get("destination_ip")}),
                    findings=finding_ids,
                    iocs=related_iocs,
                    mitre_techniques=["T1496", "T1059"],
                    summary=(
                        f"Host {host} triggered native operating system binaries (PowerShell/Certutil) "
                        f"alongside JSON-RPC Stratum protocol mining indicators."
                    ),
                    recommendations=(
                        f"1. Terminate mining processes on host {host}.\n"
                        f"2. Review PowerShell execution scripts and user session contexts."
                    )
                ))

            else:
                # General fallback incident grouping per host
                severities = [f.get("severity", "MEDIUM") for f in f_list]
                highest_severity = "CRITICAL" if "CRITICAL" in severities else ("HIGH" if "HIGH" in severities else "MEDIUM")
                max_risk = max([f.get("confidence_score") or 50 for f in f_list])
                
                incidents.append(self._create_incident(
                    investigation_id=investigation_id,
                    title=f"Suspicious Activity Detected on {host}",
                    severity=highest_severity,
                    risk_score=float(max_risk),
                    confidence="Medium",
                    status="OPEN",
                    first_seen=first_seen,
                    last_seen=last_seen,
                    affected_hosts=[host],
                    source_ips=[host],
                    destination_ips=list({f.get("destination_ip") for f in f_list if f.get("destination_ip")}),
                    findings=finding_ids,
                    iocs=related_iocs,
                    mitre_techniques=list({tech for f in f_list for tech in f.get("mitre_techniques", [])}),
                    summary=f"Host {host} triggered multiple independent findings: " + ", ".join({str(f.get("title") or f.get("finding") or f.get("category") or "Threat Finding") for f in f_list}),
                    recommendations="Review host findings, search corresponding traffic logs, and cross-reference with system logs."
                ))

        return incidents

    @staticmethod
    def _create_incident(
        investigation_id: str,
        title: str,
        severity: str,
        risk_score: float,
        confidence: str,
        status: str,
        first_seen: str,
        last_seen: str,
        affected_hosts: list[str],
        source_ips: list[str],
        destination_ips: list[str],
        findings: list[str],
        iocs: list[str],
        mitre_techniques: list[str],
        summary: str,
        recommendations: str,
    ) -> dict:
        return {
            "id": str(uuid.uuid4()),
            "investigation_id": investigation_id,
            "title": title,
            "severity": severity,
            "risk_score": risk_score,
            "confidence": confidence,
            "status": status,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "affected_hosts": affected_hosts,
            "source_ips": source_ips,
            "destination_ips": destination_ips,
            "findings": findings,
            "iocs": iocs,
            "mitre_techniques": mitre_techniques,
            "summary": summary,
            "recommendations": recommendations,
        }
