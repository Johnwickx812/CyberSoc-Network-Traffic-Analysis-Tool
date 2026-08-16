"""Correlation-based risk scoring engine. Prevents double-counting by category mapping."""

from __future__ import annotations

import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class RiskAssessment:
    score: float
    classification: str
    factors: list[dict]
    explanation: str
    breakdown: dict

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "classification": self.classification,
            "factors": self.factors,
            "explanation": self.explanation,
            "breakdown": self.breakdown,
        }


class RiskScorer:
    """Score based on independent risk categories, capping each to prevent double-counting."""

    def calculate(
        self,
        malware_findings: dict | None = None,
        dns_analysis: dict | None = None,
        http_analysis: dict | None = None,
        tls_analysis: dict | None = None,
        ftp_analysis: dict | None = None,
        smtp_analysis: dict | None = None,
        threat_intel: dict | None = None,
    ) -> RiskAssessment:
        factors: list[dict] = []

        # Capped Categories
        behavior_points = 0.0
        protocol_points = 0.0
        reputation_points = 0.0
        correlation_points = 0.0

        # 1. Behavior & Category checks
        if malware_findings and malware_findings.get("findings"):
            for finding in malware_findings.get("findings", []):
                cat = str(finding.get("category", "")).lower()
                sev = str(finding.get("severity", "")).upper()
                conf = str(finding.get("confidence", "Low Confidence"))
                title = str(finding.get("title", finding.get("finding", "Threat Finding")))

                if any(k in cat for k in ("beacon", "c2", "cnc", "lateral", "brute", "botnet", "exfil")):
                    p = 30.0 if sev in ("CRITICAL", "HIGH") else 20.0
                    if p > behavior_points:
                        behavior_points = p
                        factors.append({
                            "factor": "behavior_c2",
                            "name": f"Behavior: {title}",
                            "description": f"Command & Control / Beaconing activity detected ({sev})",
                            "detail": f"Behavior: {title}",
                            "evidence": f"Category: {cat}, Severity: {sev}, Confidence: {conf}",
                            "points": p,
                        })
                elif any(k in cat for k in ("dns", "tunnel", "mining", "crypto", "cred", "http", "ftp", "smtp", "phish")):
                    p = 25.0 if sev in ("CRITICAL", "HIGH") else 15.0
                    if p > protocol_points:
                        protocol_points = p
                        factors.append({
                            "factor": "protocol_anomaly",
                            "name": f"Protocol Anomaly: {title}",
                            "description": f"Protocol abuse or plaintext credential exposure ({sev})",
                            "detail": f"Protocol Anomaly: {title}",
                            "evidence": f"Category: {cat}, Severity: {sev}",
                            "points": p,
                        })
                elif any(k in cat for k in ("web", "scan", "attack", "exploit", "persist", "coordinated", "lotl")):
                    p = 20.0 if sev in ("CRITICAL", "HIGH") else 10.0
                    if p > correlation_points:
                        correlation_points = p
                        factors.append({
                            "factor": "correlation_threat",
                            "name": f"Correlation Finding: {title}",
                            "description": f"Reconnaissance or system exploit activity ({sev})",
                            "detail": f"Correlation Finding: {title}",
                            "evidence": f"Category: {cat}, Severity: {sev}",
                            "points": p,
                        })
                else:
                    p = 30.0 if sev == "CRITICAL" else (20.0 if sev == "HIGH" else (10.0 if sev == "MEDIUM" else 5.0))
                    if p > behavior_points:
                        behavior_points = p
                        factors.append({
                            "factor": "finding_severity",
                            "name": f"Finding ({sev}): {title}",
                            "description": f"Security finding detected: {title}",
                            "detail": f"Finding ({sev}): {title}",
                            "evidence": f"Severity: {sev}",
                            "points": p,
                        })

        # 2. Protocol specific checks
        if dns_analysis:
            dga_count = len(dns_analysis.get("potential_dga_domains", []))
            if dga_count >= 1:
                p = 15.0 if dga_count >= 3 else 10.0
                if p > protocol_points:
                    protocol_points = p
                    factors.append({
                        "factor": "protocol_dga",
                        "name": "DGA Domain Anomaly",
                        "description": f"DGA: {dga_count} suspicious domain names queried",
                        "detail": f"DGA: {dga_count} suspicious domains",
                        "evidence": f"Count: {dga_count}",
                        "points": p,
                    })

        if http_analysis and http_analysis.get("credential_transmissions"):
            p = 25.0
            if p > protocol_points:
                protocol_points = p
                factors.append({
                    "factor": "protocol_http_creds",
                    "name": "Plaintext HTTP Credentials",
                    "description": "Credentials exposed in unencrypted HTTP URI parameters",
                    "detail": "Plaintext Credentials exposed in HTTP URI",
                    "evidence": "Unencrypted HTTP Authorization / URI query parameters",
                    "points": p,
                })

        if ftp_analysis and ftp_analysis.get("credential_exposures"):
            p = 25.0
            if p > protocol_points:
                protocol_points = p
                factors.append({
                    "factor": "protocol_ftp_creds",
                    "name": "Plaintext FTP Credentials",
                    "description": "Credentials transmitted in unencrypted FTP session",
                    "detail": "Plaintext Credentials in FTP session",
                    "evidence": "Unencrypted FTP USER / PASS commands",
                    "points": p,
                })

        if smtp_analysis and smtp_analysis.get("phishing_indicators"):
            p = 10.0
            if p > protocol_points:
                protocol_points = p
                factors.append({
                    "factor": "protocol_smtp_phish",
                    "name": "SMTP Phishing Anomaly",
                    "description": "Phishing keywords and suspicious headers observed in SMTP traffic",
                    "detail": "SMTP Phishing keywords observed",
                    "evidence": "SMTP headers & subject line keywords",
                    "points": p,
                })

        # 3. Reputation (Max 25)
        if threat_intel:
            for ioc, result in threat_intel.get("results", {}).items():
                if result.get("malicious"):
                    conf_val = result.get("confidence", 0)
                    p = 25.0 if conf_val >= 0.5 else 15.0
                    if p > reputation_points:
                        reputation_points = p
                        sources = ", ".join(s["source"] for s in result.get("sources", [])) if result.get("sources") else "Threat Intel"
                        factors.append({
                            "factor": "reputation_intel",
                            "name": f"Threat Intel Hit: {ioc}",
                            "description": f"TI hit on {ioc} via {sources}",
                            "detail": f"TI hit on {ioc} via {sources}",
                            "evidence": f"Confidence: {conf_val * 100:.0f}%",
                            "points": p,
                        })

        # Cap individual category metrics to enforce strict envelope boundaries
        behavior_score = min(behavior_points, 30.0)
        protocol_score = min(protocol_points, 25.0)
        reputation_score = min(reputation_points, 25.0)
        correlation_score = min(correlation_points, 20.0)

        total_score = behavior_score + protocol_score + reputation_score + correlation_score

        # Baseline floor enforcement if findings exist but total_score calculated to 0
        if malware_findings and malware_findings.get("findings") and total_score == 0.0:
            total_score = 15.0
            behavior_score = 15.0
            factors.append({
                "factor": "baseline_finding_floor",
                "name": "Baseline Finding Risk Floor",
                "description": "Baseline risk floor assigned for detected security findings",
                "detail": "Baseline risk floor assigned for detected findings",
                "evidence": f"Findings count: {len(malware_findings.get('findings', []))}",
                "points": 15.0,
            })
        classification = self._classify(total_score)

        breakdown = {
            "behavior": behavior_score,
            "protocol": protocol_score,
            "reputation": reputation_score,
            "correlation": correlation_score,
            "total": total_score,
        }

        explanation = self._explain(total_score, classification, factors)
        return RiskAssessment(
            score=total_score,
            classification=classification,
            factors=factors,
            explanation=explanation,
            breakdown=breakdown
        )

    @staticmethod
    def _classify(score: float) -> str:
        if score >= 81:
            return "Critical"
        if score >= 61:
            return "High"
        if score >= 41:
            return "Medium"
        if score >= 21:
            return "Low"
        return "Informational"

    @staticmethod
    def _explain(score: float, classification: str, factors: list[dict]) -> str:
        if not factors:
            return (
                "No significant risk indicators detected. "
                "Insufficient evidence to confirm malicious activity."
            )
        top = sorted(factors, key=lambda f: f["points"], reverse=True)[:3]
        details = "; ".join(f["detail"] for f in top)
        return (
            f"Risk score {score:.0f}/100 ({classification}). "
            f"Primary contributing factors: {details}. "
            f"Calculated using non-double-counting risk engine (Behavior, Protocol, Reputation, Correlation)."
        )
