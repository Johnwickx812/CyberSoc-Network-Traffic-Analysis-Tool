"""Risk scoring engine."""

from __future__ import annotations

import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)

RISK_WEIGHTS = {
    "malicious_vt_hit": 40,
    "known_malware_domain": 30,
    "beaconing": 20,
    "credential_exposure": 15,
    "suspicious_download": 20,
    "self_signed_cert": 10,
    "expired_cert": 5,
    "dga_domain": 25,
    "phishing": 20,
    "port_scan": 15,
    "data_exfiltration": 25,
    "webshell": 35,
    "suspicious_attachment": 20,
}


@dataclass
class RiskAssessment:
    score: float
    classification: str
    factors: list[dict]
    explanation: str

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "classification": self.classification,
            "factors": self.factors,
            "explanation": self.explanation,
        }


class RiskScorer:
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
        score = 0.0
        factors: list[dict] = []

        if threat_intel:
            for ioc, result in threat_intel.get("results", {}).items():
                if result.get("malicious"):
                    points = RISK_WEIGHTS["malicious_vt_hit"]
                    score += points
                    factors.append({"factor": "malicious_vt_hit", "points": points, "detail": ioc})

        if dns_analysis:
            dga_count = len(dns_analysis.get("potential_dga_domains", []))
            if dga_count:
                points = min(RISK_WEIGHTS["dga_domain"] * min(dga_count, 3), 50)
                score += points
                factors.append({"factor": "dga_domain", "points": points, "detail": f"{dga_count} DGA candidates"})

            malware_domains = len(dns_analysis.get("potential_malware_domains", []))
            if malware_domains:
                points = min(RISK_WEIGHTS["known_malware_domain"], 30)
                score += points
                factors.append({"factor": "known_malware_domain", "points": points, "detail": f"{malware_domains} suspicious domains"})

        if http_analysis:
            if http_analysis.get("payload_downloads"):
                points = RISK_WEIGHTS["suspicious_download"]
                score += points
                factors.append({"factor": "suspicious_download", "points": points,
                                  "detail": f"{len(http_analysis['payload_downloads'])} payload downloads"})
            if http_analysis.get("webshell_indicators"):
                points = RISK_WEIGHTS["webshell"]
                score += points
                factors.append({"factor": "webshell", "points": points,
                                  "detail": f"{len(http_analysis['webshell_indicators'])} webshell indicators"})
            if http_analysis.get("credential_transmissions"):
                points = RISK_WEIGHTS["credential_exposure"]
                score += points
                factors.append({"factor": "credential_exposure", "points": points,
                                  "detail": "HTTP credential patterns detected"})

        if tls_analysis:
            if tls_analysis.get("self_signed_certificates"):
                points = RISK_WEIGHTS["self_signed_cert"]
                score += points
                factors.append({"factor": "self_signed_cert", "points": points, "detail": "Self-signed certificates"})
            if tls_analysis.get("expired_certificates"):
                points = RISK_WEIGHTS["expired_cert"]
                score += points
                factors.append({"factor": "expired_cert", "points": points, "detail": "Expired certificates"})

        if ftp_analysis and ftp_analysis.get("credential_exposures"):
            points = RISK_WEIGHTS["credential_exposure"]
            score += points
            factors.append({"factor": "credential_exposure", "points": points,
                              "detail": f"{len(ftp_analysis['credential_exposures'])} FTP credential exposures"})

        if smtp_analysis:
            if smtp_analysis.get("phishing_indicators"):
                points = RISK_WEIGHTS["phishing"]
                score += points
                factors.append({"factor": "phishing", "points": points, "detail": "Phishing indicators in email"})
            if smtp_analysis.get("suspicious_attachments"):
                points = RISK_WEIGHTS["suspicious_attachment"]
                score += points
                factors.append({"factor": "suspicious_attachment", "points": points, "detail": "Suspicious email attachments"})

        if malware_findings:
            for finding in malware_findings.get("findings", []):
                cat = finding.get("category", "")
                conf = finding.get("confidence", "Low")
                if cat == "beaconing" and conf in ("Medium", "High", "Critical"):
                    points = RISK_WEIGHTS["beaconing"]
                    score += points
                    factors.append({"factor": "beaconing", "points": points, "detail": finding.get("description", "")})
                elif cat == "potential_port_scanning":
                    points = RISK_WEIGHTS["port_scan"]
                    score += points
                    factors.append({"factor": "port_scan", "points": points, "detail": finding.get("description", "")})
                elif cat == "potential_data_exfiltration":
                    points = RISK_WEIGHTS["data_exfiltration"]
                    score += points
                    factors.append({"factor": "data_exfiltration", "points": points, "detail": finding.get("description", "")})

        score = min(score, 100)
        classification = self._classify(score)
        explanation = self._explain(score, classification, factors)

        return RiskAssessment(score=score, classification=classification, factors=factors, explanation=explanation)

    @staticmethod
    def _classify(score: float) -> str:
        if score >= 80:
            return "Critical"
        if score >= 60:
            return "High"
        if score >= 40:
            return "Medium"
        if score >= 20:
            return "Low"
        return "Informational"

    @staticmethod
    def _explain(score: float, classification: str, factors: list[dict]) -> str:
        if not factors:
            return "No significant risk indicators detected in this capture."
        top = sorted(factors, key=lambda f: f["points"], reverse=True)[:3]
        details = "; ".join(f["detail"] for f in top)
        return f"Risk score {score:.0f}/100 ({classification}). Primary factors: {details}."
