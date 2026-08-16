"""Structured, evidence-based finding schema for SOC analysts."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

ConfidenceLevel = Literal[
    "Low Confidence",
    "Medium Confidence",
    "High Confidence",
]


@dataclass
class AnalystFinding:
    """Every detection must be traceable to packet evidence with 3-tier explanations."""

    finding: str
    evidence: list[str]
    flows_involved: list[str]
    ioc_references: list[str]
    confidence: ConfidenceLevel
    analyst_explanation: str
    category: str = ""
    severity: str = "MEDIUM"
    plain_summary: str = ""
    technical_details: str = ""
    recommended_action: str = "Investigate host activity and correlate with endpoint logs."
    alternative_explanations: list[str] = field(default_factory=list)
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    mitre_technique_id: str | None = None
    mitre_techniques: list[str] = field(default_factory=list)
    correlated_indicators: list[str] = field(default_factory=list)
    rule_id: str | None = None
    rule_version: str | None = "1.0"
    detection_type: str | None = "HEURISTIC"  # SIGNATURE, STATISTICAL, HEURISTIC, REPUTATION, CORRELATED
    confidence_score: int | None = None
    limitations: str | None = None

    def to_dict(self) -> dict:
        summary = self.plain_summary or self.finding
        tech = self.technical_details or self.analyst_explanation
        alt = self.alternative_explanations or [
            "Software update check or legitimate automated service",
            "Third-party monitoring or sync agent",
            "Network administrator pentest or background noise"
        ]
        mitre_id = self.mitre_technique_id or (self.mitre_techniques[0] if self.mitre_techniques else None)

        return {
            "finding": self.finding,
            "title": self.finding,
            "category": self.category,
            "severity": self.severity.upper(),
            "confidence": self.confidence,
            "evidence": self.evidence,
            "flows_involved": self.flows_involved,
            "ioc_references": self.ioc_references,
            "analyst_explanation": tech,
            "plain_summary": summary,
            "technical_details": tech,
            "recommended_action": self.recommended_action,
            "alternative_explanations": alt,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "destination_port": self.destination_port,
            "mitre_technique_id": mitre_id,
            "mitre_techniques": self.mitre_techniques,
            "correlated_indicators": self.correlated_indicators,
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "detection_type": self.detection_type,
            "confidence_score": self.confidence_score,
            "limitations": self.limitations,
        }


def flow_label(src: str | None, dst: str | None, port: int | None = None) -> str:
    if not src or not dst:
        return "unknown flow"
    if port:
        return f"{src} -> {dst}:{port}"
    return f"{src} -> {dst}"

