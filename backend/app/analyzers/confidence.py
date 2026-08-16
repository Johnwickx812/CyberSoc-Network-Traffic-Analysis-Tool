"""Evidence-weighted confidence scoring engine."""

from __future__ import annotations

from dataclasses import dataclass, field

CATEGORY_WEIGHTS: dict[str, tuple[str, int]] = {
    "beaconing": ("Beacon Detection", 25),
    "payload_download": ("Payload Download", 20),
    "credential_theft": ("Credential Exposure", 20),
    "dns_tunneling": ("DNS Tunneling Indicators", 15),
    "http_tunneling": ("HTTP Tunneling Indicators", 15),
    "data_exfiltration": ("Exfiltration Indicators", 20),
    "port_scanning": ("Port Scanning Behavior", 15),
    "brute_force": ("Brute Force Activity", 15),
    "lateral_movement": ("Lateral Movement Indicators", 18),
    "persistence": ("Persistence Indicators", 15),
    "coordinated_communication": ("Coordinated Communication", 12),
}

BEHAVIORAL_CONFIDENCE_BOOST: dict[str, int] = {
    "High Confidence": 15,
    "Medium Confidence": 8,
    "Low Confidence": 0,
}

VT_MALICIOUS_WEIGHT = 25
ABUSEIPDB_HIGH_WEIGHT = 15
ABUSEIPDB_THRESHOLD = 50
OTX_PULSE_WEIGHT = 10
DGA_WEIGHT = 10


@dataclass
class ConfidenceResult:
    score: int
    confidence: str
    breakdown: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "confidence": self.confidence,
            "breakdown": self.breakdown,
        }


class ConfidenceEngine:
    """Calculate evidence-weighted confidence for each finding."""

    def score_finding(
        self,
        finding: dict,
        threat_intel: dict | None = None,
        dns_analysis: dict | None = None,
    ) -> ConfidenceResult:
        breakdown: list[dict] = []
        score = 0

        category = finding.get("category", "")
        if category in CATEGORY_WEIGHTS:
            label, points = CATEGORY_WEIGHTS[category]
            score += points
            breakdown.append({"factor": label, "points": points})

        behavioral = finding.get("confidence", "")
        boost = BEHAVIORAL_CONFIDENCE_BOOST.get(behavioral, 0)
        if boost:
            score += boost
            breakdown.append({"factor": f"Behavioral Analysis ({behavioral})", "points": boost})

        correlated = finding.get("correlated_indicators", [])
        if len(correlated) >= 2:
            score += 10
            breakdown.append({"factor": "Correlated Indicators", "points": 10})

        if dns_analysis and category in ("dns_tunneling", "beaconing", "coordinated_communication"):
            dga_count = len(dns_analysis.get("potential_dga_domains", []))
            if dga_count >= 3:
                score += DGA_WEIGHT
                breakdown.append({"factor": "DGA Indicators", "points": DGA_WEIGHT})

        ti_results = (threat_intel or {}).get("results", {})
        ti_added: set[str] = set()
        for ioc in finding.get("ioc_references", []):
            ti = ti_results.get(ioc)
            if not ti:
                continue
            for source in ti.get("sources", []):
                src_name = source.get("source", "")
                if src_name == "VirusTotal" and source.get("malicious") and "vt" not in ti_added:
                    score += VT_MALICIOUS_WEIGHT
                    breakdown.append({"factor": "VT Malicious", "points": VT_MALICIOUS_WEIGHT})
                    ti_added.add("vt")
                elif src_name == "AbuseIPDB" and "abuse" not in ti_added:
                    abuse = source.get("details", {}).get("abuse_confidence_score", 0)
                    if abuse >= ABUSEIPDB_THRESHOLD:
                        score += ABUSEIPDB_HIGH_WEIGHT
                        breakdown.append({"factor": "AbuseIPDB High Score", "points": ABUSEIPDB_HIGH_WEIGHT})
                        ti_added.add("abuse")
                elif src_name == "AlienVault OTX" and source.get("malicious") and "otx" not in ti_added:
                    score += OTX_PULSE_WEIGHT
                    breakdown.append({"factor": "OTX Threat Pulse Match", "points": OTX_PULSE_WEIGHT})
                    ti_added.add("otx")

        score = min(score, 100)
        confidence = self._classify(score)
        return ConfidenceResult(score=score, confidence=confidence, breakdown=breakdown)

    def enrich_findings(
        self,
        findings: list[dict],
        threat_intel: dict | None = None,
        dns_analysis: dict | None = None,
    ) -> list[dict]:
        enriched = []
        for finding in findings:
            result = self.score_finding(finding, threat_intel, dns_analysis)
            f = dict(finding)
            f["confidence_score"] = result.score
            f["confidence_label"] = result.confidence
            f["confidence_breakdown"] = result.breakdown
            enriched.append(f)
        return enriched

    def overall_confidence(self, findings: list[dict]) -> dict:
        if not findings:
            return {
                "score": 0,
                "confidence": "Low",
                "breakdown": [],
                "summary": "No findings to score.",
            }
        scores = [f.get("confidence_score", 0) for f in findings]
        max_score = max(scores)
        top = max(findings, key=lambda f: f.get("confidence_score", 0))
        aggregated: dict[str, int] = {}
        for f in findings:
            for item in f.get("confidence_breakdown", []):
                factor = item["factor"]
                aggregated[factor] = aggregated.get(factor, 0) + item["points"]
        breakdown = [{"factor": k, "points": v} for k, v in sorted(
            aggregated.items(), key=lambda x: x[1], reverse=True
        )]
        return {
            "score": max_score,
            "confidence": self._classify(max_score),
            "breakdown": breakdown[:10],
            "summary": (
                f"Highest finding confidence: {max_score}/100 ({self._classify(max_score)}) "
                f"for '{top.get('finding', 'unknown')}'."
            ),
        }

    @staticmethod
    def _classify(score: int) -> str:
        if score >= 70:
            return "High"
        if score >= 40:
            return "Medium"
        return "Low"
