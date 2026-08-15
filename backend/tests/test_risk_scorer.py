"""Unit tests for risk scoring."""

from app.analyzers.risk import RiskScorer


class TestRiskScorer:
    def test_no_findings(self):
        scorer = RiskScorer()
        result = scorer.calculate()
        assert result.score == 0
        assert result.classification == "Informational"

    def test_credential_exposure(self):
        scorer = RiskScorer()
        result = scorer.calculate(ftp_analysis={"credential_exposures": [{"user": "admin"}]})
        assert result.score >= 15
        assert result.classification in ("Low", "Medium", "High", "Critical")

    def test_dga_domains(self):
        scorer = RiskScorer()
        result = scorer.calculate(dns_analysis={
            "potential_dga_domains": [{"domain": "xkjhf89sd.example.com"}],
        })
        assert result.score >= 25

    def test_max_score_capped(self):
        scorer = RiskScorer()
        result = scorer.calculate(
            malware_findings={"findings": [
                {"category": "beaconing", "confidence": "Critical", "description": "test"},
                {"category": "potential_port_scanning", "description": "test"},
                {"category": "potential_data_exfiltration", "description": "test"},
            ]},
            dns_analysis={
                "potential_dga_domains": [{"domain": "a"}, {"domain": "b"}, {"domain": "c"}],
                "potential_malware_domains": [{"domain": "evil.xyz"}],
            },
            http_analysis={
                "payload_downloads": [{}],
                "webshell_indicators": [{}],
                "credential_transmissions": [{}],
            },
            ftp_analysis={"credential_exposures": [{}]},
            smtp_analysis={"phishing_indicators": [{}], "suspicious_attachments": [{}]},
            tls_analysis={"self_signed_certificates": [{}], "expired_certificates": [{}]},
            threat_intel={"results": {"1.2.3.4": {"malicious": True}}},
        )
        assert result.score <= 100

    def test_classification_levels(self):
        scorer = RiskScorer()
        assert scorer._classify(0) == "Informational"
        assert scorer._classify(25) == "Low"
        assert scorer._classify(45) == "Medium"
        assert scorer._classify(65) == "High"
        assert scorer._classify(85) == "Critical"
