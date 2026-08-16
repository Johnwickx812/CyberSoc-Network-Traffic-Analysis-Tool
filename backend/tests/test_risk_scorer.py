"""Unit tests for risk scoring."""

from app.analyzers.risk import RiskScorer


class TestRiskScorer:
    def test_no_findings(self):
        scorer = RiskScorer()
        result = scorer.calculate()
        assert result.score == 0
        assert result.classification == "Informational"
        assert "Insufficient evidence" in result.explanation

    def test_credential_exposure(self):
        scorer = RiskScorer()
        result = scorer.calculate(ftp_analysis={"credential_exposures": [{"user": "admin"}]})
        assert result.score >= 21
        assert result.classification in ("Low", "Medium", "High", "Critical")

    def test_dga_alone_low_impact(self):
        scorer = RiskScorer()
        result = scorer.calculate(dns_analysis={
            "potential_dga_domains": [{"domain": "xkjhf89sd.example.com"}],
        })
        assert result.score <= 10

    def test_dga_correlated_higher(self):
        scorer = RiskScorer()
        result = scorer.calculate(
            dns_analysis={"potential_dga_domains": [{"domain": f"d{i}.com"} for i in range(10)]},
            threat_intel={"results": {"1.2.3.4": {"malicious": True, "confidence": 0.8}}},
        )
        assert result.score > 15

    def test_max_score_capped(self):
        scorer = RiskScorer()
        result = scorer.calculate(
            malware_findings={"findings": [
                {"category": "beaconing", "confidence": "High Confidence", "finding": "test",
                 "correlated_indicators": ["a"]},
                {"category": "port_scanning", "confidence": "Medium Confidence", "finding": "test"},
                {"category": "credential_theft", "confidence": "High Confidence", "finding": "test"},
            ]},
            dns_analysis={
                "potential_dga_domains": [{"domain": "a"}, {"domain": "b"}, {"domain": "c"}],
            },
            http_analysis={
                "payload_downloads": [{}],
                "webshell_indicators": [{}],
                "credential_transmissions": [{}],
            },
            ftp_analysis={"credential_exposures": [{}]},
            smtp_analysis={"phishing_indicators": [{}]},
            threat_intel={"results": {"1.2.3.4": {"malicious": True, "confidence": 0.9}}},
        )
        assert result.score <= 100

    def test_classification_levels(self):
        scorer = RiskScorer()
        assert scorer._classify(0) == "Informational"
        assert scorer._classify(25) == "Low"
        assert scorer._classify(45) == "Medium"
        assert scorer._classify(65) == "High"
        assert scorer._classify(85) == "Critical"

    def test_self_signed_cert_not_scored_alone(self):
        scorer = RiskScorer()
        result = scorer.calculate(tls_analysis={"self_signed_certificates": [{}]})
        assert result.score == 0
