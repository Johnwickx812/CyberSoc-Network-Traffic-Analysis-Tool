"""Unit tests for DNS analysis."""

from app.analyzers.dns import DNSAnalyzer, _domain_entropy, _is_dga_candidate


class TestDNSEntropy:
    def test_high_entropy_domain(self):
        entropy = _domain_entropy("xkqjhf89sdjfhsdf.example.com")
        assert entropy > 2.0

    def test_low_entropy_domain(self):
        entropy = _domain_entropy("google.com")
        assert entropy < 3.0

    def test_dga_detection(self):
        assert _is_dga_candidate("xkqjhf89sdjfhsdf.xyz") is True
        assert _is_dga_candidate("google.com") is False


class TestDNSAnalyzer:
    def test_empty_packets(self, sample_pcap_path):
        analyzer = DNSAnalyzer()
        result = analyzer.analyze(sample_pcap_path, packets=[])
        assert result.to_dict()["total_queries"] == 0
