"""Unit tests for executive summary generation."""

from app.reporting.executive import generate_executive_summary


class TestExecutiveSummary:
    def test_basic_summary(self):
        summary = generate_executive_summary(
            network={"total_packets": 1000, "unique_hosts_count": 5, "duration_seconds": 60,
                     "top_destinations": [{"ip": "1.2.3.4"}], "unique_hosts": ["10.0.0.1"]},
            dns=None, http=None, ftp=None, malware=None,
            risk={"classification": "Low", "score": 15},
        )
        assert "1,000 packets" in summary
        assert "Low" in summary

    def test_ftp_credentials(self):
        summary = generate_executive_summary(
            network=None, dns=None, http=None,
            ftp={"credential_exposures": [{"user": "admin"}]},
            malware=None, risk={"classification": "High", "score": 70},
        )
        assert "FTP credentials" in summary
        assert "High" in summary

    def test_no_data(self):
        summary = generate_executive_summary(None, None, None, None, None, None)
        assert "No significant findings" in summary
