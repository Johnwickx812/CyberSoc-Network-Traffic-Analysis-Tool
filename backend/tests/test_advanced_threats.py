"""Tests for Advanced Threat Detection Engine & Offline Threat Intelligence."""

import pytest
from app.analyzers.base import ParsedPacket
from app.analyzers.http.web_attack_detector import WebAttackDetector
from app.analyzers.lotl import LotLDetector
from app.threat_intel.offline_intel import OfflineIntelProvider


def test_web_attack_sqli_xss():
    detector = WebAttackDetector()
    http_data = {
        "all_requests": [
            {
                "src": "192.168.1.50",
                "dst": "10.0.0.5",
                "method": "GET",
                "uri": "/login.php?id=1' UNION SELECT username, password FROM users--",
                "user_agent": "Mozilla/5.0",
                "host": "vulnerable.local",
            },
            {
                "src": "192.168.1.50",
                "dst": "10.0.0.5",
                "method": "GET",
                "uri": "/search?q=<script>alert('XSS')</script>",
                "user_agent": "Mozilla/5.0",
                "host": "vulnerable.local",
            },
        ]
    }
    findings = detector.detect(http_data, [])
    categories = [f.category for f in findings]
    assert "web_attack" in categories
    assert len(findings) >= 2


def test_web_attack_cmd_injection_lfi_webshell():
    detector = WebAttackDetector()
    http_data = {
        "all_requests": [
            {
                "src": "192.168.1.50",
                "dst": "10.0.0.5",
                "method": "GET",
                "uri": "/cmd.php?file=../../../../etc/passwd",
                "user_agent": "Mozilla/5.0",
                "host": "target.local",
            },
            {
                "src": "192.168.1.50",
                "dst": "10.0.0.5",
                "method": "GET",
                "uri": "/uploads/c99.php?cmd=whoami",
                "user_agent": "sqlmap/1.5#stable",
                "host": "target.local",
            },
        ]
    }
    findings = detector.detect(http_data, [])
    assert len(findings) >= 2


def test_lotl_and_stratum_crypto_mining():
    detector = LotLDetector()

    http_data = {
        "all_requests": [
            {
                "src": "10.0.0.10",
                "dst": "1.2.3.4",
                "method": "GET",
                "uri": "/payload.exe",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PowerShell/7.1",
            }
        ]
    }

    stratum_pkt = ParsedPacket(
        number=1,
        timestamp=100.0,
        length=250,
        src_ip="10.0.0.10",
        dst_ip="198.51.100.20",
        src_port=49152,
        dst_port=3333,
        protocol="TCP",
        raw_payload=b'{"id":1,"method":"mining.subscribe","params":[]}',
    )

    findings = detector.analyze([stratum_pkt], http_data)
    categories = [f.category for f in findings]
    assert "lotl_activity" in categories
    assert "crypto_mining" in categories


@pytest.mark.asyncio
async def test_offline_threat_intel_provider():
    provider = OfflineIntelProvider()
    assert provider.available is True

    res_ip = await provider.lookup("185.220.101.4", "ip")
    assert res_ip is not None
    assert res_ip.malicious is True
    assert res_ip.confidence > 0.9

    res_dom = await provider.lookup("evil-c2-domain.com", "domain")
    assert res_dom is not None
    assert res_dom.malicious is True

    res_benign = await provider.lookup("8.8.8.8", "ip")
    assert res_benign is not None
    assert res_benign.malicious is False
