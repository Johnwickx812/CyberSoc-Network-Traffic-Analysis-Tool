"""Unit tests for beacon detection."""

from app.analyzers.beacon import BeaconDetector
from app.analyzers.base import ParsedPacket


def _make_beacon_packets(count=15, interval=60.0, jitter=0.05):
    """Generate packets with regular beaconing intervals."""
    packets = []
    base_ts = 1000.0
    for i in range(count):
        ts = base_ts + i * interval + (jitter * interval * (i % 3 - 1))
        packets.append(ParsedPacket(
            number=i + 1,
            timestamp=ts,
            length=100,
            src_ip="10.0.0.1",
            dst_ip="203.0.113.50",
            dst_port=443,
            protocol="TCP",
        ))
    return packets


class TestBeaconDetector:
    def test_detects_regular_beacon(self):
        detector = BeaconDetector()
        packets = _make_beacon_packets(count=20, interval=60.0, jitter=0.02)
        findings = detector.detect(packets)
        assert len(findings) >= 1
        assert findings[0]["dst_ip"] == "203.0.113.50"
        assert findings[0]["confidence"] in (
            "Low Confidence", "Medium Confidence", "High Confidence",
        )

    def test_no_beacon_random_traffic(self):
        detector = BeaconDetector()
        packets = []
        import random
        random.seed(42)
        for i in range(20):
            packets.append(ParsedPacket(
                number=i + 1,
                timestamp=1000.0 + random.uniform(0, 3600),
                length=100,
                src_ip="10.0.0.1",
                dst_ip=f"203.0.113.{i % 5}",
                dst_port=443,
                protocol="TCP",
            ))
        findings = detector.detect(packets)
        beacon_to_single = [f for f in findings if f["connection_count"] >= 10 and f["jitter_score"] < 0.3]
        assert len(beacon_to_single) == 0 or all(
            f["confidence"] == "Low Confidence" for f in beacon_to_single
        )

    def test_insufficient_connections(self):
        detector = BeaconDetector()
        packets = _make_beacon_packets(count=5)
        findings = detector.detect(packets)
        assert len(findings) == 0
