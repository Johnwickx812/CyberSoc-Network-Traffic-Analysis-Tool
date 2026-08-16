"""Beacon detection using robust statistical interval analysis (MAD, CV) and rarity metrics."""

from __future__ import annotations

import logging
import statistics
from collections import defaultdict
from dataclasses import dataclass

from app.analyzers.base import ParsedPacket
from app.config import get_settings

logger = logging.getLogger(__name__)


@dataclass
class BeaconFinding:
    src_ip: str
    dst_ip: str
    dst_port: int | None
    connection_count: int
    mean_interval: float
    median_interval: float
    interval_stddev: float
    mad_interval: float
    cv_interval: float
    jitter_score: float
    hosts_contacting: int
    confidence: str
    reason: str

    def to_dict(self) -> dict:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "connection_count": self.connection_count,
            "mean_interval_seconds": round(self.mean_interval, 2),
            "median_interval_seconds": round(self.median_interval, 2),
            "interval_stddev": round(self.interval_stddev, 2),
            "mad_interval": round(self.mad_interval, 2),
            "cv_interval": round(self.cv_interval, 3),
            "jitter_score": round(self.jitter_score, 3),
            "hosts_contacting": self.hosts_contacting,
            "confidence": self.confidence,
            "reason": self.reason,
            "assessment": f"Periodic Communication (CV: {self.cv_interval:.3f}, MAD: {self.mad_interval:.1f}s)",
        }


def _calculate_mad(intervals: list[float], median: float) -> float:
    if not intervals:
        return 0.0
    deviations = [abs(x - median) for x in intervals]
    return statistics.median(deviations)


class BeaconDetector:
    """Detect potential C2 beaconing using robust statistical features and destination rarity."""

    def __init__(self):
        self.settings = get_settings()

    def detect(self, packets: list[ParsedPacket]) -> list[dict]:
        flows: dict[tuple, list[float]] = defaultdict(list)
        dst_hosts: dict[str, set[str]] = defaultdict(set)
        total_connections: dict[str, int] = defaultdict(int)

        # Build packet flow structures
        for pkt in packets:
            if not pkt.src_ip or not pkt.dst_ip:
                continue
            key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
            flows[key].append(pkt.timestamp)
            dst_hosts[pkt.dst_ip].add(pkt.src_ip)
            total_connections[pkt.dst_ip] += 1

        findings: list[BeaconFinding] = []

        for (src, dst, port), timestamps in flows.items():
            timestamps.sort()
            if len(timestamps) < self.settings.beacon_min_connections:
                continue

            intervals = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
            intervals = [iv for iv in intervals if iv > 0]
            if len(intervals) < 5:
                continue

            mean_iv = statistics.mean(intervals)
            median_iv = statistics.median(intervals)
            std_iv = statistics.stdev(intervals) if len(intervals) > 1 else 0.0
            mad_iv = _calculate_mad(intervals, median_iv)

            # Coefficient of Variation: CV = stddev / mean
            cv = std_iv / mean_iv if mean_iv > 0.0 else 1.0

            # Jitter is CV
            jitter = cv

            # Assess destination rarity
            hosts_contacting = len(dst_hosts[dst])

            # Periodicity check: Standard beacon CV threshold <= 0.3
            # We also check that the median interval is between 5s and 3600s
            if cv <= self.settings.beacon_jitter_threshold and 5 <= median_iv <= 3600:
                confidence = self._score_confidence(len(timestamps), cv, median_iv, hosts_contacting, mad_iv)
                findings.append(BeaconFinding(
                    src_ip=src,
                    dst_ip=dst,
                    dst_port=port,
                    connection_count=len(timestamps),
                    mean_interval=mean_iv,
                    median_interval=median_iv,
                    interval_stddev=std_iv,
                    mad_interval=mad_iv,
                    cv_interval=cv,
                    jitter_score=jitter,
                    hosts_contacting=hosts_contacting,
                    confidence=confidence,
                    reason=(
                        f"Periodic connection pattern detected: {len(timestamps)} connections, "
                        f"median interval {median_iv:.1f}s, MAD {mad_iv:.1f}s, CV {cv:.3f}. "
                        f"Contacted by {hosts_contacting} internal host(s)."
                    ),
                ))

        order = {"High Confidence": 3, "Medium Confidence": 2, "Low Confidence": 1}
        findings.sort(key=lambda f: order.get(f.confidence, 0), reverse=True)
        return [f.to_dict() for f in findings]

    @staticmethod
    def _score_confidence(count: int, cv: float, median_interval: float, hosts_contacting: int, mad: float) -> str:
        score = 0
        if count >= 50:
            score += 2
        elif count >= 20:
            score += 1

        if cv < 0.1:
            score += 2
        elif cv < 0.2:
            score += 1

        if 30 <= median_interval <= 600:
            score += 1

        # Rarity score modifier
        if hosts_contacting == 1:
            score += 1  # High specificity/rarity
        elif hosts_contacting >= 5:
            score -= 1  # Likely common service (NTP, updates, telemetry)

        # MAD check: Low absolute deviation confirms rigid timing
        if mad < 10.0:
            score += 1

        if score >= 4:
            return "High Confidence"
        if score >= 2:
            return "Medium Confidence"
        return "Low Confidence"
