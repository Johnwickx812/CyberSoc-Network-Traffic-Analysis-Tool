"""Beacon detection module using connection periodicity analysis."""

from __future__ import annotations

import logging
import statistics
from collections import defaultdict
from dataclasses import dataclass, field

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
    interval_stddev: float
    jitter_score: float
    confidence: str
    reason: str

    def to_dict(self) -> dict:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "connection_count": self.connection_count,
            "mean_interval_seconds": round(self.mean_interval, 2),
            "interval_stddev": round(self.interval_stddev, 2),
            "jitter_score": round(self.jitter_score, 3),
            "confidence": self.confidence,
            "reason": self.reason,
        }


class BeaconDetector:
    """Detect C2 beaconing using interval periodicity, not packet count alone."""

    def __init__(self):
        self.settings = get_settings()

    def detect(self, packets: list[ParsedPacket]) -> list[dict]:
        flows: dict[tuple, list[float]] = defaultdict(list)

        for pkt in packets:
            if not pkt.src_ip or not pkt.dst_ip:
                continue
            key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
            flows[key].append(pkt.timestamp)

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
            std_iv = statistics.stdev(intervals) if len(intervals) > 1 else 0
            jitter = std_iv / mean_iv if mean_iv > 0 else 1.0

            if jitter <= self.settings.beacon_jitter_threshold and 5 <= mean_iv <= 3600:
                confidence = self._score_confidence(len(timestamps), jitter, mean_iv)
                findings.append(BeaconFinding(
                    src_ip=src,
                    dst_ip=dst,
                    dst_port=port,
                    connection_count=len(timestamps),
                    mean_interval=mean_iv,
                    interval_stddev=std_iv,
                    jitter_score=jitter,
                    confidence=confidence,
                    reason=(
                        f"Regular connection pattern detected: {len(timestamps)} connections "
                        f"with mean interval {mean_iv:.1f}s and jitter {jitter:.2f}"
                    ),
                ))

        findings.sort(key=lambda f: {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}.get(f.confidence, 0), reverse=True)
        return [f.to_dict() for f in findings]

    @staticmethod
    def _score_confidence(count: int, jitter: float, mean_interval: float) -> str:
        score = 0
        if count >= 50:
            score += 2
        elif count >= 20:
            score += 1
        if jitter < 0.1:
            score += 2
        elif jitter < 0.2:
            score += 1
        if 30 <= mean_interval <= 600:
            score += 1

        if score >= 4:
            return "Critical"
        if score >= 3:
            return "High"
        if score >= 2:
            return "Medium"
        return "Low"
