"""Network overview analysis module."""

from __future__ import annotations

import logging
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from app.analyzers.base import PacketCaptureReader, ParsedPacket

logger = logging.getLogger(__name__)


@dataclass
class NetworkOverview:
    total_packets: int = 0
    total_bytes: int = 0
    duration_seconds: float = 0.0
    start_time: float | None = None
    end_time: float | None = None
    protocols: dict[str, int] = field(default_factory=dict)
    unique_hosts: list[str] = field(default_factory=list)
    unique_conversations: int = 0
    top_talkers: list[dict] = field(default_factory=list)
    top_destinations: list[dict] = field(default_factory=list)
    top_sources: list[dict] = field(default_factory=list)
    top_ports: list[dict] = field(default_factory=list)
    top_protocols: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "duration_seconds": round(self.duration_seconds, 2),
            "start_time": self.start_time,
            "end_time": self.end_time,
            "protocols": self.protocols,
            "unique_hosts": self.unique_hosts,
            "unique_hosts_count": len(self.unique_hosts),
            "unique_conversations": self.unique_conversations,
            "top_talkers": self.top_talkers,
            "top_destinations": self.top_destinations,
            "top_sources": self.top_sources,
            "top_ports": self.top_ports,
            "top_protocols": self.top_protocols,
        }


class NetworkAnalyzer:
    def analyze(self, file_path: Path, packets: list[ParsedPacket] | None = None) -> NetworkOverview:
        reader = PacketCaptureReader(file_path)
        if packets is None:
            packets = list(reader.iter_packets())

        overview = NetworkOverview()
        overview.total_packets = len(packets)
        overview.total_bytes = sum(p.length for p in packets)

        if packets:
            timestamps = [p.timestamp for p in packets if p.timestamp]
            if timestamps:
                overview.start_time = min(timestamps)
                overview.end_time = max(timestamps)
                overview.duration_seconds = overview.end_time - overview.start_time

        hosts: set[str] = set()
        conversations: set[tuple] = set()
        host_bytes: Counter = Counter()
        dst_bytes: Counter = Counter()
        src_bytes: Counter = Counter()
        port_counter: Counter = Counter()
        protocol_counter: Counter = Counter()

        for pkt in packets:
            protocol_counter[pkt.protocol] += 1
            if pkt.src_ip:
                hosts.add(pkt.src_ip)
                src_bytes[pkt.src_ip] += pkt.length
                host_bytes[pkt.src_ip] += pkt.length
            if pkt.dst_ip:
                hosts.add(pkt.dst_ip)
                dst_bytes[pkt.dst_ip] += pkt.length
                host_bytes[pkt.dst_ip] += pkt.length
            if pkt.src_ip and pkt.dst_ip:
                conversations.add((pkt.src_ip, pkt.dst_ip))
            if pkt.dst_port:
                port_counter[pkt.dst_port] += 1
            for layer in pkt.layers:
                protocol_counter[layer.upper()] += 1

        overview.protocols = dict(protocol_counter)
        overview.unique_hosts = sorted(hosts)
        overview.unique_conversations = len(conversations)
        overview.top_talkers = _top_n(host_bytes, "host", "bytes", 10)
        overview.top_destinations = _top_n(dst_bytes, "ip", "bytes", 10)
        overview.top_sources = _top_n(src_bytes, "ip", "bytes", 10)
        overview.top_ports = _top_n(port_counter, "port", "count", 10)
        overview.top_protocols = _top_n(protocol_counter, "protocol", "count", 10)

        return overview


def _top_n(counter: Counter, key_name: str, val_name: str, n: int) -> list[dict]:
    return [{key_name: k, val_name: v} for k, v in counter.most_common(n)]
