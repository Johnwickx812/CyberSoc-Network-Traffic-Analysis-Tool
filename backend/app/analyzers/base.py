"""Shared packet parsing utilities using PyShark."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import pyshark

from app.config import get_settings

logger = logging.getLogger(__name__)


@dataclass
class ParsedPacket:
    number: int
    timestamp: float
    length: int
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str = "OTHER"
    layers: dict = field(default_factory=dict)
    raw_payload: bytes | None = None


class PacketCaptureReader:
    """Unified PCAP reader wrapping PyShark."""

    def __init__(self, file_path: Path):
        self.file_path = file_path
        self.settings = get_settings()

    def iter_packets(self) -> Iterator[ParsedPacket]:
        capture = None
        count = 0
        try:
            capture = pyshark.FileCapture(
                str(self.file_path),
                keep_packets=False,
                use_json=True,
                include_raw=True,
            )
            for pkt in capture:
                count += 1
                if count > self.settings.max_packets:
                    logger.warning("Reached max packet limit (%d)", self.settings.max_packets)
                    break
                yield self._parse_packet(pkt, count)
        except Exception as exc:
            logger.error("Error reading PCAP: %s", exc)
            raise
        finally:
            if capture:
                capture.close()

    def _parse_packet(self, pkt: pyshark.packet.packet.Packet, number: int) -> ParsedPacket:
        ts = float(pkt.sniff_timestamp) if pkt.sniff_timestamp else 0.0
        length = int(pkt.length) if pkt.length else 0
        parsed = ParsedPacket(number=number, timestamp=ts, length=length)

        if hasattr(pkt, "ip"):
            parsed.src_ip = pkt.ip.src
            parsed.dst_ip = pkt.ip.dst
        elif hasattr(pkt, "ipv6"):
            parsed.src_ip = pkt.ipv6.src
            parsed.dst_ip = pkt.ipv6.dst

        if hasattr(pkt, "tcp"):
            parsed.src_port = int(pkt.tcp.srcport)
            parsed.dst_port = int(pkt.tcp.dstport)
            parsed.protocol = "TCP"
        elif hasattr(pkt, "udp"):
            parsed.src_port = int(pkt.udp.srcport)
            parsed.dst_port = int(pkt.udp.dstport)
            parsed.protocol = "UDP"
        elif hasattr(pkt, "icmp"):
            parsed.protocol = "ICMP"

        for layer_name in ("dns", "http", "tls", "ftp", "smtp", "ssl"):
            if hasattr(pkt, layer_name):
                parsed.layers[layer_name] = self._layer_to_dict(getattr(pkt, layer_name))

        if hasattr(pkt, "frame_raw") and pkt.frame_raw:
            try:
                parsed.raw_payload = bytes.fromhex(pkt.frame_raw.value.replace(":", ""))
            except (ValueError, AttributeError):
                parsed.raw_payload = None

        return parsed

    @staticmethod
    def _layer_to_dict(layer) -> dict:
        result = {}
        for field_name in layer.field_names:
            try:
                val = getattr(layer, field_name)
                if hasattr(val, "showname_value"):
                    result[field_name] = val.showname_value
                elif hasattr(val, "show"):
                    result[field_name] = val.show
                else:
                    result[field_name] = str(val)
            except Exception:
                continue
        return result

    def get_packet_count(self) -> int:
        count = 0
        for _ in self.iter_packets():
            count += 1
        return count
