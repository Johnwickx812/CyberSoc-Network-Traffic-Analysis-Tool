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
    internal_hosts: list[str] = field(default_factory=list)
    external_hosts: list[str] = field(default_factory=list)
    internal_external_flows: int = 0
    long_lived_connections: list[dict] = field(default_factory=list)
    scan_activity: dict = field(default_factory=dict)
    hosts_list: list[dict] = field(default_factory=list)
    connections_list: list[dict] = field(default_factory=list)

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
            "internal_hosts_count": len(self.internal_hosts),
            "external_hosts_count": len(self.external_hosts),
            "internal_hosts": self.internal_hosts,
            "external_hosts": self.external_hosts,
            "internal_external_flows": self.internal_external_flows,
            "long_lived_connections": self.long_lived_connections,
            "unique_conversations": self.unique_conversations,
            "top_talkers": self.top_talkers,
            "top_destinations": self.top_destinations,
            "top_sources": self.top_sources,
            "top_ports": self.top_ports,
            "top_protocols": self.top_protocols,
            "scan_activity": self.scan_activity,
            "hosts": self.hosts_list,
            "connections": self.connections_list,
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
                overview.duration_seconds = max(0.0, overview.end_time - overview.start_time)

        hosts: set[str] = set()
        conversations: set[tuple] = set()
        host_bytes: Counter = Counter()
        dst_bytes: Counter = Counter()
        src_bytes: Counter = Counter()
        port_counter: Counter = Counter()
        protocol_counter: Counter = Counter()

        # Detailed tracking for hosts & flows
        host_stats: dict[str, dict] = defaultdict(lambda: {
            "bytes_sent": 0, "bytes_rcvd": 0, "packets_sent": 0, "packets_rcvd": 0,
            "protocols": set(), "outbound_dsts": set(), "inbound_srcs": set(),
            "first_seen": None, "last_seen": None
        })

        flow_details: dict[tuple, dict] = defaultdict(lambda: {
            "packets": 0, "bytes": 0, "protocols": set(),
            "start_time": None, "end_time": None, "flags": set(), "status": "Established"
        })

        ie_flows = 0

        # TCP Scan counters
        syn_scans = 0
        fin_scans = 0
        xmas_scans = 0
        null_scans = 0

        for pkt in packets:
            protocol_counter[pkt.protocol] += 1

            if pkt.src_ip:
                hosts.add(pkt.src_ip)
                src_bytes[pkt.src_ip] += pkt.length
                host_bytes[pkt.src_ip] += pkt.length
                s = host_stats[pkt.src_ip]
                s["bytes_sent"] += pkt.length
                s["packets_sent"] += 1
                s["protocols"].add(pkt.protocol)
                if s["first_seen"] is None or pkt.timestamp < s["first_seen"]:
                    s["first_seen"] = pkt.timestamp
                if s["last_seen"] is None or pkt.timestamp > s["last_seen"]:
                    s["last_seen"] = pkt.timestamp

            if pkt.dst_ip:
                hosts.add(pkt.dst_ip)
                dst_bytes[pkt.dst_ip] += pkt.length
                host_bytes[pkt.dst_ip] += pkt.length
                d = host_stats[pkt.dst_ip]
                d["bytes_rcvd"] += pkt.length
                d["packets_rcvd"] += 1
                d["protocols"].add(pkt.protocol)
                if d["first_seen"] is None or pkt.timestamp < d["first_seen"]:
                    d["first_seen"] = pkt.timestamp
                if d["last_seen"] is None or pkt.timestamp > d["last_seen"]:
                    d["last_seen"] = pkt.timestamp

            if pkt.src_ip and pkt.dst_ip:
                conversations.add((pkt.src_ip, pkt.dst_ip))
                host_stats[pkt.src_ip]["outbound_dsts"].add(pkt.dst_ip)
                host_stats[pkt.dst_ip]["inbound_srcs"].add(pkt.src_ip)

                flow_key = (pkt.src_ip, pkt.src_port or 0, pkt.dst_ip, pkt.dst_port or 0, pkt.protocol)
                fl = flow_details[flow_key]
                fl["packets"] += 1
                fl["bytes"] += pkt.length
                fl["protocols"].add(pkt.protocol)
                if fl["start_time"] is None or pkt.timestamp < fl["start_time"]:
                    fl["start_time"] = pkt.timestamp
                if fl["end_time"] is None or pkt.timestamp > fl["end_time"]:
                    fl["end_time"] = pkt.timestamp

                if _is_private(pkt.src_ip) and not _is_private(pkt.dst_ip):
                    ie_flows += 1

            if pkt.dst_port:
                port_counter[pkt.dst_port] += 1
            for layer in pkt.layers:
                protocol_counter[layer.upper()] += 1

            # Check TCP scan flags
            if pkt.protocol == "TCP" and pkt.tcp_flags:
                tf = pkt.tcp_flags
                if tf.get("syn") and not tf.get("ack"):
                    syn_scans += 1
                elif tf.get("fin") and not (tf.get("syn") or tf.get("ack") or tf.get("rst")):
                    fin_scans += 1
                elif tf.get("fin") and tf.get("psh") and tf.get("urg"):
                    xmas_scans += 1
                elif tf.get("null"):
                    null_scans += 1

                if pkt.src_ip and pkt.dst_ip:
                    flow_key = (pkt.src_ip, pkt.src_port or 0, pkt.dst_ip, pkt.dst_port or 0, pkt.protocol)
                    if tf.get("fin") or tf.get("rst"):
                        flow_details[flow_key]["status"] = "Closed"

        overview.protocols = dict(protocol_counter)
        overview.unique_hosts = sorted(hosts)
        overview.internal_hosts = sorted(h for h in hosts if _is_private(h))
        overview.external_hosts = sorted(h for h in hosts if not _is_private(h))
        overview.internal_external_flows = ie_flows
        overview.unique_conversations = len(conversations)

        overview.scan_activity = {
            "syn_scans": syn_scans,
            "fin_scans": fin_scans,
            "xmas_scans": xmas_scans,
            "null_scans": null_scans,
        }

        # Build Host Inventory list with role determination
        total_pcap_bytes = max(1, overview.total_bytes)
        hosts_list = []
        for ip in sorted(hosts):
            st = host_stats[ip]
            total_h_bytes = st["bytes_sent"] + st["bytes_rcvd"]
            total_h_packets = st["packets_sent"] + st["packets_rcvd"]
            is_priv = _is_private(ip)

            # Determine Role
            outbound_count = len(st["outbound_dsts"])
            inbound_count = len(st["inbound_srcs"])

            if outbound_count > 25:
                role = "Scanner"
            elif st["bytes_rcvd"] > (0.3 * total_pcap_bytes) or inbound_count > 10:
                role = "Victim"
            elif outbound_count > 5 and is_priv:
                role = "Internal"
            elif not is_priv and inbound_count > 5:
                role = "C2/Beacon"
            elif st["bytes_sent"] > 10_000_000:
                role = "Data Exfil"
            elif is_priv:
                role = "Internal"
            else:
                role = "External"

            # Compute risk badge
            risk_pts = 0
            if role in ("Scanner", "Miner", "C2/Beacon"):
                risk_pts += 50
            elif role == "Data Exfil":
                risk_pts += 35
            elif total_h_bytes > 0.2 * total_pcap_bytes:
                risk_pts += 20
            
            risk_level = "CRITICAL" if risk_pts >= 50 else ("HIGH" if risk_pts >= 30 else ("MEDIUM" if risk_pts >= 15 else "LOW"))

            hosts_list.append({
                "ip": ip,
                "role": role,
                "is_internal": is_priv,
                "packets_sent": st["packets_sent"],
                "packets_rcvd": st["packets_rcvd"],
                "total_packets": total_h_packets,
                "bytes_sent": st["bytes_sent"],
                "bytes_rcvd": st["bytes_rcvd"],
                "total_bytes": total_h_bytes,
                "protocols": sorted(list(st["protocols"])),
                "outbound_dsts_count": outbound_count,
                "inbound_srcs_count": inbound_count,
                "first_seen": st["first_seen"],
                "last_seen": st["last_seen"],
                "risk_score": risk_pts,
                "risk_level": risk_level,
            })

        # Sort hosts by total_bytes descending
        hosts_list.sort(key=lambda h: h["total_bytes"], reverse=True)
        overview.hosts_list = hosts_list

        # Build Connections Flow list
        connections_list = []
        for (src, sp, dst, dp, proto), fl in flow_details.items():
            duration = (fl["end_time"] - fl["start_time"]) if (fl["start_time"] and fl["end_time"]) else 0.0
            susp_flags = []
            if duration > 1800:
                susp_flags.append("Long-lived connection")
            if dp in (3333, 4444, 5555, 8333):
                susp_flags.append("Stratum / Mining Port")
            if fl["packets"] > 5000:
                susp_flags.append("High packet velocity")

            risk = "HIGH" if len(susp_flags) >= 2 else ("MEDIUM" if susp_flags else "LOW")

            connections_list.append({
                "source_ip": src,
                "source_port": sp,
                "destination_ip": dst,
                "destination_port": dp,
                "protocol": proto,
                "packets": fl["packets"],
                "bytes": fl["bytes"],
                "duration_seconds": round(duration, 1),
                "status": fl["status"],
                "suspicion_flags": susp_flags,
                "risk_level": risk,
                "start_time": fl["start_time"],
                "end_time": fl["end_time"],
            })

        connections_list.sort(key=lambda c: c["bytes"], reverse=True)
        overview.connections_list = connections_list[:200]  # Top 200 flows

        # Populate long_lived_connections from flow_details
        overview.long_lived_connections = [
            {
                "src": c["source_ip"], "dst": c["destination_ip"], "port": c["destination_port"],
                "duration_seconds": c["duration_seconds"], "packet_count": c["packets"]
            }
            for c in connections_list if c["duration_seconds"] > 1800
        ][:20]

        overview.top_talkers = _top_n(host_bytes, "host", "bytes", 10)
        overview.top_destinations = _top_n(dst_bytes, "ip", "bytes", 10)
        overview.top_sources = _top_n(src_bytes, "ip", "bytes", 10)
        overview.top_ports = _top_n(port_counter, "port", "count", 10)
        overview.top_protocols = _top_n(protocol_counter, "protocol", "count", 10)

        return overview



def _top_n(counter: Counter, key_name: str, val_name: str, n: int) -> list[dict]:
    return [{key_name: k, val_name: v} for k, v in counter.most_common(n)]


def _is_private(ip: str | None) -> bool:
    if not ip or not isinstance(ip, str):
        return False
    parts = (ip or "").split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or a == 127

