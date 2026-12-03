"""Shared packet parsing utilities using streaming tshark EK mode and Scapy fallback."""

from __future__ import annotations

import json
import logging
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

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
    tcp_flags: dict[str, bool] = field(default_factory=lambda: {
        "syn": False, "ack": False, "fin": False,
        "rst": False, "psh": False, "urg": False, "null": True
    })


def _flatten_layer(obj, result: dict | None = None) -> dict:
    if result is None:
        result = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                _flatten_layer(v, result)
            else:
                val_str = str(v)
                result[k] = val_str
                if k:
                    k_snake = str(k).replace(".", "_").replace("-", "_") if k is not None else ""
                    result[k_snake] = val_str
                    parts = (k_snake or "").split("_")
                    if len(parts) > 1:
                        short_key = "_".join(parts[1:])
                        if short_key not in result:
                            result[short_key] = val_str
    elif isinstance(obj, list):
        for item in obj:
            _flatten_layer(item, result)
    return result


class PacketCaptureReader:
    """Unified, low-memory PCAP reader using tshark EK streaming with Scapy fallback."""

    def __init__(self, file_path: Path):
        self.file_path = file_path
        self.settings = get_settings()

    def iter_packets(self) -> Iterator[ParsedPacket]:
        max_packets = getattr(self.settings, "max_packets", 200000)
        yielded = False

        # Attempt 1: Fast streaming tshark fields mode with filtered app-layer extraction
        try:
            for pkt in self._stream_tshark_fields_fast(max_packets):
                yielded = True
                yield pkt
            if yielded:
                return
        except Exception as exc:
            logger.warning("Fast tshark fields streaming failed for %s: %s. Falling back to Scapy.", self.file_path, exc)

        # Attempt 2: Fallback to Scapy reader
        try:
            for pkt in self._stream_scapy(max_packets):
                yield pkt
        except Exception as exc:
            logger.error("Scapy fallback failed reading %s: %s", self.file_path, exc)
            return

    def _stream_tshark_fields_fast(self, max_packets: int) -> Iterator[ParsedPacket]:
        cmd = [
            "tshark", "-r", str(self.file_path),
            "-T", "fields",
            "-E", "header=n",
            "-E", "separator=\t",
            "-E", "occurrence=f",
            "-e", "frame.number",
            "-e", "frame.time_epoch",
            "-e", "frame.len",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "ipv6.src",
            "-e", "ipv6.dst",
            "-e", "_ws.col.Protocol",
            "-e", "tcp.srcport",
            "-e", "tcp.dstport",
            "-e", "udp.srcport",
            "-e", "udp.dstport",
            "-e", "tcp.flags",
        ]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1024 * 1024,
        )

        app_pkt_map: dict[int, dict] = {}
        app_proc = None
        try:
            app_cmd = ["tshark", "-r", str(self.file_path), "-Y", "dns || http || tls || ssl || ftp || smtp", "-T", "ek"]
            app_proc = subprocess.Popen(app_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1024 * 1024)
            if app_proc.stdout:
                for line in app_proc.stdout:
                    l_str = line.strip()
                    if not l_str or l_str.startswith('{"index"'):
                        continue
                    try:
                        r_pkt = json.loads(l_str)
                        ld = r_pkt.get("layers") or r_pkt.get("_source", {}).get("layers", {})
                        frame = ld.get("frame", {})
                        fn_val = frame.get("frame_frame_number") or frame.get("frame_number")
                        if fn_val:
                            fn = int(fn_val[0] if isinstance(fn_val, list) else fn_val)
                            layer_data = {}
                            for lname in ("dns", "http", "tls", "ftp", "smtp", "ssl"):
                                if lname in ld:
                                    layer_data[lname] = _flatten_layer(ld[lname])
                            if layer_data:
                                app_pkt_map[fn] = layer_data
                    except Exception:
                        continue
        except Exception as exc:
            logger.debug("Filtered app layer extraction skipped: %s", exc)
        finally:
            if app_proc is not None:
                if app_proc.stdout:
                    app_proc.stdout.close()
                if app_proc.poll() is None:
                    app_proc.terminate()
                try:
                    app_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    app_proc.kill()
                    app_proc.wait()

        count = 0
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                line_str = line.rstrip("\r\n")
                if not line_str:
                    continue
                parts = line_str.split("\t")
                if len(parts) < 13:
                    continue

                count += 1
                if count > max_packets:
                    break

                try:
                    num = int(parts[0]) if parts[0] else count
                except ValueError:
                    num = count

                try:
                    ts = float(parts[1]) if parts[1] else 0.0
                except ValueError:
                    ts = 0.0

                try:
                    length = int(parts[2]) if parts[2] else 0
                except ValueError:
                    length = 0

                src_ip = parts[3] or parts[5] or None
                dst_ip = parts[4] or parts[6] or None
                proto = parts[7] or "OTHER"
                if proto:
                    proto = proto.upper()

                src_port = None
                dst_port = None
                if parts[8] or parts[10]:
                    try:
                        src_port = int(parts[8] or parts[10])
                    except ValueError:
                        pass
                if parts[9] or parts[11]:
                    try:
                        dst_port = int(parts[9] or parts[11])
                    except ValueError:
                        pass

                flags_raw = parts[12] or "0"
                try:
                    flags_int = int(flags_raw, 16) if flags_raw.startswith("0x") else int(flags_raw)
                except ValueError:
                    flags_int = 0

                tcp_flags = {
                    "syn": bool(flags_int & 0x02),
                    "ack": bool(flags_int & 0x10),
                    "fin": bool(flags_int & 0x01),
                    "rst": bool(flags_int & 0x04),
                    "psh": bool(flags_int & 0x08),
                    "urg": bool(flags_int & 0x20),
                    "null": (flags_int == 0),
                }

                layers = app_pkt_map.get(num, {})

                yield ParsedPacket(
                    number=num,
                    timestamp=ts,
                    length=length,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=proto,
                    tcp_flags=tcp_flags,
                    layers=layers,
                )
        finally:
            if proc.stdout:
                proc.stdout.close()
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def _stream_tshark_ek(self, max_packets: int) -> Iterator[ParsedPacket]:
        cmd = ["tshark", "-r", str(self.file_path), "-T", "ek", "-x"]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1024 * 1024,
        )

        count = 0
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                line_str = line.strip()
                if not line_str or line_str.startswith('{"index"'):
                    continue

                try:
                    raw_pkt = json.loads(line_str)
                except Exception:
                    continue

                layers_dict = raw_pkt.get("layers", {})
                if not layers_dict:
                    layers_dict = raw_pkt.get("_source", {}).get("layers", {})
                if not layers_dict:
                    continue

                count += 1
                if count > max_packets:
                    logger.warning("Reached max packet limit (%d)", max_packets)
                    break

                # 1. Robust Timestamp Extraction
                ts = 0.0
                raw_ts = raw_pkt.get("timestamp")
                if raw_ts:
                    try:
                        ts_val = float(raw_ts)
                        ts = ts_val / 1000.0 if ts_val > 1e11 else ts_val
                    except (ValueError, TypeError):
                        pass

                frame = layers_dict.get("frame", {})
                if ts == 0.0 and frame:
                    for k in ("frame_frame_time_epoch", "frame_time_epoch", "frame_time_utc", "frame_time"):
                        if k in frame:
                            val = frame[k]
                            try:
                                ts = float(val)
                                break
                            except (ValueError, TypeError):
                                try:
                                    ts = datetime.fromisoformat(str(val).replace("Z", "+00:00")).timestamp()
                                    break
                                except (ValueError, TypeError):
                                    pass

                length_val = frame.get("frame_frame_len") or frame.get("frame_len") or 0
                length = int(length_val[0] if isinstance(length_val, list) else length_val)
                number_val = frame.get("frame_frame_number") or frame.get("frame_number") or count
                number = int(number_val[0] if isinstance(number_val, list) else number_val)

                parsed = ParsedPacket(number=number, timestamp=ts, length=length)

                # 2. Robust IP Extraction (support ip_ip_src, ip_src, ipv6_ipv6_src, ip.src, etc.)
                ip_layer = layers_dict.get("ip") or layers_dict.get("ipv6")
                if ip_layer:
                    src = (ip_layer.get("ip_ip_src") or ip_layer.get("ip_src") or
                           ip_layer.get("ipv6_ipv6_src") or ip_layer.get("ipv6_src") or
                           ip_layer.get("ip.src") or ip_layer.get("ipv6.src"))
                    dst = (ip_layer.get("ip_ip_dst") or ip_layer.get("ip_dst") or
                           ip_layer.get("ipv6_ipv6_dst") or ip_layer.get("ipv6_dst") or
                           ip_layer.get("ip.dst") or ip_layer.get("ipv6.dst"))
                    
                    if isinstance(src, list):
                        src = src[0]
                    if isinstance(dst, list):
                        dst = dst[0]
                        
                    parsed.src_ip = str(src) if src else None
                    parsed.dst_ip = str(dst) if dst else None

                # 3. Robust Port & Transport Protocol Extraction
                if "tcp" in layers_dict:
                    tcp = layers_dict["tcp"]
                    sp = tcp.get("tcp_tcp_srcport") or tcp.get("tcp_srcport") or tcp.get("tcp.srcport")
                    dp = tcp.get("tcp_tcp_dstport") or tcp.get("tcp_dstport") or tcp.get("tcp.dstport")
                    parsed.src_port = int(sp[0] if isinstance(sp, list) else sp) if sp else None
                    parsed.dst_port = int(dp[0] if isinstance(dp, list) else dp) if dp else None
                    parsed.protocol = "TCP"

                    flags_raw = str(tcp.get("tcp_tcp_flags") or tcp.get("tcp_flags") or tcp.get("tcp.flags") or "0")
                    try:
                        flags_int = int(flags_raw, 16) if flags_raw.startswith("0x") else int(flags_raw)
                    except ValueError:
                        flags_int = 0

                    parsed.tcp_flags = {
                        "syn": bool(flags_int & 0x02),
                        "ack": bool(flags_int & 0x10),
                        "fin": bool(flags_int & 0x01),
                        "rst": bool(flags_int & 0x04),
                        "psh": bool(flags_int & 0x08),
                        "urg": bool(flags_int & 0x20),
                        "null": (flags_int == 0),
                    }

                elif "udp" in layers_dict:
                    udp = layers_dict["udp"]
                    sp = udp.get("udp_udp_srcport") or udp.get("udp_srcport") or udp.get("udp.srcport")
                    dp = udp.get("udp_udp_dstport") or udp.get("udp_dstport") or udp.get("udp.dstport")
                    parsed.src_port = int(sp[0] if isinstance(sp, list) else sp) if sp else None
                    parsed.dst_port = int(dp[0] if isinstance(dp, list) else dp) if dp else None
                    parsed.protocol = "UDP"
                elif "icmp" in layers_dict:
                    parsed.protocol = "ICMP"

                for lname in ("dns", "http", "tls", "ftp", "smtp", "ssl"):
                    if lname in layers_dict:
                        parsed.layers[lname] = _flatten_layer(layers_dict[lname])

                frame_raw = layers_dict.get("frame_raw")
                if frame_raw:
                    raw_hex = frame_raw[0] if isinstance(frame_raw, list) else str(frame_raw)
                    try:
                        parsed.raw_payload = bytes.fromhex(raw_hex)
                    except ValueError:
                        parsed.raw_payload = None

                yield parsed
        finally:
            if proc.stdout:
                proc.stdout.close()
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def _stream_scapy(self, max_packets: int) -> Iterator[ParsedPacket]:
        from scapy.all import PcapReader, IP, IPv6, TCP, UDP, ICMP, Raw

        count = 0
        with PcapReader(str(self.file_path)) as pcap_reader:
            for pkt in pcap_reader:
                count += 1
                if count > max_packets:
                    break

                ts = float(getattr(pkt, "time", 0.0))
                length = len(pkt)
                parsed = ParsedPacket(number=count, timestamp=ts, length=length)

                if IP in pkt:
                    parsed.src_ip = pkt[IP].src
                    parsed.dst_ip = pkt[IP].dst
                elif IPv6 in pkt:
                    parsed.src_ip = pkt[IPv6].src
                    parsed.dst_ip = pkt[IPv6].dst

                if TCP in pkt:
                    parsed.protocol = "TCP"
                    parsed.src_port = pkt[TCP].sport
                    parsed.dst_port = pkt[TCP].dport
                    flags = str(pkt[TCP].flags)
                    parsed.tcp_flags = {
                        "syn": "S" in flags,
                        "ack": "A" in flags,
                        "fin": "F" in flags,
                        "rst": "R" in flags,
                        "psh": "P" in flags,
                        "urg": "U" in flags,
                        "null": len(flags) == 0 or flags == "0",
                    }
                elif UDP in pkt:
                    parsed.protocol = "UDP"
                    parsed.src_port = pkt[UDP].sport
                    parsed.dst_port = pkt[UDP].dport
                elif ICMP in pkt:
                    parsed.protocol = "ICMP"

                if Raw in pkt:
                    parsed.raw_payload = bytes(pkt[Raw].load)

                yield parsed

    def get_packet_count(self) -> int:
        count = 0
        for _ in self.iter_packets():
            count += 1
        return count


