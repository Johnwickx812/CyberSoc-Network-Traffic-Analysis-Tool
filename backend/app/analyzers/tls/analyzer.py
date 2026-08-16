"""TLS/HTTPS analysis module. Extracts metadata and analyzes ciphers/certificates."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from app.analyzers.base import PacketCaptureReader, ParsedPacket

logger = logging.getLogger(__name__)

WEAK_CIPHERS = {"RC4", "DES", "3DES", "NULL", "EXPORT", "MD5"}


@dataclass
class TLSAnalysis:
    sni_list: list[str] = field(default_factory=list)
    certificates: list[dict] = field(default_factory=list)
    expired_certificates: list[dict] = field(default_factory=list)
    self_signed_certificates: list[dict] = field(default_factory=list)
    weak_encryption: list[dict] = field(default_factory=list)
    tls_sessions: list[dict] = field(default_factory=list)
    suspicious_encrypted_traffic: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "sni_list": sorted(set(self.sni_list)),
            "certificates": self.certificates[:100],
            "expired_certificates": self.expired_certificates,
            "self_signed_certificates": self.self_signed_certificates,
            "weak_encryption": self.weak_encryption,
            "tls_sessions": self.tls_sessions[:200],
            "suspicious_encrypted_traffic": self.suspicious_encrypted_traffic,
            "summary": self.summary,
            "total_sni": len(set(self.sni_list)),
            "total_certificates": len(self.certificates),
        }


class TLSAnalyzer:
    def analyze(self, file_path: Path, packets: list[ParsedPacket] | None = None) -> TLSAnalysis:
        if packets is None:
            packets = list(PacketCaptureReader(file_path).iter_packets())

        result = TLSAnalysis()
        seen_certs: set[str] = set()

        for pkt in packets:
            tls = pkt.layers.get("tls") or pkt.layers.get("ssl")
            if not tls:
                continue

            sni = tls.get("handshake_extensions_server_name") or tls.get("tls_handshake_extensions_server_name")
            version = tls.get("handshake_version") or tls.get("tls_handshake_version") or tls.get("version")
            alpn = tls.get("handshake_extensions_alpn_str") or tls.get("tls_handshake_extensions_alpn_str") or tls.get("extensions_alpn_str")
            ja3 = tls.get("handshake_ja3") or tls.get("tls_handshake_ja3") or tls.get("ja3")
            ja4 = tls.get("handshake_ja4") or tls.get("tls_handshake_ja4") or tls.get("ja4")

            if sni:
                result.sni_list.append(str(sni))
                result.tls_sessions.append({
                    "timestamp": pkt.timestamp,
                    "sni": str(sni),
                    "src": pkt.src_ip,
                    "dst": pkt.dst_ip,
                    "dst_port": pkt.dst_port,
                    "version": str(version or "Unknown"),
                    "alpn": str(alpn or "Unknown"),
                    "ja3": str(ja3 or "Unknown"),
                    "ja4": str(ja4 or "Unknown"),
                })

            issuer = tls.get("handshake_certificate_issuer") or tls.get("x509af_issuer")
            subject = tls.get("handshake_certificate_subject") or tls.get("x509af_subject")
            not_before = tls.get("x509af_not_before") or tls.get("handshake_certificate_not_before")
            not_after = tls.get("x509af_not_after") or tls.get("handshake_certificate_not_after")
            cipher = tls.get("handshake_ciphersuite") or tls.get("tls_handshake_ciphersuite")

            if issuer or subject:
                cert_key = f"{issuer}|{subject}"
                if cert_key not in seen_certs:
                    seen_certs.add(cert_key)
                    cert_info = {
                        "issuer": str(issuer or ""),
                        "subject": str(subject or ""),
                        "not_before": str(not_before or ""),
                        "not_after": str(not_after or ""),
                    }
                    result.certificates.append(cert_info)

                    if issuer and subject and str(issuer) == str(subject):
                        result.self_signed_certificates.append({
                            **cert_info,
                            "reason": "Self-signed certificate observed (this is an observation, not a maliciousness verdict)",
                        })
                        result.suspicious_encrypted_traffic.append({
                            "type": "self_signed_cert",
                            "subject": str(subject),
                            "src": pkt.src_ip,
                            "dst": pkt.dst_ip,
                            "reason": "Self-signed certificate (active signal, requires correlation check)",
                        })

                    if not_after:
                        try:
                            expiry = datetime.strptime(str(not_after)[:20], "%b %d %H:%M:%S %Y")
                            if expiry < datetime.utcnow():
                                result.expired_certificates.append({
                                    **cert_info,
                                    "reason": "Certificate expired",
                                })
                        except ValueError:
                            pass

            if cipher:
                cipher_str = str(cipher).upper()
                for weak in WEAK_CIPHERS:
                    if weak in cipher_str:
                        result.weak_encryption.append({
                            "cipher": cipher_str,
                            "src": pkt.src_ip,
                            "dst": pkt.dst_ip,
                            "reason": f"Weak cipher: {weak}",
                        })
                        break

        result.summary = {
            "unique_sni_count": len(set(result.sni_list)),
            "certificate_count": len(result.certificates),
            "expired_count": len(result.expired_certificates),
            "self_signed_count": len(result.self_signed_certificates),
            "weak_cipher_count": len(result.weak_encryption),
        }
        return result
