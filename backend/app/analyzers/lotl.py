"""Living-off-the-Land (LotL), Stratum Crypto Mining, and Botnet C2 Detector."""

from __future__ import annotations

import logging
import re

from app.analyzers.base import ParsedPacket
from app.analyzers.findings import AnalystFinding, flow_label

logger = logging.getLogger(__name__)

# Living-off-the-land User-Agents & payload patterns
LOTL_UA_PATTERNS = [
    (re.compile(r"(?i)powershell"), "PowerShell Network Activity", "T1059.001"),
    (re.compile(r"(?i)certutil"), "Certutil File Download", "T1105"),
    (re.compile(r"(?i)bitsadmin"), "Bitsadmin Background Transfer", "T1197"),
    (re.compile(r"(?i)mshta"), "Mshta Remote Execution", "T1218.005"),
    (re.compile(r"(?i)wmic"), "WMIC Remote Utility Call", "T1047"),
]

STRATUM_PORTS = {3333, 4444, 5555, 7777, 8333, 14444}
STRATUM_KEYWORDS = [b"mining.subscribe", b"mining.authorize", b"eth_submitHashrate", b"stratum+tcp"]

IRC_PORTS = {6667, 6697, 7000}


class LotLDetector:
    """Detects Living-off-the-Land (LotL) tool usage, Cryptocurrency Mining, and IRC Botnet C2."""

    def analyze(self, packets: list[ParsedPacket], http_analysis: dict | None = None) -> list[AnalystFinding]:
        findings: list[AnalystFinding] = []

        # 1. Inspect HTTP requests for LotL User-Agents
        if http_analysis and "all_requests" in http_analysis:
            for req in http_analysis["all_requests"]:
                ua = req.get("user_agent", "")
                src = req.get("src", "unknown")
                dst = req.get("dst", "unknown")
                uri = req.get("uri", "")

                for pat, name, technique in LOTL_UA_PATTERNS:
                    if pat.search(ua):
                        findings.append(AnalystFinding(
                            finding=f"Living-off-the-Land (LotL) Binary Detected: {name}",
                            category="lotl_activity",
                            evidence=[
                                f"User-Agent header matched native OS utility: {ua}",
                                f"Target URI: {uri[:100]}",
                            ],
                            flows_involved=[flow_label(src, dst, 80)],
                            ioc_references=[src],
                            confidence="High Confidence",
                            analyst_explanation=(
                                f"Host {src} initiated HTTP traffic using built-in operating system binary ({name}). "
                                f"Attackers commonly leverage native binaries to evade security controls and download payloads."
                            ),
                            mitre_techniques=[technique],
                            correlated_indicators=["lotl_user_agent"],
                            rule_id="LOTL_BIN_UA_V1",
                            rule_version="1.0",
                            detection_type="SIGNATURE",
                            confidence_score=80,
                            limitations="Administrative utilities (e.g. bitsadmin, wmic) are frequently run by systems management agents."
                        ))

        # 2. Inspect raw packet payloads for Stratum mining & IRC Botnet traffic
        stratum_hosts: set[str] = set()
        irc_flows: set[str] = set()

        for pkt in packets:
            if not pkt.raw_payload or not pkt.src_ip or not pkt.dst_ip:
                continue

            payload = pkt.raw_payload

            # Stratum protocol check
            if pkt.dst_port in STRATUM_PORTS or any(kw in payload for kw in STRATUM_KEYWORDS):
                if pkt.src_ip not in stratum_hosts:
                    stratum_hosts.add(pkt.src_ip)
                    findings.append(AnalystFinding(
                        finding="Cryptocurrency Mining Traffic (Stratum Protocol)",
                        category="crypto_mining",
                        evidence=[
                            f"Stratum JSON-RPC mining protocol payload detected on port {pkt.dst_port}",
                            f"Source host: {pkt.src_ip} -> Pool destination: {pkt.dst_ip}",
                        ],
                        flows_involved=[flow_label(pkt.src_ip, pkt.dst_ip, pkt.dst_port)],
                        ioc_references=[pkt.dst_ip],
                        confidence="High Confidence",
                        analyst_explanation=(
                            f"Host {pkt.src_ip} established Stratum protocol communications with {pkt.dst_ip}. "
                            f"This indicates unauthorized cryptocurrency mining activity or coinminer malware infection."
                        ),
                        mitre_techniques=["T1496"],
                        correlated_indicators=["stratum_protocol_matched"],
                        rule_id="CRYPTO_MINING_V2",
                        rule_version="2.0",
                        detection_type="SIGNATURE",
                        confidence_score=95,
                        limitations="JSON-RPC structures resemble mining protocols but could belong to custom applications."
                    ))

            # IRC Botnet check
            if pkt.dst_port in IRC_PORTS and (b"NICK " in payload or b"JOIN #" in payload or b"PRIVMSG " in payload):
                flow = flow_label(pkt.src_ip, pkt.dst_ip, pkt.dst_port)
                if flow not in irc_flows:
                    irc_flows.add(flow)
                    findings.append(AnalystFinding(
                        finding="Potential IRC Botnet C2 Communication",
                        category="botnet_activity",
                        evidence=[
                            f"IRC protocol command (NICK/JOIN/PRIVMSG) detected on port {pkt.dst_port}",
                            f"Source host: {pkt.src_ip} -> Destination: {pkt.dst_ip}",
                        ],
                        flows_involved=[flow],
                        ioc_references=[pkt.dst_ip],
                        confidence="High Confidence",
                        analyst_explanation=(
                            f"Host {pkt.src_ip} sent IRC protocol commands to {pkt.dst_ip}. "
                            f"Legacy botnets (e.g. Mirai variants, IRC trojans) use IRC servers for centralized command and control."
                        ),
                        mitre_techniques=["T1071.001"],
                        correlated_indicators=["irc_protocol_command"],
                        rule_id="IRC_BOTNET_V1",
                        rule_version="1.0",
                        detection_type="SIGNATURE",
                        confidence_score=90,
                        limitations="Chat tools or developer connections run similar IRC parameters."
                    ))

        return findings
