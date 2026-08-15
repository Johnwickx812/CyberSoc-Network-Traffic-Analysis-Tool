"""Threat intelligence provider implementations."""

from __future__ import annotations

import logging

import httpx

from app.threat_intel.base import TIResult, ThreatIntelProvider

logger = logging.getLogger(__name__)


class VirusTotalProvider(ThreatIntelProvider):
    name = "VirusTotal"

    def __init__(self, api_key: str | None):
        self.api_key = api_key

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    async def lookup(self, ioc: str, ioc_type: str) -> TIResult | None:
        if not self.api_key:
            return None
        endpoint_map = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}
        endpoint = endpoint_map.get(ioc_type, "domains")
        url = f"https://www.virustotal.com/api/v3/{endpoint}/{ioc}"
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(url, headers={"x-apikey": self.api_key})
            if resp.status_code != 200:
                return None
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            total = sum(stats.values()) or 1
            return TIResult(
                ioc=ioc, ioc_type=ioc_type, malicious=malicious > 0,
                confidence=min(malicious / total, 1.0), source=self.name,
                details={"malicious": malicious, "total_engines": total, "stats": stats},
            )


class AbuseIPDBProvider(ThreatIntelProvider):
    name = "AbuseIPDB"

    def __init__(self, api_key: str | None):
        self.api_key = api_key

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    async def lookup(self, ioc: str, ioc_type: str) -> TIResult | None:
        if not self.api_key or ioc_type != "ip":
            return None
        url = "https://api.abuseipdb.com/api/v2/check"
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(
                url, headers={"Key": self.api_key, "Accept": "application/json"},
                params={"ipAddress": ioc, "maxAgeInDays": 90},
            )
            if resp.status_code != 200:
                return None
            data = resp.json().get("data", {})
            score = data.get("abuseConfidenceScore", 0)
            return TIResult(
                ioc=ioc, ioc_type=ioc_type, malicious=score > 50,
                confidence=score / 100, source=self.name,
                details={"abuse_score": score, "total_reports": data.get("totalReports", 0)},
            )


class AlienVaultOTXProvider(ThreatIntelProvider):
    name = "AlienVault OTX"

    def __init__(self, api_key: str | None):
        self.api_key = api_key

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    async def lookup(self, ioc: str, ioc_type: str) -> TIResult | None:
        if not self.api_key:
            return None
        type_map = {"ip": "IPv4", "domain": "domain", "hash": "file"}
        section = type_map.get(ioc_type, "domain")
        url = f"https://otx.otx.alienvault.com/api/v1/indicators/{section}/{ioc}/general"
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(url, headers={"X-OTX-API-KEY": self.api_key})
            if resp.status_code != 200:
                return None
            data = resp.json()
            pulse_count = data.get("pulse_info", {}).get("count", 0)
            return TIResult(
                ioc=ioc, ioc_type=ioc_type, malicious=pulse_count > 0,
                confidence=min(pulse_count / 10, 1.0), source=self.name,
                details={"pulse_count": pulse_count},
            )


class ThreatFoxProvider(ThreatIntelProvider):
    name = "ThreatFox"

    def __init__(self, api_key: str | None):
        self.api_key = api_key

    @property
    def available(self) -> bool:
        return True  # ThreatFox has a public API

    async def lookup(self, ioc: str, ioc_type: str) -> TIResult | None:
        url = "https://threatfox-api.abuse.ch/api/v1/"
        payload = {"query": "search_ioc", "search_term": ioc}
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(url, json=payload)
            if resp.status_code != 200:
                return None
            data = resp.json().get("data", [])
            if not data:
                return TIResult(ioc=ioc, ioc_type=ioc_type, malicious=False, confidence=0.0,
                                source=self.name, details={"found": False})
            return TIResult(
                ioc=ioc, ioc_type=ioc_type, malicious=True,
                confidence=0.8, source=self.name,
                details={"entries": len(data), "malware": data[0].get("malware_printable", "")},
            )


class GreyNoiseProvider(ThreatIntelProvider):
    name = "GreyNoise"

    def __init__(self, api_key: str | None):
        self.api_key = api_key

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    async def lookup(self, ioc: str, ioc_type: str) -> TIResult | None:
        if not self.api_key or ioc_type != "ip":
            return None
        url = f"https://api.greynoise.io/v3/community/{ioc}"
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(url, headers={"key": self.api_key})
            if resp.status_code != 200:
                return None
            data = resp.json()
            noise = data.get("noise", False)
            return TIResult(
                ioc=ioc, ioc_type=ioc_type, malicious=noise,
                confidence=0.7 if noise else 0.1, source=self.name,
                details={"noise": noise, "classification": data.get("classification", "")},
            )
