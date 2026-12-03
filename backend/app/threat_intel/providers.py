"""Threat intelligence providers — VirusTotal, AbuseIPDB, and AlienVault OTX only."""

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
        endpoint_map = {"ip": "ip_addresses", "domain": "domains", "hash": "files", "url": "urls"}
        endpoint = endpoint_map.get(ioc_type)
        if not endpoint:
            return None
        import base64
        lookup_id = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=") if ioc_type == "url" else ioc
        url = f"https://www.virustotal.com/api/v3/{endpoint}/{lookup_id}"
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(url, headers={"x-apikey": self.api_key})
                if resp.status_code != 200:
                    logger.debug("VirusTotal lookup returned %s for %s", resp.status_code, ioc)
                    return None
                data = resp.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                total = sum(stats.values()) or 1
                return TIResult(
                    ioc=ioc, ioc_type=ioc_type,
                    malicious=(malicious + suspicious) > 0,
                    confidence=min((malicious + suspicious) / total, 1.0),
                    source=self.name,
                    details={
                        "malicious": malicious,
                        "suspicious": suspicious,
                        "total_engines": total,
                        "reputation": data.get("reputation"),
                    },
                )
        except Exception as exc:
            logger.debug("VirusTotal lookup failed for %s: %s", ioc, exc)
            return None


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
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(
                    url,
                    headers={"Key": self.api_key, "Accept": "application/json"},
                    params={"ipAddress": ioc, "maxAgeInDays": 90},
                )
                if resp.status_code != 200:
                    logger.debug("AbuseIPDB lookup returned %s for %s", resp.status_code, ioc)
                    return None
                data = resp.json().get("data", {})
                score = data.get("abuseConfidenceScore", 0)
                return TIResult(
                    ioc=ioc, ioc_type=ioc_type,
                    malicious=score >= 50,
                    confidence=score / 100,
                    source=self.name,
                    details={
                        "abuse_confidence_score": score,
                        "total_reports": data.get("totalReports", 0),
                        "country": data.get("countryCode"),
                        "usage_type": data.get("usageType"),
                        "isp": data.get("isp"),
                    },
                )
        except Exception as exc:
            logger.debug("AbuseIPDB lookup failed for %s: %s", ioc, exc)
            return None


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
        type_map = {"ip": "IPv4", "domain": "domain", "hash": "file", "url": "url"}
        section = type_map.get(ioc_type)
        if not section:
            return None
        url = f"https://otx.otx.alienvault.com/api/v1/indicators/{section}/{ioc}/general"
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(url, headers={"X-OTX-API-KEY": self.api_key})
                if resp.status_code != 200:
                    logger.debug("OTX lookup returned %s for %s", resp.status_code, ioc)
                    return None
                data = resp.json()
                pulse_info = data.get("pulse_info", {})
                pulse_count = pulse_info.get("count", 0)
                pulses = pulse_info.get("pulses", [])[:5]
                pulse_names = [p.get("name", "") for p in pulses if p.get("name")]
                return TIResult(
                    ioc=ioc, ioc_type=ioc_type,
                    malicious=pulse_count > 0,
                    confidence=min(pulse_count / 10, 1.0),
                    source=self.name,
                    details={
                        "pulse_count": pulse_count,
                        "pulse_names": pulse_names,
                        "reputation": data.get("reputation", 0),
                    },
                )
        except Exception as exc:
            logger.debug("OTX lookup failed for %s: %s", ioc, exc)
            return None


class URLHausProvider(ThreatIntelProvider):
    name = "URLHaus"

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key

    @property
    def available(self) -> bool:
        return True  # Public API available without auth

    async def lookup(self, ioc: str, ioc_type: str) -> TIResult | None:
        if ioc_type not in ("url", "domain", "ip"):
            return None
        url = "https://urlhaus-api.abuse.ch/v1/url/" if ioc_type == "url" else "https://urlhaus-api.abuse.ch/v1/host/"
        param_key = "url" if ioc_type == "url" else "host"
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.post(url, data={param_key: ioc})
                if resp.status_code != 200:
                    return None
                data = resp.json()
                query_status = data.get("query_status")
                is_malicious = query_status == "ok" and data.get("url_status") == "online"
                return TIResult(
                    ioc=ioc, ioc_type=ioc_type,
                    malicious=is_malicious or (query_status == "ok"),
                    confidence=0.9 if is_malicious else (0.5 if query_status == "ok" else 0.0),
                    source=self.name,
                    details={
                        "query_status": query_status,
                        "threat": data.get("threat"),
                        "tags": data.get("tags", []),
                    },
                )
        except Exception as exc:
            logger.debug("URLHaus lookup failed for %s: %s", ioc, exc)
            return None


class ThreatFoxProvider(ThreatIntelProvider):
    name = "ThreatFox"

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key

    @property
    def available(self) -> bool:
        return True  # Public API available without auth

    async def lookup(self, ioc: str, ioc_type: str) -> TIResult | None:
        url = "https://threatfox-api.abuse.ch/api/v1/"
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.post(url, json={"query": "search_ioc", "search_term": ioc})
                if resp.status_code != 200:
                    return None
                data = resp.json()
                query_status = data.get("query_status")
                is_found = query_status == "ok" and bool(data.get("data"))
                return TIResult(
                    ioc=ioc, ioc_type=ioc_type,
                    malicious=is_found,
                    confidence=0.85 if is_found else 0.0,
                    source=self.name,
                    details={
                        "query_status": query_status,
                        "findings_count": len(data.get("data", [])) if is_found else 0,
                    },
                )
        except Exception as exc:
            logger.debug("ThreatFox lookup failed for %s: %s", ioc, exc)
            return None


class MISPProvider(ThreatIntelProvider):
    name = "MISP"

    def __init__(self, api_key: str | None = None, misp_url: str | None = None):
        self.api_key = api_key
        self.misp_url = misp_url

    @property
    def available(self) -> bool:
        return bool(self.api_key and self.misp_url)

    async def lookup(self, ioc: str, ioc_type: str) -> TIResult | None:
        if not self.available or not self.misp_url:
            return None
        url = f"{self.misp_url.rstrip('/')}/attributes/restSearch"
        headers = {"Authorization": self.api_key, "Accept": "application/json", "Content-Type": "application/json"}
        try:
            from app.config import get_settings
            verify_ssl = get_settings().misp_verify_ssl
            async with httpx.AsyncClient(timeout=10, verify=verify_ssl) as client:
                resp = await client.post(url, headers=headers, json={"value": ioc})
                if resp.status_code != 200:
                    return None
                data = resp.json().get("response", {})
                attributes = data.get("Attribute", [])
                is_malicious = len(attributes) > 0
                return TIResult(
                    ioc=ioc, ioc_type=ioc_type,
                    malicious=is_malicious,
                    confidence=0.9 if is_malicious else 0.0,
                    source=self.name,
                    details={"attribute_count": len(attributes)},
                )
        except Exception as exc:
            logger.debug("MISP lookup failed for %s: %s", ioc, exc)
            return None

