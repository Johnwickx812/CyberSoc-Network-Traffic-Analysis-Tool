"""Threat intelligence orchestrator — VT, AbuseIPDB, OTX, URLHaus, ThreatFox, MISP, and Local Offline DB."""

from __future__ import annotations

import logging

from app.config import get_settings
from app.threat_intel.offline_intel import OfflineIntelProvider
from app.threat_intel.providers import (
    AbuseIPDBProvider,
    AlienVaultOTXProvider,
    MISPProvider,
    ThreatFoxProvider,
    URLHausProvider,
    VirusTotalProvider,
)

logger = logging.getLogger(__name__)


import asyncio
import time

_TI_CACHE: dict[str, tuple[float, list[dict]]] = {}


class ThreatIntelEngine:
    def __init__(self):
        self.settings = get_settings()
        self.providers = [
            OfflineIntelProvider(),
            VirusTotalProvider(self.settings.virustotal_api_key),
            AbuseIPDBProvider(self.settings.abuseipdb_api_key),
            AlienVaultOTXProvider(self.settings.otx_api_key),
            URLHausProvider(),
            ThreatFoxProvider(),
            MISPProvider(
                getattr(self.settings, "misp_api_key", None),
                getattr(self.settings, "misp_url", None)
            ),
        ]

    @property
    def available_providers(self) -> list[str]:
        return [p.name for p in self.providers if p.available]

    async def _lookup_provider_safe(self, provider, ioc: str, ioc_type: str) -> dict | None:
        if not provider.available:
            return None
        try:
            res = await asyncio.wait_for(provider.lookup(ioc, ioc_type), timeout=2.0)
            if res:
                return {
                    "source": res.source,
                    "malicious": res.malicious,
                    "confidence": res.confidence,
                    "details": res.details,
                }
        except Exception as exc:
            logger.debug("TI lookup skipped for %s on %s: %s", ioc, provider.name, exc)
        return None

    async def _enrich_single_ioc(self, ioc: str, ioc_type: str) -> tuple[str, dict | None]:
        cache_key = f"{ioc_type}:{ioc}"
        now = time.time()
        ttl = 604800.0 if ioc_type == "hash" else 86400.0

        if cache_key in _TI_CACHE:
            ts, cached_results = _TI_CACHE[cache_key]
            if now - ts < ttl:
                if cached_results:
                    malicious = any(r["malicious"] for r in cached_results)
                    avg_conf = sum(r["confidence"] for r in cached_results) / len(cached_results)
                    return ioc, {
                        "ioc_type": ioc_type,
                        "malicious": malicious,
                        "confidence": round(avg_conf, 2),
                        "sources": cached_results,
                        "assessment": (
                            "Flagged by threat intelligence — verify before blocking"
                            if malicious else "No malicious reputation found"
                        ),
                    }
                return ioc, None

        tasks = [self._lookup_provider_safe(p, ioc, ioc_type) for p in self.providers]
        results_list = await asyncio.gather(*tasks)
        ioc_results = [r for r in results_list if r is not None]

        _TI_CACHE[cache_key] = (now, ioc_results)

        if ioc_results:
            malicious = any(r["malicious"] for r in ioc_results)
            avg_conf = sum(r["confidence"] for r in ioc_results) / len(ioc_results)
            return ioc, {
                "ioc_type": ioc_type,
                "malicious": malicious,
                "confidence": round(avg_conf, 2),
                "sources": ioc_results,
                "assessment": (
                    "Flagged by threat intelligence — verify before blocking"
                    if malicious else "No malicious reputation found"
                ),
            }
        return ioc, None

    async def enrich_iocs(self, iocs: dict, max_lookups: int = 30) -> dict:
        results: dict[str, dict] = {}
        all_iocs: list[tuple[str, str]] = []

        for ip in iocs.get("ips", [])[:15]:
            all_iocs.append((ip, "ip"))
        for domain in iocs.get("domains", [])[:15]:
            all_iocs.append((domain, "domain"))
        for url in iocs.get("urls", [])[:10]:
            all_iocs.append((url, "url"))
        for h in iocs.get("hashes", {}).get("sha256", [])[:5]:
            all_iocs.append((h, "hash"))
        for ua in iocs.get("user_agents", [])[:5]:
            all_iocs.append((ua, "user_agent"))

        targets = all_iocs[:max_lookups]
        ioc_tasks = [self._enrich_single_ioc(ioc, ioc_type) for ioc, ioc_type in targets]
        res_pairs = await asyncio.gather(*ioc_tasks)

        for ioc, data in res_pairs:
            if data:
                results[ioc] = data

        malicious_count = sum(1 for r in results.values() if r["malicious"])
        providers = self.available_providers
        return {
            "results": results,
            "providers_configured": providers,
            "providers_used": providers,
            "total_checked": len(results),
            "malicious_count": malicious_count,
            "summary": (
                f"Checked {len(results)} IOC(s) using {', '.join(providers)}. "
                f"{malicious_count} indicator(s) returned suspicious/malicious reputation."
                if providers and results
                else "Threat intelligence lookup complete."
            ),
        }

