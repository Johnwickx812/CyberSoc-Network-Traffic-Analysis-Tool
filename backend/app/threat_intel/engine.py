"""Threat intelligence orchestrator."""

from __future__ import annotations

import logging

from app.config import get_settings
from app.threat_intel.base import TIResult, ThreatIntelProvider
from app.threat_intel.providers import (
    AbuseIPDBProvider,
    AlienVaultOTXProvider,
    GreyNoiseProvider,
    ThreatFoxProvider,
    VirusTotalProvider,
)

logger = logging.getLogger(__name__)


class ThreatIntelEngine:
    def __init__(self):
        self.settings = get_settings()
        self.providers: list[ThreatIntelProvider] = [
            VirusTotalProvider(self.settings.virustotal_api_key),
            AbuseIPDBProvider(self.settings.abuseipdb_api_key),
            AlienVaultOTXProvider(self.settings.otx_api_key),
            ThreatFoxProvider(self.settings.threatfox_api_key),
            GreyNoiseProvider(self.settings.greynoise_api_key),
        ]

    @property
    def available_providers(self) -> list[str]:
        return [p.name for p in self.providers if p.available]

    async def enrich_iocs(self, iocs: dict, max_lookups: int = 20) -> dict:
        results: dict[str, dict] = {}
        lookups = 0

        all_iocs: list[tuple[str, str]] = []
        for ip in iocs.get("ips", [])[:10]:
            all_iocs.append((ip, "ip"))
        for domain in iocs.get("domains", [])[:10]:
            all_iocs.append((domain, "domain"))

        for ioc, ioc_type in all_iocs:
            if lookups >= max_lookups:
                break
            ioc_results = []
            for provider in self.providers:
                if not provider.available:
                    continue
                try:
                    result = await provider.lookup(ioc, ioc_type)
                    if result:
                        ioc_results.append({
                            "source": result.source,
                            "malicious": result.malicious,
                            "confidence": result.confidence,
                            "details": result.details,
                        })
                except Exception as exc:
                    logger.warning("TI lookup failed for %s via %s: %s", ioc, provider.name, exc)
            if ioc_results:
                malicious = any(r["malicious"] for r in ioc_results)
                avg_conf = sum(r["confidence"] for r in ioc_results) / len(ioc_results)
                results[ioc] = {
                    "ioc_type": ioc_type,
                    "malicious": malicious,
                    "confidence": round(avg_conf, 2),
                    "sources": ioc_results,
                }
            lookups += 1

        malicious_count = sum(1 for r in results.values() if r["malicious"])
        return {
            "results": results,
            "providers_used": self.available_providers,
            "total_checked": len(results),
            "malicious_count": malicious_count,
            "summary": (
                f"Checked {len(results)} IOCs across {len(self.available_providers)} provider(s). "
                f"{malicious_count} malicious indicator(s) found."
                if self.available_providers
                else "No threat intelligence API keys configured. Local analysis only."
            ),
        }
