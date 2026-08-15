"""Pluggable threat intelligence base."""

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class TIResult:
    ioc: str
    ioc_type: str
    malicious: bool
    confidence: float
    source: str
    details: dict


class ThreatIntelProvider(ABC):
    name: str = "base"

    @abstractmethod
    async def lookup(self, ioc: str, ioc_type: str) -> TIResult | None:
        ...

    @property
    def available(self) -> bool:
        return False
