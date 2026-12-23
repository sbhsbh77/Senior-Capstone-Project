"""Abstract Check base class (Strategy pattern + Template Method)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from ..fingerprint import Fingerprint, _http_request


@dataclass
class CheckHit:
    evidence: str
    confidence: float = 0.9


@dataclass
class CheckContext:
    host: str
    allow_active_probe: bool = True

    def http_get(self, port: int, path: str, use_tls: bool = False):
        return _http_request(self.host, port, path, use_tls)


class Check(ABC):
    """One security rule = one Strategy object.

    ``run`` is a Template Method: it applies the cheap precondition
    (``applies``) and then delegates the real work to ``inspect``.
    Subclasses only override ``applies`` / ``inspect`` and set ``rule_id``.
    """

    rule_id: str = ""

    @abstractmethod
    def applies(self, ctx: CheckContext, fp: Fingerprint) -> bool:
        """Cheap precondition: is this rule relevant for this fingerprint?"""

    @abstractmethod
    def inspect(self, ctx: CheckContext, fp: Fingerprint) -> CheckHit | None:
        """Return a hit with evidence, or None when the weakness is absent."""

    def run(self, ctx: CheckContext, fp: Fingerprint) -> CheckHit | None:
        if not self.applies(ctx, fp):
            return None
        return self.inspect(ctx, fp)
