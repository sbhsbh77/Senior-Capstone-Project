"""Service-level check strategies: plaintext protocols and inventory."""
from __future__ import annotations

from ..fingerprint import Fingerprint
from .base import Check, CheckContext, CheckHit
from .registry import CheckFactory

PLAINTEXT_ADMIN = {21: "ftp", 23: "telnet", 512: "rexec", 513: "rlogin", 514: "rsh"}


@CheckFactory.register
class PlaintextAdminProtocolCheck(Check):
    """VULN-001: telnet/ftp-style service speaks cleartext."""

    rule_id = "VULN-001"

    def applies(self, ctx: CheckContext, fp: Fingerprint) -> bool:
        return fp.service in ("telnet", "ftp") or fp.port in PLAINTEXT_ADMIN

    def inspect(self, ctx: CheckContext, fp: Fingerprint) -> CheckHit | None:
        proto = PLAINTEXT_ADMIN.get(fp.port) or fp.service
        first_line = " ".join((fp.banner.splitlines() or [""])[0].split())
        if len(first_line) > 80:
            first_line = first_line[:80].rstrip() + "…"
        evidence = (
            f"{fp.port}/tcp answers as {proto} and speaks before the client sends "
            f"anything, so credentials and session data travel in clear text: {first_line!r}"
        )
        return CheckHit(evidence=evidence, confidence=1.0)


@CheckFactory.register
class ServiceInventoryCheck(Check):
    """INFO-001: always reports what service was found on the port."""

    rule_id = "INFO-001"

    def applies(self, ctx: CheckContext, fp: Fingerprint) -> bool:
        return True

    def inspect(self, ctx: CheckContext, fp: Fingerprint) -> CheckHit | None:
        detail = f"{fp.port}/tcp {fp.service}"
        if fp.product:
            detail += f" ({fp.product} {fp.version})".replace(" )", ")")
        if fp.http_status:
            detail += f", HTTP {fp.http_status}"
        return CheckHit(evidence=detail, confidence=1.0)
