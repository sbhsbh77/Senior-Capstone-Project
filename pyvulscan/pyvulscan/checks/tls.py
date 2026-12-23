"""TLS configuration check strategy."""
from __future__ import annotations

from ..fingerprint import Fingerprint
from .base import Check, CheckContext, CheckHit
from .registry import CheckFactory

WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}
WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES_", "NULL", "EXPORT", "MD5")


@CheckFactory.register
class WeakTlsCheck(Check):
    """VULN-004: old protocol version or weak cipher suite accepted."""

    rule_id = "VULN-004"

    def applies(self, ctx: CheckContext, fp: Fingerprint) -> bool:
        return bool((fp.tls or {}).get("version"))

    def inspect(self, ctx: CheckContext, fp: Fingerprint) -> CheckHit | None:
        info = fp.tls or {}
        version = info.get("version", "")
        cipher = info.get("cipher", "")
        problems = []
        if version in WEAK_PROTOCOLS:
            problems.append(f"negotiated {version}")
        if any(tok in cipher.upper() for tok in WEAK_CIPHER_TOKENS):
            problems.append(f"cipher {cipher}")
        if not problems:
            return None
        evidence = (
            f"{fp.port}/tcp TLS handshake succeeded with "
            + " and ".join(problems)
            + "; certificate was not validated (self-signed/internal PKI likely)"
        )
        return CheckHit(evidence=evidence, confidence=0.9)
