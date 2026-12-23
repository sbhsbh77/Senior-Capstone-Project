"""HTTP check strategies: hardening headers, banner disclosure, admin surface, listing."""
from __future__ import annotations

import re

from ..fingerprint import Fingerprint
from .base import Check, CheckContext, CheckHit
from .registry import CheckFactory

REQUIRED_HEADERS = {
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}


@CheckFactory.register
class MissingSecurityHeadersCheck(Check):
    """VULN-002: response lacks one of the hardening headers."""

    rule_id = "VULN-002"

    def applies(self, ctx: CheckContext, fp: Fingerprint) -> bool:
        return fp.service in ("http", "https") and bool(fp.headers)

    def inspect(self, ctx: CheckContext, fp: Fingerprint) -> CheckHit | None:
        missing = [label for key, label in REQUIRED_HEADERS.items() if key not in fp.headers]
        if fp.service == "https" and "strict-transport-security" not in fp.headers:
            missing.append("Strict-Transport-Security")
        if not missing:
            return None
        present = ", ".join(sorted(fp.headers.keys()))
        evidence = (
            f"GET / -> HTTP {fp.http_status}; missing {', '.join(missing)}. "
            f"Headers actually returned: {present}"
        )
        return CheckHit(evidence=evidence, confidence=1.0)


@CheckFactory.register
class VerboseBannerCheck(Check):
    """VULN-003: Server header discloses product and version."""

    rule_id = "VULN-003"

    def applies(self, ctx: CheckContext, fp: Fingerprint) -> bool:
        return bool(fp.headers.get("server")) and bool(fp.version)

    def inspect(self, ctx: CheckContext, fp: Fingerprint) -> CheckHit | None:
        server = fp.headers.get("server", "")
        evidence = f"Server header reads {server!r}, exposing {fp.product} {fp.version}"
        return CheckHit(evidence=evidence, confidence=0.95)


@CheckFactory.register
class AdminWithoutAuthCheck(Check):
    """VULN-005: /admin answers 200 without an authentication challenge."""

    rule_id = "VULN-005"

    def applies(self, ctx: CheckContext, fp: Fingerprint) -> bool:
        return fp.service in ("http", "https") and ctx.allow_active_probe

    def inspect(self, ctx: CheckContext, fp: Fingerprint) -> CheckHit | None:
        status, headers, body, _ = ctx.http_get(fp.port, "/admin", fp.service == "https")
        if status is None or status != 200:
            return None
        if "www-authenticate" in headers:
            return None
        snippet = " ".join(re.sub(r"<[^>]+>", " ", body).split())
        if len(snippet) > 90:
            snippet = snippet[:90].rstrip() + "…"
        evidence = f"GET /admin -> {status} with no WWW-Authenticate challenge; body: {snippet!r}"
        return CheckHit(evidence=evidence, confidence=0.85)


@CheckFactory.register
class DirectoryListingCheck(Check):
    """VULN-006: directory index page is browsable."""

    rule_id = "VULN-006"

    def applies(self, ctx: CheckContext, fp: Fingerprint) -> bool:
        return fp.service in ("http", "https") and ctx.allow_active_probe

    def inspect(self, ctx: CheckContext, fp: Fingerprint) -> CheckHit | None:
        status, headers, body, _ = ctx.http_get(fp.port, "/files/", fp.service == "https")
        if status is None or status != 200:
            return None
        lowered = body.lower()
        if "index of /" not in lowered and "directory listing for" not in lowered:
            return None
        return CheckHit(evidence="GET /files/ -> 200 with a browsable index page", confidence=0.9)
