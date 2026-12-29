"""Rule-driven check engine: rules live in data/rules.json, logic lives in checks/."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from ..fingerprint import Fingerprint
from ..models import Finding
from .base import CheckContext
from .registry import CheckFactory

RULES_PATH = Path(__file__).resolve().parent.parent / "data" / "rules.json"


class RuleLibrary:
    """Per-path Singleton cache: each rules file is parsed once and shared.

    The cached document is private (``_data``).  Properties return deep copies
    so a caller cannot accidentally mutate rule metadata for later scans.
    """

    _instances: dict[Path, "RuleLibrary"] = {}

    def __new__(cls, path: Path | str | None = None) -> "RuleLibrary":
        p = (Path(path) if path else RULES_PATH).resolve()
        if p not in cls._instances:
            inst = super().__new__(cls)
            with open(p, encoding="utf-8") as fh:
                inst._data = json.load(fh)
            cls._instances[p] = inst
        return cls._instances[p]

    @property
    def rules(self) -> list[dict]:
        return copy.deepcopy(self._data["rules"])

    @property
    def severities(self) -> dict:
        return copy.deepcopy(self._data["severities"])

    def snapshot(self) -> dict:
        """Return a caller-owned copy of the cached rules document."""
        return copy.deepcopy(self._data)


def load_rules(path: Path | str | None = None) -> dict:
    return RuleLibrary(path).snapshot()


def run_checks(host: str, fingerprints: list[Fingerprint],
               rules: dict | None = None,
               allow_active_probe: bool = True) -> list[Finding]:
    rules = rules or load_rules()
    severity_weight = rules["severities"]
    rule_map = {r["id"]: r for r in rules["rules"]}
    ctx = CheckContext(host=host, allow_active_probe=allow_active_probe)

    # Factory hands out one Strategy object per rule that has metadata.
    checks = CheckFactory.create_all(rule_map.keys())

    findings: list[Finding] = []
    for fp in fingerprints:
        for check in checks:
            rule = rule_map[check.rule_id]
            try:
                hit = check.run(ctx, fp)
            except Exception:                 # a broken check must not kill the scan
                continue
            if not hit:
                continue
            findings.append(Finding(
                rule_id=check.rule_id,
                title=rule["title"],
                severity=rule["severity"],
                score=float(severity_weight[rule["severity"]]),
                port=fp.port,
                service=fp.service,
                product=fp.product,
                version=fp.version,
                evidence=hit.evidence,
                remediation=rule["remediation"],
                references=rule.get("references", []),
                confidence=hit.confidence,
                category=rule.get("category", ""),
            ))

    findings.sort(key=lambda f: (-f.score, f.port or 0))
    return findings
