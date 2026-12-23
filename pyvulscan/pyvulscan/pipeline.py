"""ScanPipeline: Facade that hides the whole scan workflow behind one method."""
from __future__ import annotations

from .checks import load_rules, run_checks
from .fingerprint import fingerprint_host
from .models import ScanReport, now_iso
from .portscan import DEFAULT_PORTS, scan
from .scoring import grade, host_score, summarize


class ScanPipeline:
    """Facade Pattern: target in -> ScanReport out.

    Hides scope guard -> port scan -> fingerprint -> checks -> scoring
    so the CLI only calls ``run()`` and never touches the stages.
    """

    def __init__(self, target: str, ports=None, *, timeout: float = 0.8,
                 workers: int = 64, allow_active_probe: bool = True,
                 show_closed: bool = False, rules_path=None):
        self.target = target
        self.ports = list(ports) if ports else list(DEFAULT_PORTS)
        self.timeout = timeout
        self.workers = workers
        self.allow_active_probe = allow_active_probe
        self.show_closed = show_closed
        self.rules_path = rules_path

    def run(self) -> ScanReport:
        started = now_iso()
        results = scan(self.target, ports=self.ports, workers=self.workers,
                       timeout=self.timeout, show_closed=self.show_closed)
        open_ports = [r for r in results if r.status == "open"]
        fingerprints = fingerprint_host(self.target, open_ports)
        rules = load_rules(self.rules_path)
        findings = run_checks(self.target, fingerprints, rules,
                              allow_active_probe=self.allow_active_probe)
        score = host_score(findings)
        letter = grade(score, findings)
        return ScanReport(
            target=self.target,
            started_at=started,
            finished_at=now_iso(),
            ports=[r.to_dict() for r in results],
            fingerprints=[fp.to_dict() for fp in fingerprints],
            findings=findings,
            score=score,
            grade=letter,
            summary=summarize(findings),
        )
