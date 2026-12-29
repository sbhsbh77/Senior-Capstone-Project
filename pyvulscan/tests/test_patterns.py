"""Tests that hold the design-pattern claims in docs/design-patterns.md."""
import inspect
import json
import time

import pytest

from labs.weak_target import start_telnet_stub, start_web
from pyvulscan.checks import Check, CheckContext, CheckFactory, CheckHit, load_rules
from pyvulscan.checks.engine import RuleLibrary
from pyvulscan.fingerprint import Fingerprint
from pyvulscan.models import ScanReport
from pyvulscan.pipeline import ScanPipeline


def _check_without_registration(rule_id="TEST-001"):
    class DummyCheck(Check):
        pass

    DummyCheck.rule_id = rule_id
    return DummyCheck


def test_checks_are_strategy_subclasses_of_abstract_check():
    assert inspect.isabstract(Check)
    classes = list(CheckFactory._classes.values())
    assert len(classes) == len(load_rules()["rules"]) == 7
    for cls in classes:
        assert issubclass(cls, Check)
        assert cls.rule_id


def test_factory_creates_one_strategy_per_rule():
    checks = CheckFactory.create_all()
    assert len(checks) == 7
    assert {c.rule_id for c in checks} == set(CheckFactory.rule_ids())


def test_template_method_runs_applies_before_inspect():
    calls = []

    class RecordingCheck(Check):
        rule_id = "TEST-RECORDING"

        def applies(self, ctx, fp):
            calls.append("applies")
            return fp.port == 1234

        def inspect(self, ctx, fp):
            calls.append("inspect")
            return CheckHit(evidence="matched")

    check = RecordingCheck()
    ctx = CheckContext(host="127.0.0.1", allow_active_probe=False)

    assert check.run(ctx, Fingerprint(port=80)) is None
    assert calls == ["applies"]

    calls.clear()
    hit = check.run(ctx, Fingerprint(port=1234))
    assert hit == CheckHit(evidence="matched")
    assert calls == ["applies", "inspect"]


def test_factory_rejects_duplicate_rule_id():
    duplicate = _check_without_registration("VULN-001")
    with pytest.raises(ValueError, match="Duplicate check registration"):
        CheckFactory.register(duplicate)
    assert CheckFactory._classes["VULN-001"] is not duplicate


def test_factory_rejects_non_check_registration():
    class NotACheck:
        rule_id = "TEST-NOT-A-CHECK"

    with pytest.raises(TypeError, match="Check subclass"):
        CheckFactory.register(NotACheck)


def test_factory_rejects_missing_rule_id():
    missing = _check_without_registration("")
    with pytest.raises(ValueError, match="missing a rule_id"):
        CheckFactory.register(missing)


def test_factory_unknown_rule_id_raises_clear_error():
    with pytest.raises(ValueError, match="Unknown rule id"):
        CheckFactory.create("NO-SUCH-RULE")
    assert [c.rule_id for c in CheckFactory.create_all(["VULN-001", "NO-SUCH-RULE"])] == ["VULN-001"]


def test_rule_library_is_singleton_per_resolved_path(tmp_path):
    assert RuleLibrary() is RuleLibrary()

    other = tmp_path / "rules.json"
    other.write_text(json.dumps(load_rules()), encoding="utf-8")
    first = RuleLibrary(other)
    assert first is RuleLibrary(str(other))
    assert first is not RuleLibrary()


def test_rule_library_returns_copies_protected_from_mutation():
    rules = load_rules()
    count = len(rules["rules"])
    rules["rules"].clear()
    rules["severities"]["high"] = -1

    fresh = load_rules()
    assert len(fresh["rules"]) == count
    assert fresh["severities"]["high"] == 8.0

    library = RuleLibrary()
    library.rules.clear()
    library.severities["high"] = -1
    assert len(library.rules) == count
    assert library.severities["high"] == 8.0


def test_pipeline_facade_returns_a_complete_scan_report():
    httpd = start_web(port=0)
    telnet = start_telnet_stub(port=0)
    ports = [httpd.server_address[1], telnet.getsockname()[1]]
    try:
        time.sleep(0.5)
        report = ScanPipeline(
            "127.0.0.1",
            ports,
            timeout=1.0,
        ).run()
    finally:
        httpd.shutdown()
        telnet.close()

    assert isinstance(report, ScanReport)
    ids = {finding.rule_id for finding in report.findings}
    assert {"VULN-001", "VULN-002", "VULN-003", "VULN-005", "VULN-006"} <= ids
    assert report.score == 8.4
    assert report.grade == "D"
    assert report.summary["total"] == len(report.findings)
