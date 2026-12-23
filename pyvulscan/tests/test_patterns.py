"""Guard rails for the design patterns used in the checks package."""
import inspect

from pyvulscan.checks import Check, CheckFactory, load_rules
from pyvulscan.checks.engine import RuleLibrary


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


def test_rule_library_is_singleton():
    assert RuleLibrary() is RuleLibrary()


def test_pipeline_facade_exposes_single_entry_point():
    from pyvulscan.pipeline import ScanPipeline
    assert callable(ScanPipeline.run)
