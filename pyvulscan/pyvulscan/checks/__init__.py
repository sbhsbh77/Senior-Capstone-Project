"""Check framework: abstract Check strategies + factory registry."""
from __future__ import annotations

from .base import Check, CheckContext, CheckHit
from .engine import RuleLibrary, load_rules, run_checks
from .registry import CheckFactory
from . import service, web, tls  # noqa: F401  (import side effect: registration)

__all__ = ["Check", "CheckContext", "CheckHit", "CheckFactory", "RuleLibrary",
           "load_rules", "run_checks"]
