"""CheckFactory: creates Check strategies by rule id.

New pattern in one line:
    ``@CheckFactory.register`` on a new Check subclass + one entry in rules.json.
The engine itself never has to change (Open/Closed Principle).
"""
from __future__ import annotations

from typing import Iterable

from .base import Check


class CheckFactory:
    """Factory Pattern: rule id in -> Check Strategy instance out."""

    _classes: dict[str, type[Check]] = {}

    @classmethod
    def register(cls, check_cls: type[Check]) -> type[Check]:
        if not check_cls.rule_id:
            raise ValueError(f"{check_cls.__name__} is missing a rule_id")
        cls._classes[check_cls.rule_id] = check_cls
        return check_cls

    @classmethod
    def rule_ids(cls) -> set[str]:
        return set(cls._classes)

    @classmethod
    def create(cls, rule_id: str) -> Check:
        return cls._classes[rule_id]()

    @classmethod
    def create_all(cls, rule_ids: Iterable[str] | None = None) -> list[Check]:
        ids = cls._classes.keys() if rule_ids is None else rule_ids
        return [cls._classes[i]() for i in ids if i in cls._classes]
