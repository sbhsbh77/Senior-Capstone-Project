# PyVulScan — design patterns

The scanner is built around four GoF design patterns plus the SOLID principles
they support. The class diagram below is the one to show in the presentation.

```mermaid
classDiagram
    class Check {
        <<abstract>>
        +str rule_id
        +applies(ctx, fp) bool
        +inspect(ctx, fp) CheckHit|None
        +run(ctx, fp) CheckHit|None
    }
    class MissingSecurityHeadersCheck
    class VerboseBannerCheck
    class AdminWithoutAuthCheck
    class DirectoryListingCheck
    class PlaintextAdminProtocolCheck
    class WeakTlsCheck
    class ServiceInventoryCheck

    class CheckFactory {
        -dict _classes
        +register(cls)
        +create(rule_id) Check
        +create_all(rule_ids) list~Check~
    }
    class RuleLibrary {
        <<singleton>>
        -dict _instances
        +rules list
        +severities dict
    }
    class ScanPipeline {
        <<facade>>
        +run() ScanReport
    }

    Check <|-- MissingSecurityHeadersCheck
    Check <|-- VerboseBannerCheck
    Check <|-- AdminWithoutAuthCheck
    Check <|-- DirectoryListingCheck
    Check <|-- PlaintextAdminProtocolCheck
    Check <|-- WeakTlsCheck
    Check <|-- ServiceInventoryCheck
    CheckFactory ..> Check : creates
    CheckFactory ..> RuleLibrary : reads ids from
    ScanPipeline ..> CheckFactory : uses
```

## 1. Strategy — interchangeable rule algorithms

`pyvulscan/checks/base.py` defines the abstract class `Check`. Every rule
(VULN-001 … VULN-006, INFO-001) is one concrete subclass that overrides
`applies()` and `inspect()`. The engine holds a list of `Check` objects and
does not know any concrete class:

```python
def run_checks(host, fingerprints, rules=None, allow_active_probe=True):
    ...
    checks = CheckFactory.create_all(rule_map.keys())
    for fp in fingerprints:
        for check in checks:
            hit = check.run(ctx, fp)
```

Swapping a rule's logic means swapping one Strategy object — no change in
the engine.

## 2. Template Method — fixed skeleton in `Check.run()`

`Check.run()` is a template method:

```python
def run(self, ctx, fp):
    if not self.applies(ctx, fp):   # cheap precondition, subclass hook
        return None
    return self.inspect(ctx, fp)    # real check, subclass hook
```

The order (precondition then inspection) is fixed once in the base class;
subclasses only fill in the two hooks. This removed the repeated
`if fp.service not in ("http", "https")` guards from every rule.

## 3. Factory — `CheckFactory`

`@CheckFactory.register` on a class puts it into a `rule_id -> class` map.
`CheckFactory.create_all(rule_ids)` instantiates exactly the rules that
exist in `rules.json`. Adding a new vulnerability class is:

1. write a new `Check` subclass with `@CheckFactory.register`,
2. add its metadata to `data/rules.json`.

No engine code changes → **Open/Closed Principle**.

## 4. Singleton — `RuleLibrary`

`RuleLibrary` caches one parsed `rules.json` per path in `_instances`, so
the knowledge base is read from disk once and shared by every scan:

```python
lib1 = RuleLibrary()
lib2 = RuleLibrary()
assert lib1 is lib2        # tests/test_patterns.py
```

`load_rules(path)` is a thin accessor kept for backwards compatibility.

## 5. Facade — `ScanPipeline`

`pyvulscan/pipeline.py` hides the five stages
(scope guard → port scan → fingerprint → checks → scoring) behind a single
`run()` method that returns a `ScanReport`. The CLI only knows the facade:

```python
report = ScanPipeline(args.target, ports, ...).run()
```

## SOLID check-list

| Principle | Where it shows up |
| --- | --- |
| S — Single responsibility | One class per rule; `RuleLibrary` only loads data; `ScanPipeline` only orchestrates |
| O — Open/closed | New rule = new `Check` subclass + JSON entry, engine untouched |
| L — Liskov substitution | `run_checks` treats every `Check` subclass identically via `run()` |
| I — Interface segregation | The `Check` interface has only `applies` / `inspect` / `run` |
| D — Dependency inversion | Engine depends on the `Check` abstraction and the `CheckFactory`, not concrete rules |

## Before / after (one slide)

| | v1.0 | v2.0 |
| --- | --- | --- |
| Checks | module-level functions + `@register` dict | `Check` subclasses (Strategy) |
| Creation | `fn(ctx, fp)` lookup | `CheckFactory.create_all()` (Factory) |
| Shared flow | duplicated guards in every function | `Check.run()` (Template Method) |
| Rules data | `load_rules()` reads file each call | `RuleLibrary` singleton |
| Orchestration | `cli.main()` calls every stage | `ScanPipeline.run()` (Facade) |
