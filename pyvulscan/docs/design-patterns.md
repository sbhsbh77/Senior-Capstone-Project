# PyVulScan — design patterns

The scanner combines four GoF design patterns — **Strategy**, **Template
Method**, **Singleton** (a per-path cache) and **Facade** — with a small
**Simple Factory/registry** (`CheckFactory`). The class diagram below is the
one to show in the presentation.

```mermaid
classDiagram
    class Check {
        <<abstract>>
        +str rule_id
        +applies(ctx, fp) bool
        +inspect(ctx, fp) CheckHit
        +run(ctx, fp) CheckHit
    }
    class MissingSecurityHeadersCheck
    class VerboseBannerCheck
    class AdminWithoutAuthCheck
    class DirectoryListingCheck
    class PlaintextAdminProtocolCheck
    class WeakTlsCheck
    class ServiceInventoryCheck
    class CheckContext {
        +str host
        +bool allow_active_probe
        +http_get(port, path, use_tls)
    }
    class CheckHit {
        +str evidence
        +float confidence
    }
    class CheckFactory {
        -dict _classes
        +register(check_cls)
        +create(rule_id) Check
        +create_all(rule_ids) list~Check~
    }
    class RuleLibrary {
        -dict _instances
        +rules list
        +severities dict
        +snapshot() dict
    }
    class run_checks {
        <<function>>
        +run_checks(host, fingerprints, rules, allow_active_probe)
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
    Check ..> CheckContext
    Check ..> CheckHit : returns
    CheckFactory ..> Check : creates
    run_checks ..> CheckFactory : create_all(...)
    run_checks ..> RuleLibrary : reads via load_rules()
    run_checks ..> CheckContext : creates
    ScanPipeline ..> run_checks : calls
```

The key dependencies are deliberately one-directional:

* `run_checks()` is the engine function in `checks/engine.py`. It loads the
  rule metadata, asks `CheckFactory.create_all(...)` for the matching
  strategies, creates one `CheckContext`, and calls `check.run(ctx, fp)`.
* `CheckFactory` does **not** read `RuleLibrary`; the caller passes the rule ids
  in. `ScanPipeline` does **not** touch `CheckFactory` directly — it calls
  `run_checks()` and lets the engine use the factory.
* Concrete `Check` subclasses know only the abstract `CheckContext` and the
  `Fingerprint` data object, never the engine or another strategy.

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

Swapping a rule's logic means swapping one Strategy object — no change in the
engine.

## 2. Template Method — fixed skeleton in `Check.run()`

`Check.run()` is a template method:

```python
def run(self, ctx, fp):
    if not self.applies(ctx, fp):   # cheap precondition, subclass hook
        return None
    return self.inspect(ctx, fp)    # real check, subclass hook
```

The order (precondition then inspection) is fixed once in the base class;
subclasses only fill in the two abstract hooks. This removed the repeated
service/port guards from the concrete rules. `tests/test_patterns.py`
checks the call order and that `inspect` is skipped when `applies` is false.

## 3. Simple Factory / registry — `CheckFactory`

`@CheckFactory.register` on a class puts it into the `rule_id -> class` map in
`checks/registry.py`. `CheckFactory.create_all(rule_ids)` instantiates the
registered rules in the order requested by the engine. This is a **Simple
Factory/registry**, not the GoF Factory Method pattern (there is no factory
subclass hierarchy).

Adding a new vulnerability class is:

1. write a new `Check` subclass with `@CheckFactory.register` inside a module
   imported by `checks/__init__.py` (or add an import for a new module),
2. add its metadata to `data/rules.json`.

No engine code changes → **Open/Closed Principle**. The factory rejects a
duplicate rule id, a non-`Check` class and an empty `rule_id`, so a silent
overwrite cannot hide a registration mistake.

## 4. Singleton (per-path cache) — `RuleLibrary`

`RuleLibrary` caches one parsed `rules.json` **per resolved path** in
`_instances`, so each rules file is read from disk once and the instance is
shared by every scan that uses that path. It is a Singleton-style cache keyed
by path, not one process-wide instance for every possible file:

```python
lib1 = RuleLibrary()
lib2 = RuleLibrary()
assert lib1 is lib2                         # default rules.json
other = RuleLibrary("custom-rules.json")   # different path -> different instance
```

The cached document is private (`_data`). `load_rules()`, `lib.rules`,
`lib.severities` and `lib.snapshot()` return deep copies, so a caller cannot
mutate the shared cache and affect later scans. `load_rules(path)` stays the
public accessor used by `run_checks()` and tests.

## 5. Facade — `ScanPipeline`

`pyvulscan/pipeline.py` hides the stages (scope guard → port scan →
fingerprint → checks → scoring) behind a single `run()` method that returns a
`ScanReport`. The CLI only knows the facade:

```python
report = ScanPipeline(args.target, ports, ...).run()
```

`ScanPipeline.run()` calls `run_checks()`; it does not create strategies or
call the factory itself. The one-command `scripts/demo.py` uses the same
facade, so both entry points exercise one orchestration path.

## SOLID check-list

| Principle | Where it shows up |
| --- | --- |
| S — Single responsibility | One class per rule; `RuleLibrary` only loads/caches data; `ScanPipeline` only orchestrates; `CheckFactory` only maps ids to classes and creates objects |
| O — Open/closed | New rule = new `Check` subclass + JSON entry; `run_checks()` and existing strategies stay unchanged |
| L — Liskov substitution | `run_checks()` treats every `Check` subclass identically through `Check.run()`; all seven are interchangeable |
| I — Interface segregation | The `Check` contract is small: `applies`, `inspect`, `run`; only the active HTTP checks use `CheckContext.http_get()` |
| D — Dependency inversion | `run_checks()` depends on the `Check` abstraction and `CheckFactory`, not on concrete rule classes; `ScanPipeline` depends on `run_checks()` rather than stage internals |

## Tests that back the claims

`tests/test_patterns.py` covers the Strategy/Template Method contract, Factory
registration and creation (including duplicate and unknown ids),
`RuleLibrary` per-path identity and copy isolation, and a real `ScanPipeline`
run returning a `ScanReport`. Existing tests cover the seven rule behaviours,
scope guard, scanning, scoring, reports and an end-to-end weak-target pipeline.

## Before / after (one slide)

| | v1.0 | v2.0 |
| --- | --- | --- |
| Checks | module-level functions + `@register` dict | `Check` subclasses (Strategy) |
| Creation | `fn(ctx, fp)` lookup | `CheckFactory.create_all()` (Simple Factory) |
| Shared flow | duplicated guards in every function | `Check.run()` (Template Method) |
| Rules data | `load_rules()` reads file each call | `RuleLibrary` per-path Singleton cache; copies returned to callers |
| Orchestration | `cli.main()` calls every stage | `ScanPipeline.run()` (Facade) |
