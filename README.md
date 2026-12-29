# Senior Capstone Project — PyVulScan

PyVulScan is a lab-scoped network vulnerability scanner written in Python for
the Senior Capstone Project by Bohan Shen (student ID 202384014073).

The source code, quickstart and rule table live in
[`pyvulscan/README.md`](pyvulscan/README.md).

## Design documentation

* [Design patterns and SOLID evidence](pyvulscan/docs/design-patterns.md) —
  Strategy and Template Method for vulnerability checks, the `CheckFactory`
  registry, `RuleLibrary` per-path cache, and the `ScanPipeline` Facade.
* [Architecture](pyvulscan/docs/architecture.md) — pipeline, module layers,
  data model and authorization guard.

## Quick start

```bash
cd pyvulscan
pip install -e ".[dev]"
pytest -q
python scripts/smoke_scan.py
python scripts/demo.py
```

PyVulScan only scans loopback and RFC1918 lab addresses. See the
[project README](pyvulscan/README.md) for full usage, scoring and report
details.
