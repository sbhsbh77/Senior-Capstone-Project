# PyVulScan — architecture

This file describes the pipeline, module layers and data model. For the
design-pattern role mapping and SOLID evidence, see
[`design-patterns.md`](design-patterns.md).

## 1. Pipeline (top level)

```mermaid
flowchart LR
    A(Start) --> B{In scope?<br/>loopback / RFC1918}
    B -->|No| X(Refuse<br/>no packets sent)
    B -->|Yes| C(Port scan<br/>TCP connect)
    C --> D{Open ports?}
    D -->|No| Y(Empty report)
    D -->|Yes| E(Fingerprint<br/>banner / HTTP / TLS)
    E --> F(Check strategies<br/>via run_checks)
    F --> G(Risk scoring<br/>severity + confidence)
    G --> H(Report<br/>JSON + HTML)
    H --> Z(End)
```

Both `cli.py` and `scripts/demo.py` enter the application through the
`ScanPipeline` Facade in `pipeline.py`.

## 2. Module layers

```mermaid
flowchart TB
    subgraph Entry
        cli[cli.py<br/>argparse + console output]
        demo[scripts/demo.py<br/>guided local demo]
    end
    subgraph Application
        pipeline[pipeline.py<br/>ScanPipeline Facade]
    end
    subgraph Core
        scope[scope.py<br/>authorization guard]
        port[portscan.py<br/>connect scan + banner]
        fp[fingerprint.py<br/>service / version / headers / TLS]
    end
    subgraph Checks
        base[checks/base.py<br/>Check ABC + CheckContext + CheckHit]
        concrete[checks/service.py<br/>checks/web.py<br/>checks/tls.py<br/>7 concrete Check strategies]
        factory[checks/registry.py<br/>CheckFactory]
        engine[checks/engine.py<br/>run_checks + RuleLibrary]
        rules[(data/rules.json<br/>rule metadata)]
    end
    subgraph Output
        score[scoring.py<br/>severity + aggregation]
        rep[report.py<br/>JSON + Jinja2 HTML]
    end

    cli --> pipeline
    demo --> pipeline
    cli --> rep
    demo --> rep
    pipeline --> port
    port --> scope
    pipeline --> fp
    pipeline --> engine
    pipeline --> score
    engine --> factory
    factory --> base
    concrete -.->|inherit| base
    engine --> rules
```

The concrete modules are imported by `checks/__init__.py`; their
`@CheckFactory.register` decorators populate the factory at import time.
`run_checks()` in `checks/engine.py` asks the factory for the strategies in
`rules.json`, runs them through `Check.run()`, and builds sorted `Finding`
objects. `RuleLibrary` in the same module caches the parsed rules document per
resolved path.

## 3. Data model and pattern classes

```mermaid
classDiagram
    class ScanReport {
        +str target
        +str started_at
        +str finished_at
        +list ports
        +list fingerprints
        +list~Finding~ findings
        +float score
        +str grade
        +dict summary
    }
    class Finding {
        +str rule_id
        +str title
        +str severity
        +float score
        +int port
        +str service
        +str evidence
        +str remediation
        +str product
        +str version
        +list references
        +float confidence
        +str category
    }
    class PortResult {
        +int port
        +str status
        +str service
        +str banner
        +float rtt_ms
    }
    class Fingerprint {
        +int port
        +str service
        +str product
        +str version
        +int http_status
        +str http_title
        +dict headers
        +dict tls
        +str banner
    }
    class CheckHit {
        +str evidence
        +float confidence
    }
    class CheckContext {
        +str host
        +bool allow_active_probe
        +http_get(port, path, use_tls)
    }
    class Check {
        <<abstract>>
        +str rule_id
        +applies(ctx, fp) bool
        +inspect(ctx, fp) CheckHit
        +run(ctx, fp) CheckHit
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
    }
    class ScanPipeline {
        <<facade>>
        +run() ScanReport
    }
    class PlaintextAdminProtocolCheck
    class MissingSecurityHeadersCheck
    class VerboseBannerCheck
    class WeakTlsCheck
    class AdminWithoutAuthCheck
    class DirectoryListingCheck
    class ServiceInventoryCheck

    Check <|-- PlaintextAdminProtocolCheck
    Check <|-- MissingSecurityHeadersCheck
    Check <|-- VerboseBannerCheck
    Check <|-- WeakTlsCheck
    Check <|-- AdminWithoutAuthCheck
    Check <|-- DirectoryListingCheck
    Check <|-- ServiceInventoryCheck

    CheckFactory ..> Check : creates
    run_checks ..> CheckFactory : create_all(rule ids)
    run_checks ..> RuleLibrary : load_rules()
    run_checks ..> CheckContext : creates
    run_checks ..> Finding : creates
    ScanPipeline ..> run_checks : calls
    ScanPipeline ..> ScanReport : returns
    Check ..> CheckContext
    Check ..> Fingerprint
    Check ..> CheckHit : returns
    ScanReport o-- Finding
    ScanReport o-- PortResult
    ScanReport o-- Fingerprint
    Fingerprint ..> PortResult : built from
```

For the concise pattern view and its role table, see
[`design-patterns.md`](design-patterns.md).

## 4. Stage-1 decision logic (detail of the guard)

```mermaid
flowchart TD
    S([input target]) --> P{parses as literal IP?}
    P -->|no| E1([error: hostnames rejected])
    P -->|yes| Q{in 127/8 or RFC1918?}
    Q -->|no| E2([OutOfScopeError])
    Q -->|yes| R[probe each port<br/>ThreadPoolExecutor]
    R --> T{connect result}
    T -->|refused| C1[closed]
    T -->|timeout| C2[filtered]
    T -->|ok| O[open -> banner grab]
```

## 5. Severity model

| Level | Meaning | Points |
| ----- | ------- | ------ |
| Critical | unauthenticated remote access to sensitive data | 9.0-10.0 |
| High | plaintext admin protocol, missing auth on admin panel | 7.0-8.9 |
| Medium | weak TLS, verbose version disclosure | 4.0-6.9 |
| Low | missing hardening headers, information leakage | 0.1-3.9 |
| Info | service enumeration facts | 0.0 |

Host score = `min(10, max(severity) + 0.1 * (count(medium+)) )`, so one critical
outranks a pile of lows but volume still matters.

## 6. Design patterns

See [`design-patterns.md`](design-patterns.md): Strategy (`Check` subclasses),
Template Method (`Check.run`), Simple Factory/registry (`CheckFactory`),
Singleton-style per-path cache (`RuleLibrary`) and Facade (`ScanPipeline`).
