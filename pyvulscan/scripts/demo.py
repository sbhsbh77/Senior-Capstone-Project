"""One-command demo: start the weak local target, scan it and write reports.

Usage
-----
    python scripts/demo.py
    python scripts/demo.py --ports 8099,9001
    python scripts/demo.py --display          # render the HTML inline in Colab
    python scripts/demo.py --pause            # keep the target alive afterwards

The scan itself is delegated to ``ScanPipeline`` (the Facade), so this script
does not duplicate the port-scan -> fingerprint -> checks -> scoring wiring.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

# Allow `python scripts/demo.py` without installing the package first.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from labs.weak_target import start_all                       # noqa: E402
from pyvulscan.pipeline import ScanPipeline                   # noqa: E402
from pyvulscan.report import render_html, write_json          # noqa: E402

HOST = "127.0.0.1"
DEFAULT_PORTS = "8099,9001,22,80,443,3306"


def parse_ports(raw: str) -> list[int]:
    ports: list[int] = []
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo, hi = chunk.split("-", 1)
            ports.extend(range(int(lo), int(hi) + 1))
        else:
            ports.append(int(chunk))
    return sorted({p for p in ports if 0 < p < 65536})


def step(number: int, total: int, text: str) -> None:
    print(f"\n[{number}/{total}] {text}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="demo", description="PyVulScan end-to-end demo")
    parser.add_argument("--ports", default=DEFAULT_PORTS)
    parser.add_argument("--html", default="reports/demo_report.html")
    parser.add_argument("--json", default="reports/demo_report.json")
    parser.add_argument("--rules", default=None, help="alternative rules.json")
    parser.add_argument("--display", action="store_true", help="Colab: render HTML inline")
    parser.add_argument("--pause", action="store_true", help="keep the target alive afterwards")
    args = parser.parse_args(argv)

    total = 4

    step(1, total, "Starting the deliberately weak local target (HTTP + telnet)")
    httpd, telnet = start_all(web_port=8099, telnet_port=9001)
    time.sleep(1.0)
    ports = parse_ports(args.ports)
    print(f"      target : {HOST}")
    print(f"      ports  : {ports}")

    step(2, total, "Running ScanPipeline (scan -> fingerprint -> checks -> score)")
    try:
        report = ScanPipeline(HOST, ports, timeout=1.0, rules_path=args.rules).run()
    except (ValueError, OSError) as exc:
        print(f"      [error] {exc}", file=sys.stderr)
        return 2

    open_ports = [p["port"] for p in report.ports if p.get("status") == "open"]
    print(f"      open   : {open_ports or 'none'}")
    if not open_ports:
        print("      No open ports found; check that the lab target is running.")
        return 1

    print(f"\n      {'SEV':<8}{'RULE':<11}{'PORT':>6}  TITLE")
    print("      " + "-" * 74)
    for finding in report.findings:
        print(
            f"      {finding.severity:<8}{finding.rule_id:<11}"
            f"{str(finding.port or '-'):>6}  {finding.title}"
        )
    print("      " + "-" * 74)
    print(f"      risk score {report.score}/10  grade {report.grade}")

    step(3, total, "Writing reports")
    json_path = write_json(report, args.json)
    html_path = render_html(report, args.html)
    print(f"      json : {json_path.resolve()}")
    print(f"      html : {html_path.resolve()}")

    if args.display:
        try:
            from IPython.display import HTML, display
            display(HTML(html_path.read_text(encoding="utf-8")))
        except ImportError:
            print("      (IPython not available; skipping inline display)")

    step(4, total, "Done")
    print("      Open the HTML report in a browser to inspect the full report.")
    if args.pause:
        print("      The target is still running; press Ctrl+C to stop.")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            print("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
