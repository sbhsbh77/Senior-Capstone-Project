"""One-command demo: start the weak lab target, scan it, print findings, write report.

Usage
-----
    python scripts/demo.py                       # 默认端口与输出
    python scripts/demo.py --ports 8099,9001     # 只扫两个端口
    python scripts/demo.py --display             # 在 Colab 里直接把 HTML 渲染出来
    python scripts/demo.py --pause               # 扫描完保持进程存活（浏览器手动打开报告）

What it does
------------
1. 起两个"故意很弱"的本地服务（HTTP 8099 + telnet 9001）
2. TCP connect 扫描指定端口
3. 抓 banner / HTTP 头 / TLS 参数，做服务指纹
4. 用 rules.json 里的 7 条规则匹配
5. 算风险分，写 JSON + HTML 报告
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

# 允许 `python scripts/demo.py` 直接运行（不需要 pip install -e .）
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from labs.weak_target import start_all                      # noqa: E402
from pyvulscan.checks import load_rules, run_checks          # noqa: E402
from pyvulscan.fingerprint import fingerprint_host           # noqa: E402
from pyvulscan.models import ScanReport, now_iso             # noqa: E402
from pyvulscan.portscan import scan                          # noqa: E402
from pyvulscan.report import render_html, write_json         # noqa: E402
from pyvulscan.scoring import grade, host_score, summarize   # noqa: E402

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


def step(n: int, total: int, text: str) -> None:
    print(f"\n[{n}/{total}] {text}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="demo", description="PyVulScan end-to-end demo")
    ap.add_argument("--ports", default=DEFAULT_PORTS)
    ap.add_argument("--html", default="reports/demo_report.html")
    ap.add_argument("--json", default="reports/demo_report.json")
    ap.add_argument("--display", action="store_true", help="Colab: render the HTML inline")
    ap.add_argument("--pause", action="store_true", help="keep the target alive after scanning")
    args = ap.parse_args(argv)

    total = 5
    started = now_iso()

    step(1, total, "启动本地弱靶标（HTTP + telnet）")
    httpd, telnet = start_all(web_port=8099, telnet_port=9001)
    time.sleep(1.0)
    ports = parse_ports(args.ports)
    print(f"      target : {HOST}")
    print(f"      ports  : {ports}")

    step(2, total, "TCP connect 扫描")
    results = scan(HOST, ports=ports, timeout=1.0)
    open_ports = [r for r in results if r.status == "open"]
    print(f"      open   : {[r.port for r in open_ports] or 'none'}")
    if not open_ports:
        print("      没有开放端口，检查靶标是否真的起来了")
        return 1

    step(3, total, "指纹识别（响应头 / 产品版本 / TLS）")
    fingerprints = fingerprint_host(HOST, open_ports)
    for fp in fingerprints:
        tag = f"{fp.service}"
        if fp.product:
            tag += f" · {fp.product} {fp.version}".rstrip()
        if fp.http_status:
            tag += f" · HTTP {fp.http_status}"
        print(f"      {fp.port:>5}/tcp  {tag}")

    step(4, total, "规则匹配 + 风险打分")
    rules = load_rules()
    findings = run_checks(HOST, fingerprints, rules)
    score = host_score(findings)
    letter = grade(score, findings)

    print(f"\n      {'SEV':<8}{'RULE':<11}{'PORT':>6}  TITLE")
    print("      " + "-" * 74)
    for f in findings:
        print(f"      {f.severity:<8}{f.rule_id:<11}{str(f.port or '-'):>6}  {f.title}")
    print("      " + "-" * 74)
    print(f"      risk score {score}/10  grade {letter}")
    print(f"      规则库版本 {rules['meta']['version']}，共 {len(rules['rules'])} 条规则")

    step(5, total, "生成报告")
    report = ScanReport(
        target=HOST, started_at=started, finished_at=now_iso(),
        ports=[r.to_dict() for r in results],
        fingerprints=[fp.to_dict() for fp in fingerprints],
        findings=findings, score=score, grade=letter, summary=summarize(findings),
    )
    json_path = write_json(report, args.json)
    html_path = render_html(report, args.html)
    print(f"      json : {json_path.resolve()}")
    print(f"      html : {html_path.resolve()}")

    if args.display:
        try:
            from IPython.display import HTML, display
            display(HTML(html_path.read_text(encoding="utf-8")))
        except ImportError:
            print("      (没有 IPython，跳过内联渲染)")

    print("\n完成。用浏览器打开上面的 html 就能看到完整报告。")
    if args.pause:
        print("靶标仍在运行，按 Ctrl+C 结束。")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            print("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
