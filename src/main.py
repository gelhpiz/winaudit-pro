"""
WinAudit Pro — Main Entry Point
Usage: python -m src.main --host 192.168.1.10 --user Administrator --password P@ss
"""
import click
import logging
import sys
from rich.console import Console
from rich.table import Table
from rich import print as rprint

from src.utils.winrm_client import WinRMClient, WinRMConfig
from src.modules.cis_benchmark import CISBenchmark
from src.modules.privesc_check import PrivEscChecker
from src.modules.network_exposure import NetworkExposure
from src.utils.report_engine import generate_html_report

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
console = Console()


@click.command()
@click.option("--host",     required=True,  help="Target Windows Server IP/hostname")
@click.option("--user",     required=True,  help="Username (local or DOMAIN\\user)")
@click.option("--password", required=True,  help="Password or NTLM hash")
@click.option("--port",     default=5985,   help="WinRM port (default: 5985)")
@click.option("--ssl",      is_flag=True,   help="Use HTTPS (port 5986)")
@click.option("--output",   default="reports/audit_report.html", help="Output HTML path")
@click.option("--modules",  default="all",  help="cis,privesc,network,ad (comma-separated)")
def main(host, user, password, port, ssl, output, modules):

    console.rule("[bold cyan]WinAudit Pro — Windows Server Security Auditor[/]")

    # ── Connection ───────────────────────────────────────────
    config = WinRMConfig(
        host=host, username=user, password=password,
        port=5986 if ssl else port, use_ssl=ssl
    )
    client = WinRMClient(config)

    console.print(f"[cyan]→[/] Connecting to [bold]{host}:{config.port}[/]...", end=" ")
    if not client.test_connection():
        console.print("[red]FAILED[/]")
        sys.exit(1)
    console.print("[green]OK[/]")

    # ── Run Modules ──────────────────────────────────────────
    all_findings = []
    run_all = modules == "all"
    active = [m.strip() for m in modules.split(",")]

    if run_all or "cis" in active:
        console.print("[cyan]→[/] Running CIS Benchmark checks...")
        cis = CISBenchmark(client)
        all_findings.extend(cis.run_all())

    if run_all or "privesc" in active:
        console.print("[cyan]→[/] Running Privilege Escalation checks...")
        pe = PrivEscChecker(client)
        all_findings.extend(pe.run_all())

    if run_all or "network" in active:
        console.print("[cyan]→[/] Running Network Exposure checks...")
        net = NetworkExposure(client)
        all_findings.extend(net.run_all())

    # ── Report ───────────────────────────────────────────────
    report_path = generate_html_report(all_findings, host, output)
    console.print(f"\n[bold green]✅ Report generated:[/] {report_path}")

    # ── Summary Table ────────────────────────────────────────
    table = Table(title="Audit Summary", style="cyan")
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")

    severity_counts = {}
    for f in all_findings:
        if f.get("status") == "FAIL":
            sev = f.get("severity", "UNKNOWN")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

    for sev, count in sorted(severity_counts.items()):
        color = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow", "LOW": "green"}.get(sev, "white")
        table.add_row(f"[{color}]{sev}[/]", str(count))

    console.print(table)


if __name__ == "__main__":
    main()
