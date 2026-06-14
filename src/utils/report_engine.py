"""
Report Engine — Jinja2 → Standalone HTML (zero dependencies)
"""
from jinja2 import Environment, FileSystemLoader
from datetime import datetime
from pathlib import Path
from src.utils.risk_scorer import calculate_score, SEVERITY_ORDER


def generate_html_report(
    findings: list[dict],
    target_host: str,
    output_path: str = "reports/audit_report.html"
) -> str:
    score_data = calculate_score(findings)

    # Sort: CRITICAL first
    findings_sorted = sorted(
        findings,
        key=lambda x: SEVERITY_ORDER.index(x.get("severity", "INFO"))
        if x.get("severity") in SEVERITY_ORDER else 99
    )

    env = Environment(loader=FileSystemLoader("src/templates"))
    template = env.get_template("report.html.j2")

    html = template.render(
        target=target_host,
        findings=findings_sorted,
        score=score_data,
        generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        total=len(findings),
    )

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    return output_path
