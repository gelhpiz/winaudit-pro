"""
Risk Scoring Engine — CVSS-inspired weighted scoring
Outputs overall posture score 0-100 (100 = fully hardened)
"""
from dataclasses import dataclass

SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH":     15,
    "MEDIUM":    8,
    "LOW":       3,
    "INFO":      0,
}

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PASS"]


def calculate_score(findings: list[dict]) -> dict:
    total_checks = len(findings)
    if total_checks == 0:
        return {"score": 100, "grade": "A", "summary": {}}

    deductions = 0
    summary = {k: 0 for k in SEVERITY_WEIGHTS}
    summary["PASS"] = 0

    for f in findings:
        status = f.get("status", "")
        severity = f.get("severity", "INFO")
        if status == "FAIL":
            deductions += SEVERITY_WEIGHTS.get(severity, 0)
            summary[severity] = summary.get(severity, 0) + 1
        elif status == "PASS":
            summary["PASS"] += 1

    score = max(0, 100 - deductions)

    if score >= 90:   grade = "A"
    elif score >= 75: grade = "B"
    elif score >= 60: grade = "C"
    elif score >= 40: grade = "D"
    else:             grade = "F"

    return {
        "score": score,
        "grade": grade,
        "total_checks": total_checks,
        "summary": summary,
        "deductions": deductions,
    }
