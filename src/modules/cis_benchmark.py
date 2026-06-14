"""
CIS Benchmark Module — Windows Server 2019/2022
Controls: Registry, Services, Audit Policies, Password Policies
"""
import json
import yaml
import logging
from pathlib import Path
from typing import Any
from src.utils.winrm_client import WinRMClient

logger = logging.getLogger(__name__)


class CISBenchmark:
    def __init__(self, client: WinRMClient, controls_path: str = "config/cis_controls.yaml"):
        self.client = client
        with open(controls_path) as f:
            self.controls = yaml.safe_load(f)["cis_controls"]
        self.findings: list[dict] = []

    # ── Registry Checks ─────────────────────────────────────
    def check_registry(self) -> list[dict]:
        results = []
        for ctrl in self.controls.get("registry", []):
            ps = f"""
            try {{
                $val = (Get-ItemProperty -Path 'Registry::{ctrl["path"]}' `
                        -Name '{ctrl["key"]}' -ErrorAction Stop).'{ctrl["key"]}'
                Write-Output "VALUE:$val"
            }} catch {{
                Write-Output "VALUE:NOT_FOUND"
            }}
            """
            raw = self.client.run_ps(ps)
            output = raw.get("stdout", "")
            current = output.split("VALUE:")[-1].strip() if "VALUE:" in output else "ERROR"

            try:
                current_int = int(current)
            except (ValueError, TypeError):
                current_int = None

            passed = (current_int == ctrl["expected_value"]) if current_int is not None else False

            finding = {
                "id": ctrl["id"],
                "description": ctrl["description"],
                "severity": ctrl["severity"],
                "mitre": ctrl.get("mitre", "N/A"),
                "status": "PASS" if passed else "FAIL",
                "expected": ctrl["expected_value"],
                "found": current,
                "registry_path": ctrl["path"],
            }
            results.append(finding)
            logger.info(f"[CIS] {ctrl['id']} → {finding['status']}")

        return results

    # ── Service Checks ───────────────────────────────────────
    def check_services(self) -> list[dict]:
        results = []
        for ctrl in self.controls.get("services", []):
            ps = f"""
            $svc = Get-Service -Name '{ctrl["service_name"]}' -ErrorAction SilentlyContinue
            if ($svc) {{
                $startup = (Get-WmiObject Win32_Service -Filter "Name='{ctrl["service_name"]}'").StartMode
                Write-Output "STATE:$($svc.Status)|STARTUP:$startup"
            }} else {{
                Write-Output "STATE:NotFound|STARTUP:NotFound"
            }}
            """
            raw = self.client.run_ps(ps)
            output = raw.get("stdout", "")

            state = "unknown"
            startup = "unknown"
            if "STATE:" in output:
                parts = output.split("|")
                state = parts[0].split("STATE:")[-1].strip().lower()
                startup = parts[1].split("STARTUP:")[-1].strip().lower() if len(parts) > 1 else "unknown"

            passed = (
                state in [ctrl["expected_state"], "notfound"] and
                startup in [ctrl["expected_startup"], "notfound"]
            )

            results.append({
                "id": ctrl["id"],
                "description": f"Service: {ctrl['name']}",
                "severity": ctrl["severity"],
                "mitre": ctrl.get("mitre", "N/A"),
                "status": "PASS" if passed else "FAIL",
                "expected": f"state={ctrl['expected_state']}, startup={ctrl['expected_startup']}",
                "found": f"state={state}, startup={startup}",
            })

        return results

    # ── Password Policy ──────────────────────────────────────
    def check_password_policy(self) -> list[dict]:
        ps = """
        $policy = net accounts | Out-String
        Write-Output $policy
        """
        raw = self.client.run_ps(ps)
        output = raw.get("stdout", "")
        results = []

        # Parse minimum password length
        for line in output.splitlines():
            if "Minimum password length" in line:
                try:
                    length = int(line.split(":")[-1].strip())
                    results.append({
                        "id": "CIS-1.1.4",
                        "description": "Minimum password length >= 14",
                        "severity": "HIGH",
                        "mitre": "T1110",
                        "status": "PASS" if length >= 14 else "FAIL",
                        "expected": ">=14",
                        "found": str(length),
                    })
                except ValueError:
                    pass

        return results

    def run_all(self) -> list[dict]:
        findings = []
        findings.extend(self.check_registry())
        findings.extend(self.check_services())
        findings.extend(self.check_password_policy())
        self.findings = findings
        return findings
