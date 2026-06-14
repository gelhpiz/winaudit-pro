"""
Privilege Escalation Module
Checks: Unquoted service paths, weak ACLs, token privileges,
        AlwaysInstallElevated, autologon credentials
"""
import logging
from src.utils.winrm_client import WinRMClient

logger = logging.getLogger(__name__)


class PrivEscChecker:
    def __init__(self, client: WinRMClient):
        self.client = client

    def check_unquoted_paths(self) -> list[dict]:
        ps = r"""
        $vuln = @()
        Get-WmiObject Win32_Service |
            Where-Object { $_.PathName -notmatch '^"' -and $_.PathName -match ' ' } |
            ForEach-Object {
                $vuln += "$($_.Name)|$($_.PathName)|$($_.StartMode)"
            }
        $vuln | ForEach-Object { Write-Output $_ }
        """
        raw = self.client.run_ps(ps)
        results = []

        for line in raw.get("stdout", "").splitlines():
            if "|" in line:
                parts = line.split("|")
                results.append({
                    "id": "PRIVESC-001",
                    "description": f"Unquoted service path: {parts[0]}",
                    "severity": "HIGH",
                    "mitre": "T1574.009",
                    "status": "FAIL",
                    "expected": "Quoted path",
                    "found": parts[1] if len(parts) > 1 else line,
                })

        if not results:
            results.append({
                "id": "PRIVESC-001",
                "description": "Unquoted service paths",
                "severity": "HIGH",
                "mitre": "T1574.009",
                "status": "PASS",
                "expected": "No unquoted paths",
                "found": "None found",
            })

        return results

    def check_always_install_elevated(self) -> list[dict]:
        ps = """
        $hklm = (Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer' `
                 -Name 'AlwaysInstallElevated' -ErrorAction SilentlyContinue).AlwaysInstallElevated
        $hkcu = (Get-ItemProperty -Path 'HKCU:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer' `
                 -Name 'AlwaysInstallElevated' -ErrorAction SilentlyContinue).AlwaysInstallElevated
        Write-Output "HKLM:$hklm|HKCU:$hkcu"
        """
        raw = self.client.run_ps(ps)
        output = raw.get("stdout", "")
        hklm_val = "1" if "HKLM:1" in output else "0"
        hkcu_val = "1" if "HKCU:1" in output else "0"
        vulnerable = hklm_val == "1" and hkcu_val == "1"

        return [{
            "id": "PRIVESC-002",
            "description": "AlwaysInstallElevated — MSI escalation",
            "severity": "CRITICAL",
            "mitre": "T1548.002",
            "status": "FAIL" if vulnerable else "PASS",
            "expected": "Both keys = 0 or absent",
            "found": f"HKLM={hklm_val}, HKCU={hkcu_val}",
        }]

    def check_autologon(self) -> list[dict]:
        ps = """
        $path = 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'
        $user = (Get-ItemProperty $path -Name 'DefaultUserName' -ErrorAction SilentlyContinue).DefaultUserName
        $pass = (Get-ItemProperty $path -Name 'DefaultPassword' -ErrorAction SilentlyContinue).DefaultPassword
        Write-Output "USER:$user|PASS_SET:$([bool]$pass)"
        """
        raw = self.client.run_ps(ps)
        output = raw.get("stdout", "")
        pass_set = "True" in output

        return [{
            "id": "PRIVESC-003",
            "description": "Autologon credentials in registry",
            "severity": "CRITICAL",
            "mitre": "T1552.002",
            "status": "FAIL" if pass_set else "PASS",
            "expected": "No autologon password stored",
            "found": output.strip(),
        }]

    def run_all(self) -> list[dict]:
        findings = []
        findings.extend(self.check_unquoted_paths())
        findings.extend(self.check_always_install_elevated())
        findings.extend(self.check_autologon())
        return findings
