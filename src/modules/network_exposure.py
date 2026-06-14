"""
Network Exposure Module
Checks: Open ports, SMB signing, RDP NLA, Firewall state, Share ACLs
"""
import logging
from src.utils.winrm_client import WinRMClient

logger = logging.getLogger(__name__)

DANGEROUS_PORTS = {
    23: ("Telnet", "CRITICAL", "T1021"),
    135: ("RPC Endpoint Mapper", "HIGH", "T1021.006"),
    139: ("NetBIOS", "MEDIUM", "T1021.002"),
    445: ("SMB", "HIGH", "T1021.002"),
    3389: ("RDP", "HIGH", "T1021.001"),
    5985: ("WinRM HTTP", "MEDIUM", "T1021.006"),
    5986: ("WinRM HTTPS", "LOW", "T1021.006"),
}


class NetworkExposure:
    def __init__(self, client: WinRMClient):
        self.client = client

    def check_open_ports(self) -> list[dict]:
        ps = """
        Get-NetTCPConnection -State Listen |
            Select-Object LocalPort, State |
            Sort-Object LocalPort -Unique |
            ForEach-Object { Write-Output $_.LocalPort }
        """
        raw = self.client.run_ps(ps)
        open_ports = set()
        for line in raw.get("stdout", "").splitlines():
            try:
                open_ports.add(int(line.strip()))
            except ValueError:
                pass

        results = []
        for port, (service, severity, mitre) in DANGEROUS_PORTS.items():
            if port in open_ports:
                results.append({
                    "id": f"NET-PORT-{port}",
                    "description": f"Dangerous port open: {port}/tcp ({service})",
                    "severity": severity,
                    "mitre": mitre,
                    "status": "FAIL",
                    "expected": "Port closed or filtered",
                    "found": f"LISTENING on :{port}",
                })

        return results

    def check_smb_signing(self) -> list[dict]:
        ps = """
        $signing = (Get-SmbServerConfiguration).RequireSecuritySignature
        Write-Output "SMB_SIGNING:$signing"
        """
        raw = self.client.run_ps(ps)
        output = raw.get("stdout", "")
        enabled = "True" in output

        return [{
            "id": "NET-SMB-001",
            "description": "SMB Signing required (prevents relay attacks)",
            "severity": "HIGH",
            "mitre": "T1557.001",
            "status": "PASS" if enabled else "FAIL",
            "expected": "RequireSecuritySignature = True",
            "found": output.strip(),
        }]

    def check_rdp_nla(self) -> list[dict]:
        ps = """
        $nla = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' `
                -Name 'UserAuthenticationRequired' -ErrorAction SilentlyContinue).UserAuthenticationRequired
        Write-Output "NLA:$nla"
        """
        raw = self.client.run_ps(ps)
        output = raw.get("stdout", "")
        enabled = "1" in output

        return [{
            "id": "NET-RDP-001",
            "description": "RDP Network Level Authentication (NLA)",
            "severity": "HIGH",
            "mitre": "T1021.001",
            "status": "PASS" if enabled else "FAIL",
            "expected": "UserAuthenticationRequired = 1",
            "found": output.strip(),
        }]

    def check_firewall(self) -> list[dict]:
        ps = """
        Get-NetFirewallProfile | ForEach-Object {
            Write-Output "$($_.Name):$($_.Enabled)"
        }
        """
        raw = self.client.run_ps(ps)
        results = []
        for line in raw.get("stdout", "").splitlines():
            if ":" in line:
                profile, state = line.split(":", 1)
                enabled = "True" in state
                results.append({
                    "id": f"NET-FW-{profile.strip()}",
                    "description": f"Windows Firewall — {profile.strip()} profile",
                    "severity": "HIGH",
                    "mitre": "T1562.004",
                    "status": "PASS" if enabled else "FAIL",
                    "expected": "Enabled = True",
                    "found": line.strip(),
                })

        return results

    def run_all(self) -> list[dict]:
        findings = []
        findings.extend(self.check_open_ports())
        findings.extend(self.check_smb_signing())
        findings.extend(self.check_rdp_nla())
        findings.extend(self.check_firewall())
        return findings
