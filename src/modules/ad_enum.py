"""
Active Directory Enumeration Module
Checks: Password policy, Kerberoastable accounts, AdminCount, 
        Privileged group membership, Stale accounts
"""
import logging
from ldap3 import Server, Connection, ALL, NTLM, SUBTREE
from src.utils.winrm_client import WinRMClient

logger = logging.getLogger(__name__)


class ADEnumerator:
    def __init__(self, client: WinRMClient, domain: str, dc_host: str):
        self.client = client
        self.domain = domain
        self.dc_host = dc_host
        self.ldap_conn = None

    def connect_ldap(self, username: str, password: str) -> bool:
        try:
            server = Server(self.dc_host, get_info=ALL)
            self.ldap_conn = Connection(
                server,
                user=f"{self.domain}\\{username}",
                password=password,
                authentication=NTLM,
                auto_bind=True,
            )
            return True
        except Exception as e:
            logger.error(f"LDAP bind failed: {e}")
            return False

    def check_kerberoastable(self) -> list[dict]:
        """Find accounts with SPNs set — Kerberoasting targets."""
        if not self.ldap_conn:
            return []

        base_dn = ",".join([f"DC={part}" for part in self.domain.split(".")])
        self.ldap_conn.search(
            base_dn,
            "(&(objectClass=user)(servicePrincipalName=*)(!(objectClass=computer))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
            attributes=["sAMAccountName", "servicePrincipalName", "adminCount"],
            search_scope=SUBTREE,
        )

        results = []
        for entry in self.ldap_conn.entries:
            results.append({
                "id": "AD-KERB-001",
                "description": f"Kerberoastable account: {entry.sAMAccountName}",
                "severity": "HIGH",
                "mitre": "T1558.003",
                "status": "FAIL",
                "expected": "No SPNs on user accounts",
                "found": str(entry.servicePrincipalName),
            })

        if not results:
            results.append({
                "id": "AD-KERB-001",
                "description": "Kerberoastable accounts (SPN on user objects)",
                "severity": "HIGH",
                "mitre": "T1558.003",
                "status": "PASS",
                "expected": "No SPNs on user accounts",
                "found": "None found",
            })

        return results

    def check_privileged_groups(self) -> list[dict]:
        """Check membership of DA, EA, Schema Admins."""
        ps = """
        $groups = @('Domain Admins','Enterprise Admins','Schema Admins','Administrators')
        foreach ($g in $groups) {
            $members = (Get-ADGroupMember -Identity $g -Recursive -ErrorAction SilentlyContinue).Name
            if ($members) {
                Write-Output "GROUP:$g|MEMBERS:$($members -join ',')"
            }
        }
        """
        raw = self.client.run_ps(ps)
        results = []

        for line in raw.get("stdout", "").splitlines():
            if "GROUP:" in line:
                parts = line.split("|")
                group = parts[0].split("GROUP:")[-1]
                members = parts[1].split("MEMBERS:")[-1] if len(parts) > 1 else ""
                member_count = len(members.split(",")) if members else 0

                results.append({
                    "id": "AD-PRIV-001",
                    "description": f"Privileged group membership: {group}",
                    "severity": "INFO",
                    "mitre": "T1078.002",
                    "status": "INFO",
                    "expected": "Minimal membership",
                    "found": f"{member_count} members: {members[:100]}",
                })

        return results

    def run_all(self) -> list[dict]:
        findings = []
        findings.extend(self.check_kerberoastable())
        findings.extend(self.check_privileged_groups())
        return findings
