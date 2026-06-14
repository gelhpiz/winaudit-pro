"""
WinRM Client — Secure transport abstraction over pywinrm
Supports: NTLM, Kerberos, CredSSP | HTTP/HTTPS
"""
import winrm
import logging
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class WinRMConfig:
    host: str
    username: str
    password: str
    port: int = 5985
    use_ssl: bool = False
    auth_method: str = "ntlm"       # ntlm | kerberos | credssp
    transport: str = "ntlm"
    verify_ssl: bool = False
    timeout: int = 30


class WinRMClient:
    def __init__(self, config: WinRMConfig):
        self.config = config
        self.session = self._build_session()

    def _build_session(self) -> winrm.Session:
        protocol = "https" if self.config.use_ssl else "http"
        endpoint = f"{protocol}://{self.config.host}:{self.config.port}/wsman"

        return winrm.Session(
            endpoint,
            auth=(self.config.username, self.config.password),
            transport=self.config.transport,
            server_cert_validation="ignore" if not self.config.verify_ssl else "validate",
            read_timeout_sec=self.config.timeout,
            operation_timeout_sec=self.config.timeout,
        )

    def run_ps(self, script: str) -> dict:
        """Execute PowerShell script, return structured result."""
        try:
            result = self.session.run_ps(script)
            return {
                "stdout": result.std_out.decode("utf-8", errors="replace").strip(),
                "stderr": result.std_err.decode("utf-8", errors="replace").strip(),
                "status_code": result.status_code,
                "success": result.status_code == 0,
            }
        except Exception as e:
            logger.error(f"WinRM execution failed: {e}")
            return {"stdout": "", "stderr": str(e), "status_code": -1, "success": False}

    def run_cmd(self, command: str) -> dict:
        """Execute CMD command."""
        try:
            result = self.session.run_cmd(command)
            return {
                "stdout": result.std_out.decode("utf-8", errors="replace").strip(),
                "stderr": result.std_err.decode("utf-8", errors="replace").strip(),
                "status_code": result.status_code,
                "success": result.status_code == 0,
            }
        except Exception as e:
            return {"stdout": "", "stderr": str(e), "status_code": -1, "success": False}

    def test_connection(self) -> bool:
        result = self.run_ps("Write-Output 'WINAUDIT_CONN_OK'")
        return "WINAUDIT_CONN_OK" in result.get("stdout", "")
