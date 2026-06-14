# WinAudit Pro

**Auditor de seguridad para Windows Server 2019/2022** 
Ejecutable desde un contenedor Linux vía WinRM. 
Genera reporte HTML con puntuación de riesgo.

## Características
-  **CIS Benchmark L1/L2** (registro, servicios, política contraseñas)
-  **Escalada de privilegios** (paths sin comillas, AlwaysInstallElevated, autologon)
-  **Exposición de red** (puertos peligrosos, SMB signing, RDP NLA, firewall)
-  **Active Directory** (cuentas Kerberoastables, grupos privilegiados)
-  **Puntuación CVSS-like** (0-100) y reporte HTML autocontenido

## Uso rápido (Docker)
docker run --rm winaudit-pro \
  --host 192.168.1.10 \
  --user DOMAIN\\admin \
  --password 'P@ssw0rd' \
  --output report.html
