"""MITRE ATT&CK coverage matrix mapped to PurpleLens lab telemetry & hardening."""

from __future__ import annotations

from typing import Any

MITRE_TACTICS = [
    {"id": "TA0043", "name": "Reconnaissance", "label_es": "Reconocimiento"},
    {"id": "TA0007", "name": "Discovery", "label_es": "Descubrimiento"},
    {"id": "TA0001", "name": "Initial Access", "label_es": "Acceso Inicial"},
    {"id": "TA0002", "name": "Execution", "label_es": "Ejecución"},
    {"id": "TA0005", "name": "Defense Evasion", "label_es": "Evasión de Defensa"},
]

MITRE_TECHNIQUES: list[dict[str, Any]] = [
    {
        "technique_id": "T1595.002",
        "tactic_id": "TA0043",
        "name": "Active Scanning: Vulnerability Scanning",
        "lab_activity": "Escaneo NSE controlado (vuln and safe, vulners y pruebas HTTP)",
        "host_log_visibility": "partial",
        "host_log_detail": "Apache access.log registra peticiones HTTP (UA de Nmap); puertos no-HTTP dejan trazas parciales.",
        "suricata_sids": ["1000002", "1000003"],
        "hardening_check_ids": ["http_trace", "smtp_tls"],
        "academic_ref": "Puntos 2, 3, 4, 5 y 10",
    },
    {
        "technique_id": "T1046",
        "tactic_id": "TA0007",
        "name": "Network Service Discovery",
        "lab_activity": "Enumeración TCP SYN y detección de versiones (nmap -sV sobre 23 puertos)",
        "host_log_visibility": "none",
        "host_log_detail": "Un barrido TCP rápido no queda consolidado en logs de aplicación locales.",
        "suricata_sids": ["1000004"],
        "hardening_check_ids": ["legacy_surface"],
        "academic_ref": "Puntos 1 y 12",
    },
    {
        "technique_id": "T1078",
        "tactic_id": "TA0001",
        "name": "Valid Accounts / Default & Anonymous Access",
        "lab_activity": "Login FTP anónimo (código 230) y MySQL root con contraseña vacía",
        "host_log_visibility": "full",
        "host_log_detail": "vsftpd/PAM registran OK LOGIN con IP de origen en /var/log/vsftpd.log.",
        "suricata_sids": ["1000005"],
        "hardening_check_ids": ["ftp_anon", "mysql_root"],
        "academic_ref": "Puntos 6, 7 y 11",
    },
    {
        "technique_id": "T1059.004",
        "tactic_id": "TA0002",
        "name": "Command & Scripting Interpreter: Unix Shell",
        "lab_activity": "Acceso directo a consola root en puerto 1524 (ingreslock) y script NSE propio",
        "host_log_visibility": "none",
        "host_log_detail": "Punto ciego total: inetd abre /bin/bash sin pasar por PAM (0 entradas en last/wtmp).",
        "suricata_sids": ["1000001"],
        "hardening_check_ids": ["bindshell_1524"],
        "academic_ref": "Puntos 8, 9 y 11",
    },
    {
        "technique_id": "T1036",
        "tactic_id": "TA0005",
        "name": "Masquerading (User-Agent Spoofing)",
        "lab_activity": "Cambio de http.useragent a Chrome para evadir firma sid:1000002",
        "host_log_visibility": "partial",
        "host_log_detail": "Apache registra el UA falso como navegador legítimo; solo delata la ráfaga de 404.",
        "suricata_sids": ["1000003"],
        "hardening_check_ids": ["http_trace"],
        "academic_ref": "Punto 12 (Evasión)",
    },
    {
        "technique_id": "T1070",
        "tactic_id": "TA0005",
        "name": "Indicator Removal / Host Log Blindspot",
        "lab_activity": "Ausencia de registros del puerto 1524 y capacidad de root para borrar /var/log/*",
        "host_log_visibility": "none",
        "host_log_detail": "No puede confiarse solo en logs del host comprometido; se requiere sensor de red out-of-band.",
        "suricata_sids": ["1000001"],
        "hardening_check_ids": ["bindshell_1524", "postgres_bind"],
        "academic_ref": "Puntos 11 y 15",
    },
]


def build_mitre_matrix(
    counts_by_sid: dict[str, int],
    hardening_checks: list[dict[str, Any]],
) -> dict[str, Any]:
    """Combine static MITRE definitions with live Suricata & hardening verification state."""
    check_status = {c["id"]: bool(c.get("mitigated", False)) for c in hardening_checks}

    enriched_techniques = []
    detected_count = 0
    mitigated_count = 0

    for tech in MITRE_TECHNIQUES:
        hits = sum(counts_by_sid.get(sid, 0) for sid in tech["suricata_sids"])
        if hits > 0:
            detected_count += 1

        req_checks = tech["hardening_check_ids"]
        mitigated_checks = [cid for cid in req_checks if check_status.get(cid, False)]
        fully_mitigated = bool(req_checks) and len(mitigated_checks) == len(req_checks)
        if fully_mitigated:
            mitigated_count += 1

        enriched_techniques.append({
            **tech,
            "alert_hits": hits,
            "ids_detected": hits > 0,
            "mitigated": fully_mitigated,
            "mitigated_controls": f"{len(mitigated_checks)}/{len(req_checks)}",
        })

    return {
        "tactics": MITRE_TACTICS,
        "techniques": enriched_techniques,
        "summary": {
            "total_techniques": len(enriched_techniques),
            "ids_covered": len(enriched_techniques),
            "ids_triggered": detected_count,
            "hardening_mitigated": mitigated_count,
            "host_blindspots": sum(1 for t in enriched_techniques if t["host_log_visibility"] == "none"),
        },
    }
