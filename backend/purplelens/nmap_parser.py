"""Nmap XML (-oX) parser, CVE deduplication, Before/After diff & Risk Score model."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

CVE_PATTERN = re.compile(r"(CVE-\d{4}-\d{4,7})")
CVE_SCORE_PATTERN = re.compile(r"(CVE-\d{4}-\d{4,7})\s+(\d+(?:\.\d+)?)")


def parse_nmap_xml(xml_path: Path) -> dict[str, Any]:
    """Parse open/closed ports, detected versions, and NSE script outputs from Nmap XML."""
    if not xml_path.exists():
        return {"exists": False, "path": str(xml_path), "ports": [], "command": ""}

    try:
        tree = ET.parse(xml_path)
    except ET.ParseError:
        return {"exists": False, "path": str(xml_path), "ports": [], "command": ""}

    root = tree.getroot()
    ports_out: list[dict[str, Any]] = []
    host_ip = ""

    for host in root.findall("host"):
        addr = host.find("address")
        if addr is not None:
            host_ip = addr.attrib.get("addr", "")
        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            service_el = port_el.find("service")
            scripts = []
            for sc in port_el.findall("script"):
                tables_data = []
                for tbl in sc.findall(".//table"):
                    entry = {}
                    for elem in tbl.findall("elem"):
                        key = elem.attrib.get("key")
                        if key:
                            entry[key] = elem.text or ""
                    if entry:
                        tables_data.append(entry)
                scripts.append({
                    "id": sc.attrib.get("id", ""),
                    "output": sc.attrib.get("output", ""),
                    "tables": tables_data,
                })

            ports_out.append({
                "port": int(port_el.attrib.get("portid", 0)),
                "protocol": port_el.attrib.get("protocol", "tcp"),
                "state": state_el.attrib.get("state", "unknown") if state_el is not None else "unknown",
                "service": service_el.attrib.get("name", "") if service_el is not None else "",
                "product": service_el.attrib.get("product", "") if service_el is not None else "",
                "version": service_el.attrib.get("version", "") if service_el is not None else "",
                "extrainfo": service_el.attrib.get("extrainfo", "") if service_el is not None else "",
                "scripts": scripts,
            })

    return {
        "exists": True,
        "path": str(xml_path),
        "command": root.attrib.get("args", ""),
        "nmap_version": root.attrib.get("version", ""),
        "startstr": root.attrib.get("startstr", ""),
        "host_ip": host_ip,
        "ports": ports_out,
    }


def extract_vulners_cves(
    vulners_parsed: dict[str, Any],
    min_cvss: float = 7.0,
) -> tuple[list[dict[str, Any]], dict[str, int], int]:
    """Extract unique CVEs >= min_cvss (including vendor-prefixed IDs like POSTGRESQL:CVE-...)."""
    cve_map: dict[str, dict[str, Any]] = {}
    service_cves: dict[str, set[str]] = {}
    raw_occurrences = 0

    for port_entry in vulners_parsed.get("ports", []):
        svc_label = f"{port_entry['product'] or port_entry['service']} · {port_entry['port']}/{port_entry['protocol']}"
        for sc in port_entry.get("scripts", []):
            if sc["id"] != "vulners":
                continue

            found_in_port: list[tuple[str, float, bool]] = []
            for tbl in sc.get("tables", []):
                raw_id = tbl.get("id", "")
                match = CVE_PATTERN.search(raw_id)
                if match:
                    cid = match.group(1)
                    try:
                        score = float(tbl.get("cvss", "0") or 0)
                    except ValueError:
                        score = 0.0
                    is_exp = str(tbl.get("is_exploit", "false")).lower() == "true"
                    found_in_port.append((cid, score, is_exp))

            if not found_in_port:
                for match in CVE_SCORE_PATTERN.finditer(sc.get("output", "")):
                    found_in_port.append((match.group(1), float(match.group(2)), False))

            for cid, score, is_exp in found_in_port:
                if score < min_cvss:
                    continue
                raw_occurrences += 1
                service_cves.setdefault(svc_label, set()).add(cid)
                if cid not in cve_map or score > cve_map[cid]["cvss"]:
                    cve_map[cid] = {
                        "cve": cid,
                        "cvss": score,
                        "port": port_entry["port"],
                        "service": port_entry["product"] or port_entry["service"],
                        "version": port_entry["version"],
                        "service_label": svc_label,
                        "has_public_exploit_flag": is_exp,
                        "in_kev": False,
                        "kev_info": None,
                        "epss": None,
                        "epss_percentile": None,
                    }

    service_counts = {
        svc: len(cids)
        for svc, cids in sorted(service_cves.items(), key=lambda kv: len(kv[1]), reverse=True)
    }
    return list(cve_map.values()), service_counts, raw_occurrences


def find_port(parsed: dict[str, Any], port_num: int) -> dict[str, Any] | None:
    for entry in parsed.get("ports", []):
        if entry["port"] == port_num:
            return entry
    return None


def find_script_output(parsed: dict[str, Any], port_num: int, script_id: str) -> str:
    entry = find_port(parsed, port_num)
    if not entry:
        return ""
    for sc in entry.get("scripts", []):
        if sc["id"] == script_id:
            return sc.get("output", "")
    return ""


def compute_risk_scores(hardening: dict[str, Any], funnel: dict[str, Any]) -> dict[str, Any]:
    """Compute transparent, deterministic 0-100 Exposure Risk Score (Before vs After)."""
    checks = hardening.get("checks", [])
    weights = {
        "bindshell_1524": 30,
        "mysql_root": 22,
        "ftp_anon": 8,
        "http_trace": 4,
        "smtp_tls": 7,
        "postgres_bind": 11,
        "legacy_surface": 8,
    }
    # Residual base exposure from EoL services still open (SSH 4.7, Apache 2.2, Samba, Tomcat)
    eol_residual = min(28, int(hardening.get("open_ports_after") or 12) * 2 + min(4, funnel.get("in_cisa_kev", 0) * 2))

    before_total = min(100, eol_residual + sum(weights.get(c["id"], 5) for c in checks))
    unmitigated_weight = sum(weights.get(c["id"], 5) for c in checks if not c.get("mitigated", False))
    after_total = min(100, eol_residual + unmitigated_weight) if hardening.get("has_post_data") else before_total

    delta = max(0, before_total - after_total)
    reduction_pct = round((delta / max(1, before_total)) * 100)

    def _grade(score: int) -> str:
        if score >= 80:
            return "Critical"
        if score >= 60:
            return "High"
        if score >= 35:
            return "Moderate"
        return "Controlled"

    return {
        "before_score": before_total,
        "before_grade": _grade(before_total),
        "after_score": after_total,
        "after_grade": _grade(after_total),
        "reduction_points": delta,
        "reduction_pct": reduction_pct,
        "residual_note": "Riesgo residual correspondiente a servicios con versiones EoL (requiere migración planificada).",
    }


def build_hardening_comparison(
    pre_ver: dict[str, Any],
    pre_vuln: dict[str, Any],
    pre_mis: dict[str, Any],
    pre_nse: dict[str, Any],
    post_ver: dict[str, Any],
    post_mis: dict[str, Any],
    post_tls: dict[str, Any],
) -> dict[str, Any]:
    pre_open = [p for p in pre_ver.get("ports", []) if p["state"] == "open"]
    post_open = [p for p in post_ver.get("ports", []) if p["state"] == "open"]

    def port_state(parsed: dict[str, Any], num: int) -> str:
        p = find_port(parsed, num)
        return p["state"] if p else "not_scanned"

    checks: list[dict[str, Any]] = []

    p1524_pre = "VULNERABLE" in find_script_output(pre_nse, 1524, "ingreslock-root-check") or port_state(pre_ver, 1524) == "open"
    p1524_post = port_state(post_mis, 1524) if post_mis.get("exists") else port_state(post_ver, 1524)
    checks.append({
        "id": "bindshell_1524",
        "tier": "Inmediata",
        "port": "1524/tcp",
        "service": "ingreslock (root bindshell)",
        "control": "Deshabilitar ingreslock en /etc/inetd.conf y reiniciar xinetd",
        "before_status": "Root shell sin clave" if p1524_pre else "Sin datos",
        "after_status": "Puerto cerrado (closed)" if p1524_post == "closed" else f"Estado: {p1524_post}",
        "mitigated": p1524_post == "closed",
        "verification_cmd": "nmap -Pn -p 1524 --script ingreslock-root-check 10.10.10.20",
    })

    mysql_pre = "empty password" in find_script_output(pre_mis, 3306, "mysql-empty-password").lower()
    mysql_post_state = port_state(post_mis, 3306) if post_mis.get("exists") else port_state(post_ver, 3306)
    mysql_post_script = find_script_output(post_mis, 3306, "mysql-empty-password")
    mysql_fixed = (mysql_post_state == "closed") or (post_mis.get("exists") and "empty password" not in mysql_post_script.lower())
    checks.append({
        "id": "mysql_root",
        "tier": "Corto plazo",
        "port": "3306/tcp",
        "service": "MySQL 5.0.51a",
        "control": "SET PASSWORD fuerte para root + bind-address = 127.0.0.1",
        "before_status": "Root sin contraseña expuesto" if mysql_pre else "Sin datos",
        "after_status": "Cerrado en red + clave fuerte" if mysql_post_state == "closed" else ("Clave configurada" if mysql_fixed else "Pendiente"),
        "mitigated": bool(mysql_fixed),
        "verification_cmd": "nmap -Pn -p 3306 --script mysql-empty-password 10.10.10.20",
    })

    ftp_pre = "anonymous ftp login allowed" in find_script_output(pre_mis, 21, "ftp-anon").lower()
    ftp_post_script = find_script_output(post_mis, 21, "ftp-anon")
    ftp_fixed = post_mis.get("exists") and ("anonymous ftp login allowed" not in ftp_post_script.lower())
    checks.append({
        "id": "ftp_anon",
        "tier": "Inmediata",
        "port": "21/tcp",
        "service": "vsftpd 2.3.4",
        "control": "anonymous_enable=NO + bloqueo en /etc/pam.d/ftp (pam_ftp.so) y /etc/ftpusers",
        "before_status": "Login anónimo permitido (230)" if ftp_pre else "Sin datos",
        "after_status": "Anónimo rechazado (sin 230)" if ftp_fixed else "Pendiente",
        "mitigated": bool(ftp_fixed),
        "verification_cmd": "nmap -Pn -p 21 --script ftp-anon 10.10.10.20",
    })

    trace_pre = "trace is enabled" in find_script_output(pre_mis, 80, "http-trace").lower() or "trace is enabled" in find_script_output(pre_vuln, 80, "http-trace").lower()
    trace_post = find_script_output(post_mis, 80, "http-trace")
    trace_fixed = post_mis.get("exists") and ("trace is enabled" not in trace_post.lower())
    checks.append({
        "id": "http_trace",
        "tier": "Corto plazo",
        "port": "80/tcp",
        "service": "Apache httpd 2.2.8",
        "control": "TraceEnable Off en /etc/apache2/apache2.conf + reload",
        "before_status": "Método TRACE activo" if trace_pre else "Sin datos",
        "after_status": "TRACE deshabilitado" if trace_fixed else "Pendiente",
        "mitigated": bool(trace_fixed),
        "verification_cmd": "nmap -Pn -p 80 --script http-trace 10.10.10.20",
    })

    smtp_pre = "VULNERABLE" in find_script_output(pre_vuln, 25, "ssl-poodle")
    smtp_post_poodle = find_script_output(post_tls, 25, "ssl-poodle")
    smtp_post_dh = find_script_output(post_tls, 25, "ssl-dh-params")
    smtp_fixed = post_tls.get("exists") and ("VULNERABLE" not in smtp_post_poodle)
    checks.append({
        "id": "smtp_tls",
        "tier": "Corto plazo",
        "port": "25/tcp",
        "service": "SMTP Postfix",
        "control": "Forzar TLSv1 y excluir SSLv3, aNULL, EXPORT y DH débil (postconf)",
        "before_status": "POODLE SSLv3 + Logjam/DH débil" if smtp_pre else "TLS débil",
        "after_status": "POODLE y DH débil eliminados" if (smtp_fixed and "VULNERABLE" not in smtp_post_dh) else ("SSLv3 eliminado" if smtp_fixed else "Pendiente"),
        "mitigated": bool(smtp_fixed),
        "verification_cmd": "nmap -Pn -p 25 --script ssl-poodle,ssl-dh-params 10.10.10.20",
    })

    pg_pre = port_state(pre_ver, 5432) == "open"
    pg_post = port_state(post_tls, 5432) if post_tls.get("exists") else port_state(post_ver, 5432)
    pg_fixed = pg_post == "closed"
    checks.append({
        "id": "postgres_bind",
        "tier": "Corto / Mediano",
        "port": "5432/tcp",
        "service": "PostgreSQL 8.3",
        "control": "listen_addresses = 'localhost' en postgresql.conf",
        "before_status": "CCS Injection + POODLE + 126 CVE" if pg_pre else "Sin datos",
        "after_status": "Cerrado en red (solo localhost)" if pg_fixed else f"Estado: {pg_post}",
        "mitigated": bool(pg_fixed),
        "verification_cmd": "nmap -Pn -p 5432 --script ssl-ccs-injection,ssl-poodle 10.10.10.20",
    })

    legacy_ports = [23, 512, 513, 514, 2121, 6667]
    legacy_pre_open = [p for p in legacy_ports if port_state(pre_ver, p) == "open"]
    legacy_post_open = [p for p in legacy_ports if port_state(post_ver, p) == "open"]
    legacy_closed = len(legacy_pre_open) - len(legacy_post_open)
    checks.append({
        "id": "legacy_surface",
        "tier": "Mediano plazo",
        "port": "23, 512-514, 2121, 6667",
        "service": "Telnet, rsh/rlogin/rexec, ProFTPD, IRC",
        "control": "Baja de servicios en texto plano y daemons legados innecesarios",
        "before_status": f"{len(legacy_pre_open)} servicios legacy abiertos",
        "after_status": f"{legacy_closed}/{len(legacy_pre_open)} puertos cerrados" if post_ver.get("exists") else "Pendiente",
        "mitigated": post_ver.get("exists") and legacy_closed > 0 and len(legacy_post_open) == 0,
        "verification_cmd": "nmap -Pn -p 23,512,513,514,2121,6667 10.10.10.20",
    })

    return {
        "has_post_data": bool(post_ver.get("exists")),
        "open_ports_before": len(pre_open),
        "open_ports_after": len(post_open) if post_ver.get("exists") else None,
        "ports_closed_delta": (len(pre_open) - len(post_open)) if post_ver.get("exists") else 0,
        "pre_open_list": [
            {"port": p["port"], "service": p["service"], "product": p["product"], "version": p["version"]}
            for p in pre_open
        ],
        "post_open_list": [
            {"port": p["port"], "service": p["service"], "product": p["product"], "version": p["version"]}
            for p in post_open
        ],
        "checks": checks,
    }
