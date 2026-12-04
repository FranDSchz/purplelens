"""Dataset loader and live CISA KEV + FIRST EPSS enrichment pipeline."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from purplelens.nmap_parser import (
    build_hardening_comparison,
    compute_risk_scores,
    extract_vulners_cves,
    find_script_output,
    parse_nmap_xml,
)
from purplelens.paths import (
    EVID_POST_DIR,
    EVID_PRE_DIR,
    NSE_SCRIPT_PATH,
    TRIAGE_CACHE_PATH,
)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
USER_AGENT = "PurpleLens/2.0 (Risk-Based Vulnerability Triage)"


def _fetch_json(url: str, timeout: int = 20) -> Any | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None


def enrich_cves_live(cves: list[dict[str, Any]]) -> dict[str, Any]:
    meta = {"kev_fetched": False, "epss_fetched": False, "kev_catalog_size": 0, "epss_matched": 0}
    if not cves:
        return meta

    kev_data = _fetch_json(KEV_URL, timeout=25)
    kev_lookup: dict[str, dict[str, Any]] = {}
    if kev_data and isinstance(kev_data.get("vulnerabilities"), list):
        meta["kev_fetched"] = True
        meta["kev_catalog_size"] = len(kev_data["vulnerabilities"])
        for item in kev_data["vulnerabilities"]:
            cid = item.get("cveID")
            if cid:
                kev_lookup[cid] = {
                    "vendor": item.get("vendorProject", ""),
                    "product": item.get("product", ""),
                    "name": item.get("vulnerabilityName", ""),
                    "date_added": item.get("dateAdded", ""),
                    "ransomware": item.get("knownRansomwareCampaignUse", "Unknown"),
                    "action": item.get("requiredAction", ""),
                }

    for entry in cves:
        if entry["cve"] in kev_lookup:
            entry["in_kev"] = True
            entry["kev_info"] = kev_lookup[entry["cve"]]

    cve_ids = [c["cve"] for c in cves]
    epss_lookup: dict[str, tuple[float, float]] = {}
    for idx in range(0, len(cve_ids), 40):
        batch = cve_ids[idx : idx + 40]
        query = urllib.parse.urlencode({"cve": ",".join(batch)})
        resp = _fetch_json(f"{EPSS_API}?{query}", timeout=20)
        if resp and isinstance(resp.get("data"), list):
            meta["epss_fetched"] = True
            for row in resp["data"]:
                cid = row.get("cve")
                if cid:
                    try:
                        epss_lookup[cid] = (float(row["epss"]), float(row["percentile"]))
                    except (KeyError, ValueError, TypeError):
                        pass

    for entry in cves:
        if entry["cve"] in epss_lookup:
            epss_val, pct_val = epss_lookup[entry["cve"]]
            entry["epss"] = round(epss_val * 100, 3)
            entry["epss_percentile"] = round(pct_val * 100, 2)
            meta["epss_matched"] += 1

    cves.sort(
        key=lambda c: (
            1 if c["in_kev"] else 0,
            c["epss"] if c["epss"] is not None else -1.0,
            c["cvss"],
        ),
        reverse=True,
    )
    return meta


def load_triage_dataset() -> dict[str, Any]:
    """Load enriched cache from data/triage_cache.json and attach live Risk Scores & NSE code."""
    if TRIAGE_CACHE_PATH.exists():
        data = json.loads(TRIAGE_CACHE_PATH.read_text(encoding="utf-8"))
    else:
        data = rebuild_triage_cache(fetch_online=False)

    # Always refresh Risk Scores and NSE source cleanly
    data["risk_scores"] = compute_risk_scores(data.get("hardening", {}), data.get("funnel", {}))
    if NSE_SCRIPT_PATH.exists():
        data.setdefault("custom_nse", {})["source"] = NSE_SCRIPT_PATH.read_text(encoding="utf-8")

    # Add forensic PAM highlight for Hardening view
    data["hardening"]["pam_forensic_note"] = {
        "title": "Hallazgo real al re-verificar FTP: bypass silencioso por PAM (pam_ftp.so)",
        "summary": (
            "Tras configurar anonymous_enable=NO en /etc/vsftpd.conf, el re-escaneo con nmap --script ftp-anon "
            "siguió devolviendo código 230. Al auditar PAM se detectó 'auth sufficient pam_ftp.so' en /etc/pam.d/ftp, "
            "que autorizaba el login de anonymous/ftp ignorando la restricción de vsftpd. Recién al deshabilitarlo en "
            "PAM y agregar las cuentas a /etc/ftpusers el re-escaneo confirmó el bloqueo total."
        ),
    }
    return data


def rebuild_triage_cache(fetch_online: bool = True) -> dict[str, Any]:
    """Re-parse XML files in data/evidencias/pre and post, optionally re-querying KEV/EPSS."""
    existing = {}
    if TRIAGE_CACHE_PATH.exists():
        try:
            existing = json.loads(TRIAGE_CACHE_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            existing = {}

    pre_ver = parse_nmap_xml(EVID_PRE_DIR / "p1_versiones.xml")
    pre_vuln = parse_nmap_xml(EVID_PRE_DIR / "p3_vuln_safe.xml")
    pre_vulners = parse_nmap_xml(EVID_PRE_DIR / "p4_vulners.xml")
    pre_phpcgi = parse_nmap_xml(EVID_PRE_DIR / "p5_phpcgi.xml")
    pre_mis = parse_nmap_xml(EVID_PRE_DIR / "p6_misconfig.xml")
    pre_nse = parse_nmap_xml(EVID_PRE_DIR / "p8_custom_nse.xml")

    post_ver = parse_nmap_xml(EVID_POST_DIR / "post_versiones.xml")
    post_mis = parse_nmap_xml(EVID_POST_DIR / "post_misconfig.xml")
    post_tls = parse_nmap_xml(EVID_POST_DIR / "post_tls.xml")

    cves, service_counts, raw_occurrences = extract_vulners_cves(pre_vulners)
    if fetch_online:
        meta = enrich_cves_live(cves)
    else:
        # Reuse existing KEV/EPSS enrichment if offline rebuild
        old_by_id = {c["cve"]: c for c in existing.get("cves", [])}
        for entry in cves:
            prev = old_by_id.get(entry["cve"])
            if prev:
                entry["in_kev"] = prev.get("in_kev", False)
                entry["kev_info"] = prev.get("kev_info")
                entry["epss"] = prev.get("epss")
                entry["epss_percentile"] = prev.get("epss_percentile")
        cves.sort(
            key=lambda c: (1 if c["in_kev"] else 0, c["epss"] if c["epss"] is not None else -1.0, c["cvss"]),
            reverse=True,
        )
        meta = existing.get("enrichment_meta", {"kev_fetched": False, "epss_fetched": False})

    hardening = build_hardening_comparison(pre_ver, pre_vuln, pre_mis, pre_nse, post_ver, post_mis, post_tls)
    funnel = {
        "raw_cve_occurrences": raw_occurrences,
        "unique_cves_cvss7": len(cves),
        "in_cisa_kev": sum(1 for c in cves if c["in_kev"]),
        "high_epss_50plus": sum(1 for c in cves if (c["epss"] or 0) >= 50.0),
        "confirmed_active_findings": 5,
        "top_priority_count": 3,
    }

    existing["generated_at"] = datetime.now(timezone.utc).isoformat()
    existing["enrichment_meta"] = meta
    existing["funnel"] = funnel
    existing["service_cve_distribution"] = service_counts
    existing["cves"] = cves
    existing["hardening"] = hardening
    existing["risk_scores"] = compute_risk_scores(hardening, funnel)
    existing["phpcgi_check"] = {
        "cve": "CVE-2012-1823",
        "script": "http-vuln-cve2012-1823",
        "categories": ["exploit", "vuln", "intrusive"],
        "confirmed": bool(find_script_output(pre_phpcgi, 80, "http-vuln-cve2012-1823")),
        "reason": "PHP corre como módulo de Apache (mod_php), no como CGI (php-cgi). Demuestra comprobación activa vs. inferencia por versión.",
    }

    TRIAGE_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    TRIAGE_CACHE_PATH.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")
    return existing
