"""Unit tests for Nmap XML (-oX) parser, CVE deduplication, and Risk Score model."""

from purplelens.nmap_parser import (
    build_hardening_comparison,
    compute_risk_scores,
    extract_vulners_cves,
    parse_nmap_xml,
)
from purplelens.paths import EVID_POST_DIR, EVID_PRE_DIR


def test_parse_real_pre_and_post_xmls():
    pre_ver = parse_nmap_xml(EVID_PRE_DIR / "p1_versiones.xml")
    post_ver = parse_nmap_xml(EVID_POST_DIR / "post_versiones.xml")

    assert pre_ver["exists"] is True
    assert post_ver["exists"] is True

    pre_open = [p for p in pre_ver["ports"] if p["state"] == "open"]
    post_open = [p for p in post_ver["ports"] if p["state"] == "open"]
    assert len(pre_open) == 21
    assert len(post_open) == 12


def test_extract_vulners_cves_includes_prefixed_postgresql():
    vulners_xml = parse_nmap_xml(EVID_PRE_DIR / "p4_vulners.xml")
    cves, svc_counts, raw_count = extract_vulners_cves(vulners_xml, min_cvss=7.0)

    assert len(cves) >= 200
    assert raw_count >= len(cves)
    pg_key = next(k for k in svc_counts if "PostgreSQL" in k)
    assert svc_counts[pg_key] == 126
    assert any(c["cve"] == "CVE-2011-2523" for c in cves)


def test_hardening_comparison_all_seven_controls_mitigated():
    hardening = build_hardening_comparison(
        parse_nmap_xml(EVID_PRE_DIR / "p1_versiones.xml"),
        parse_nmap_xml(EVID_PRE_DIR / "p3_vuln_safe.xml"),
        parse_nmap_xml(EVID_PRE_DIR / "p6_misconfig.xml"),
        parse_nmap_xml(EVID_PRE_DIR / "p8_custom_nse.xml"),
        parse_nmap_xml(EVID_POST_DIR / "post_versiones.xml"),
        parse_nmap_xml(EVID_POST_DIR / "post_misconfig.xml"),
        parse_nmap_xml(EVID_POST_DIR / "post_tls.xml"),
    )

    assert hardening["has_post_data"] is True
    assert hardening["open_ports_before"] == 21
    assert hardening["open_ports_after"] == 12
    assert hardening["ports_closed_delta"] == 9
    assert len(hardening["checks"]) == 7
    assert all(c["mitigated"] for c in hardening["checks"])

    scores = compute_risk_scores(hardening, {"in_cisa_kev": 2})
    assert scores["before_score"] >= 90
    assert scores["after_score"] < scores["before_score"]
    assert scores["reduction_pct"] >= 60
