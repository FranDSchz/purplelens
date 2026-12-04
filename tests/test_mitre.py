"""Unit tests for MITRE ATT&CK matrix coverage mapping."""

from purplelens.mitre import build_mitre_matrix


def test_mitre_matrix_reflects_live_sids_and_hardening():
    counts = {"1000001": 3, "1000002": 1, "1000003": 1, "1000004": 2, "1000005": 1}
    checks = [
        {"id": "bindshell_1524", "mitigated": True},
        {"id": "mysql_root", "mitigated": True},
        {"id": "ftp_anon", "mitigated": True},
        {"id": "http_trace", "mitigated": True},
        {"id": "smtp_tls", "mitigated": True},
        {"id": "postgres_bind", "mitigated": True},
        {"id": "legacy_surface", "mitigated": True},
    ]
    matrix = build_mitre_matrix(counts, checks)
    assert len(matrix["tactics"]) == 5
    assert matrix["summary"]["total_techniques"] == 6
    assert matrix["summary"]["ids_triggered"] == 6
    assert matrix["summary"]["hardening_mitigated"] == 6
    assert matrix["summary"]["host_blindspots"] == 3
