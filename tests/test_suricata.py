"""Unit tests for Suricata EVE JSON parser and topology state derivation."""

from purplelens.paths import EVE_SNAPSHOT_PATH
from purplelens.suricata import parse_eve_file


def test_parse_curated_eve_snapshot():
    parsed = parse_eve_file(EVE_SNAPSHOT_PATH)
    assert parsed["total_alerts"] >= 7
    counts = parsed["counts_by_sid"]

    # All 5 TP3 + behavioral + compensatory rules must appear in the curated snapshot
    for expected_sid in ("1000001", "1000002", "1000003", "1000004", "1000005"):
        assert counts.get(expected_sid, 0) >= 1

    assert parsed["topology_status"] == "critical_backdoor"
    assert all("timestamp" in a and "sid" in a for a in parsed["alerts"])
