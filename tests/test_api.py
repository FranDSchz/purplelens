"""Integration & security tests for PurpleLens FastAPI endpoints."""

from fastapi.testclient import TestClient

from purplelens.api import app

client = TestClient(app)


def test_health_endpoint():
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert "containers" in body


def test_state_and_triage_endpoints():
    state = client.get("/api/state")
    assert state.status_code == 200
    payload = state.json()
    assert payload["data"]["funnel"]["unique_cves_cvss7"] >= 200
    assert payload["data"]["risk_scores"]["before_score"] > payload["data"]["risk_scores"]["after_score"]
    assert len(payload["actions"]) == 5

    triage = client.get("/api/triage")
    assert triage.status_code == 200
    assert len(triage.json()["confirmed_findings"]) >= 5


def test_alerts_snapshot_mode():
    res = client.get("/api/alerts?mode=snapshot")
    assert res.status_code == 200
    body = res.json()
    assert body["mode"] == "offline_snapshot"
    assert body["counts_by_sid"]["1000001"] >= 1
    assert body["counts_by_sid"]["1000003"] >= 1


def test_cvss_calculate_endpoint():
    res = client.post(
        "/api/cvss/calculate",
        json={"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    )
    assert res.status_code == 200
    assert res.json()["base_score"] == 9.8
    assert res.json()["severity"] == "Critical"


def test_action_allowlist_blocks_injection_attempts():
    """Security test: arbitrary commands or encoded traversal must be rejected."""
    for malicious in ("act1_blindspot;whoami", "custom_cmd", "$(id)", "act1|cat", "..%2F..%2Fetc%2Fpasswd"):
        res = client.get(f"/api/actions/{malicious}/stream")
        assert res.status_code in (400, 404)
        assert "root:" not in res.text


def test_export_csv_and_json():
    csv_res = client.get("/api/export/csv")
    assert csv_res.status_code == 200
    assert "CVE,Service,Port,CVSS,In_CISA_KEV,EPSS_Pct" in csv_res.text
    assert "CVE-2011-2523" in csv_res.text

    json_res = client.get("/api/export/json")
    assert json_res.status_code == 200
    assert "cves" in json_res.json()
