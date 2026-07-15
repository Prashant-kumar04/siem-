from datetime import datetime, timezone

from fastapi.testclient import TestClient

from tests.conftest import register_user


def _start_assessment(client: TestClient, headers: dict) -> str:
    response = client.post("/api/v1/assessments", json={}, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_full_assessment_flow(client: TestClient, auth_headers: dict):
    controls_response = client.get("/api/v1/controls", headers=auth_headers)
    assert controls_response.status_code == 200
    controls = controls_response.json()
    assert len(controls) >= 24

    assessment_id = _start_assessment(client, auth_headers)
    questionnaire_response = client.put(
        f"/api/v1/assessments/{assessment_id}/questionnaire",
        headers=auth_headers,
        json={"answers": [{"control_id": control["id"], "status": "met", "evidence": "Verified"} for control in controls]},
    )
    assert questionnaire_response.status_code == 200, questionnaire_response.text

    scan_response = client.post(
        f"/api/v1/assessments/{assessment_id}/scan-upload",
        headers=auth_headers,
        json={
            "agent_version": "1.0.0",
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "checks": {
                "edr_process_running": True,
                "os_patch_age_days": 12,
                "firewall_enabled": True,
                "backup_software_detected": True,
                "mfa_policy_detected": True,
            },
        },
    )
    assert scan_response.status_code == 200, scan_response.text
    assert scan_response.json()["status"] == "scanned"

    score_response = client.post(f"/api/v1/assessments/{assessment_id}/score", headers=auth_headers)
    assert score_response.status_code == 200, score_response.text
    score = score_response.json()
    assert score["overall_score"] >= 90
    assert score["maturity_level"] == "Optimized"
    assert len(score["categories"]) == 4

    report_response = client.get(f"/api/v1/assessments/{assessment_id}/report", headers=auth_headers)
    assert report_response.status_code == 200
    assert report_response.headers["content-type"] == "application/pdf"
    assert report_response.content.startswith(b"%PDF")


def test_malformed_scan_json_returns_422(client: TestClient, auth_headers: dict):
    assessment_id = _start_assessment(client, auth_headers)
    response = client.post(
        f"/api/v1/assessments/{assessment_id}/scan-upload",
        headers=auth_headers,
        json={
            "agent_version": "1.0.0",
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "checks": {"edr_process_running": True, "credential_dump": "not allowed"},
        },
    )
    assert response.status_code == 422
    assert response.json()["error_code"] == "SCHEMA_VALIDATION_FAILED"


def test_user_cannot_read_another_org_assessment(client: TestClient):
    first = register_user(client, "first@example.com")
    first_headers = {"Authorization": f"Bearer {first['access_token']}"}
    assessment_id = _start_assessment(client, first_headers)

    second = register_user(client, "second@example.com")
    second_headers = {"Authorization": f"Bearer {second['access_token']}"}
    response = client.get(f"/api/v1/assessments/{assessment_id}", headers=second_headers)

    assert response.status_code == 404
    assert response.json()["error_code"] == "ASSESSMENT_NOT_FOUND"

