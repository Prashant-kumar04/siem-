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


def test_score_requires_all_controls_and_exposes_progress(client: TestClient, auth_headers: dict):
    controls = client.get("/api/v1/controls", headers=auth_headers).json()
    assessment_id = _start_assessment(client, auth_headers)

    progress = client.get(f"/api/v1/assessments/{assessment_id}/progress", headers=auth_headers)
    assert progress.status_code == 200
    assert progress.json() == {
        "answered": 0,
        "total": len(controls),
        "missing_codes": [control["code"] for control in controls],
    }

    incomplete = client.post(f"/api/v1/assessments/{assessment_id}/score", headers=auth_headers)
    assert incomplete.status_code == 422
    assert incomplete.json()["error_code"] == "ASSESSMENT_INCOMPLETE"
    assert len(incomplete.json()["missing"]) == len(controls)

    questionnaire = client.put(
        f"/api/v1/assessments/{assessment_id}/questionnaire",
        headers=auth_headers,
        json={"answers": [{"control_id": controls[0]["id"], "status": "met"}]},
    )
    assert questionnaire.status_code == 200
    progress = client.get(f"/api/v1/assessments/{assessment_id}/progress", headers=auth_headers).json()
    assert progress["answered"] == 1
    assert progress["total"] == len(controls)
    assert controls[0]["code"] not in progress["missing_codes"]

    answers = client.put(
        f"/api/v1/assessments/{assessment_id}/questionnaire",
        headers=auth_headers,
        json={"answers": [{"control_id": control["id"], "status": "met"} for control in controls]},
    )
    assert answers.status_code == 200
    complete = client.post(f"/api/v1/assessments/{assessment_id}/score", headers=auth_headers)
    assert complete.status_code == 200
    assert complete.json()["overall_score"] == 100.0


def test_duplicate_control_answers_are_rejected(client: TestClient, auth_headers: dict):
    control = client.get("/api/v1/controls", headers=auth_headers).json()[0]
    assessment_id = _start_assessment(client, auth_headers)
    response = client.put(
        f"/api/v1/assessments/{assessment_id}/questionnaire",
        headers=auth_headers,
        json={
            "answers": [
                {"control_id": control["id"], "status": "met"},
                {"control_id": control["id"], "status": "not_met"},
            ]
        },
    )
    assert response.status_code == 422
    assert response.json()["error_code"] == "SCHEMA_VALIDATION_FAILED"


def test_scan_conflict_does_not_lower_questionnaire_score(client: TestClient, auth_headers: dict):
    controls = client.get("/api/v1/controls", headers=auth_headers).json()
    assessment_id = _start_assessment(client, auth_headers)
    answers = client.put(
        f"/api/v1/assessments/{assessment_id}/questionnaire",
        headers=auth_headers,
        json={"answers": [{"control_id": control["id"], "status": "met"} for control in controls]},
    )
    assert answers.status_code == 200

    scan = client.post(
        f"/api/v1/assessments/{assessment_id}/scan-upload",
        headers=auth_headers,
        json={
            "agent_version": "1.0.0",
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "checks": {
                "edr_process_running": False,
                "os_patch_age_days": 14,
                "firewall_enabled": True,
                "backup_software_detected": False,
                "mfa_policy_detected": None,
            },
        },
    )
    assert scan.status_code == 200

    score = client.post(f"/api/v1/assessments/{assessment_id}/score", headers=auth_headers)
    assert score.status_code == 200
    assert score.json()["overall_score"] == 100.0

    evidence = client.get(f"/api/v1/assessments/{assessment_id}/evidence", headers=auth_headers)
    assert evidence.status_code == 200
    by_code = {item["code"]: item for item in evidence.json()}
    assert by_code["PREV-03"]["effective_source"] == "questionnaire"
    assert by_code["PREV-03"]["conflict"] is True
    assert by_code["DET-04"]["effective_source"] == "questionnaire"
    assert by_code["DET-04"]["conflict"] is True

    changed = client.put(
        f"/api/v1/assessments/{assessment_id}/questionnaire",
        headers=auth_headers,
        json={"answers": [{"control_id": controls[0]["id"], "status": "not_met"}]},
    )
    assert changed.status_code == 200
    assert changed.json()["scores"] == []
    assert changed.json()["status"] == "draft"
    assert changed.json()["completed_at"] is None
    report = client.get(f"/api/v1/assessments/{assessment_id}/report", headers=auth_headers)
    assert report.status_code == 409
    assert report.json()["error_code"] == "ASSESSMENT_NOT_SCORED"


def test_scan_upload_invalidates_a_saved_score(client: TestClient, auth_headers: dict):
    controls = client.get("/api/v1/controls", headers=auth_headers).json()
    assessment_id = _start_assessment(client, auth_headers)
    saved = client.put(
        f"/api/v1/assessments/{assessment_id}/questionnaire",
        headers=auth_headers,
        json={"answers": [{"control_id": control["id"], "status": "met"} for control in controls]},
    )
    assert saved.status_code == 200
    assert client.post(f"/api/v1/assessments/{assessment_id}/score", headers=auth_headers).status_code == 200

    updated = client.post(
        f"/api/v1/assessments/{assessment_id}/scan-upload",
        headers=auth_headers,
        json={
            "agent_version": "1.0.0",
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "checks": {"edr_process_running": True, "os_patch_age_days": 14},
        },
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "scanned"
    assert updated.json()["completed_at"] is None
    assert updated.json()["scores"] == []

