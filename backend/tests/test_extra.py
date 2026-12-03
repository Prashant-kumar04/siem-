from fastapi.testclient import TestClient
from tests.conftest import register_user

def test_auth_failures(client: TestClient):
    # No credentials
    assert client.get("/api/v1/controls").status_code == 401
    
    # Invalid token
    assert client.get("/api/v1/controls", headers={"Authorization": "Bearer invalid_token"}).status_code == 401

def test_register_duplicate(client: TestClient):
    email = "dup@example.com"
    register_user(client, email)
    # Register again
    res = client.post("/api/v1/auth/register", json={
        "email": email,
        "password": "SecurePassword123!",
        "organization": {"name": "Test", "industry": "IT", "size": "10-50"}
    })
    assert res.status_code == 409
    assert res.json()["error_code"] == "EMAIL_ALREADY_REGISTERED"

def test_login_invalid(client: TestClient):
    email = "login_fail@example.com"
    register_user(client, email)
    
    res = client.post("/api/v1/auth/login", json={"email": email, "password": "WrongPassword!"})
    assert res.status_code == 401
    assert res.json()["error_code"] == "INVALID_CREDENTIALS"
    
    res = client.post("/api/v1/auth/login", json={"email": "nonexistent@example.com", "password": "SecurePassword123!"})
    assert res.status_code == 401

def test_create_organization(client: TestClient, auth_headers: dict):
    res = client.post("/api/v1/organizations", headers=auth_headers, json={
        "name": "New Org",
        "industry": "Finance",
        "size": "50-100"
    })
    assert res.status_code == 201

def test_create_assessment_wrong_org(client: TestClient, auth_headers: dict):
    res = client.post("/api/v1/assessments", headers=auth_headers, json={"organization_id": "wrong-id"})
    assert res.status_code == 403

def test_update_questionnaire_unknown_control(client: TestClient, auth_headers: dict):
    res = client.post("/api/v1/assessments", json={}, headers=auth_headers)
    assessment_id = res.json()["id"]
    
    res = client.put(f"/api/v1/assessments/{assessment_id}/questionnaire", headers=auth_headers, json={
        "answers": [{"control_id": "fake-id", "status": "met"}]
    })
    assert res.status_code == 422
    assert res.json()["error_code"] == "UNKNOWN_CONTROL"

def test_upload_scan_no_usable_checks(client: TestClient, auth_headers: dict):
    res = client.post("/api/v1/assessments", json={}, headers=auth_headers)
    assessment_id = res.json()["id"]
    
    res = client.post(f"/api/v1/assessments/{assessment_id}/scan-upload", headers=auth_headers, json={
        "agent_version": "1.0.0",
        "scanned_at": "2026-07-15T10:00:00Z",
        "checks": {} # No checks provided
    })
    assert res.status_code == 422
    assert res.json()["error_code"] == "SCAN_NO_USABLE_CHECKS"

def test_download_report_unscored(client: TestClient, auth_headers: dict):
    res = client.post("/api/v1/assessments", json={}, headers=auth_headers)
    assessment_id = res.json()["id"]
    
    res = client.get(f"/api/v1/assessments/{assessment_id}/report", headers=auth_headers)
    assert res.status_code == 409
    assert res.json()["error_code"] == "ASSESSMENT_NOT_SCORED"

def test_trend_routes(client: TestClient, auth_headers: dict):
    auth_res = client.get("/api/v1/controls", headers=auth_headers) # just to get user info if needed, actually let's decode
    
    # To test trend we need the org ID. I'll just create a new user and get it.
    auth = register_user(client, "trend@example.com")
    org_id = auth["organization"]["id"]
    headers = {"Authorization": f"Bearer {auth['access_token']}"}
    
    # Wrong org ID trend
    res = client.get("/api/v1/organizations/fake-org/trend", headers=headers)
    assert res.status_code == 403
    
    # Correct org ID trend
    res = client.get(f"/api/v1/organizations/{org_id}/trend", headers=headers)
    assert res.status_code == 200
    assert isinstance(res.json(), list)

def test_metrics_route(client: TestClient):
    res = client.get("/api/v1/metrics")
    assert res.status_code == 200
