import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient
from app.main import app
from tests.conftest import register_user

client = TestClient(app)

import uuid

def run_fuzz():
    # Setup user and assessment
    unique_email = f"fuzzer_{uuid.uuid4().hex[:6]}@example.com"
    auth = register_user(client, unique_email)
    auth_headers = {"Authorization": f"Bearer {auth['access_token']}"}
    
    res = client.post("/api/v1/assessments", json={}, headers=auth_headers)
    assert res.status_code == 201
    assessment_id = res.json()["id"]
    
    url = f"/api/v1/assessments/{assessment_id}/scan-upload"
    
    payloads = [
        ("1. Empty JSON body {}", {}),
        ("2. Missing required fields", {"agent_version": "1.0.0"}),
        ("3. Wrong types", {
            "agent_version": "1.0.0",
            "scanned_at": "2026-07-15T10:00:00Z",
            "checks": {"os_patch_age_days": "not_a_number"}
        }),
        ("4. Extra unexpected fields", {
            "agent_version": "1.0.0",
            "scanned_at": "2026-07-15T10:00:00Z",
            "checks": {},
            "malicious_extra": "true"
        }),
        ("5. SQL injection in text field", {
            "agent_version": "1.0'; DROP TABLE users;--",
            "scanned_at": "2026-07-15T10:00:00Z",
            "checks": {}
        }),
        ("6. Oversized payload (>1MB)", {
            "agent_version": "1.0.0",
            "scanned_at": "2026-07-15T10:00:00Z",
            "checks": {},
            "padding": "A" * 1024 * 1024
        })
    ]
    
    for name, payload in payloads:
        print(f"--- {name} ---")
        response = client.post(url, headers=auth_headers, json=payload)
        print(f"Status: {response.status_code}")
        print(f"Response: {response.text}\n")
        
    print("--- 7. Malformed JSON (truncated body) ---")
    response = client.post(url, headers=auth_headers, data='{"agent_version": "1.0.0", "scanned')
    print(f"Status: {response.status_code}")
    print(f"Response: {response.text}\n")

if __name__ == "__main__":
    run_fuzz()
