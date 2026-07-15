import os
import sys
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient
from app.main import app
from tests.conftest import register_user

client = TestClient(app)

def run_tenant_test():
    # User A in Org A
    user_a = register_user(client, "user_a@orga.com")
    headers_a = {"Authorization": f"Bearer {user_a['access_token']}"}
    
    # User B in Org B
    user_b = register_user(client, "user_b@orgb.com")
    headers_b = {"Authorization": f"Bearer {user_b['access_token']}"}
    
    # A creates assessment
    res_a = client.post("/api/v1/assessments", json={}, headers=headers_a)
    assessment_a = res_a.json()["id"]
    
    print("--- Attempting GET /assessments/{id} for Org A's assessment using User B's token ---")
    res = client.get(f"/api/v1/assessments/{assessment_a}", headers=headers_b)
    print(f"Status: {res.status_code}")
    print(f"Response: {res.text}\n")

if __name__ == "__main__":
    run_tenant_test()
