from fastapi.testclient import TestClient
from tests.conftest import register_user
from app.db.session import get_db
from app.models import ScoreResult

def test_trend_race_condition(client: TestClient):
    # Register and create assessment
    email = "race@example.com"
    auth = register_user(client, email)
    headers = {"Authorization": f"Bearer {auth['access_token']}"}
    
    res = client.post("/api/v1/assessments", json={}, headers=headers)
    assessment_id = res.json()["id"]
    
    # Compute scores to mark it complete
    client.post(f"/api/v1/assessments/{assessment_id}/score", headers=headers)
    
    # Delete the score results manually
    db_gen = get_db()
    db = next(db_gen)
    db.query(ScoreResult).filter(ScoreResult.assessment_id == assessment_id).delete()
    db.commit()
    
    # Fetch trend, which should trigger the recompute
    res = client.get(f"/api/v1/organizations/{auth['organization']['id']}/trend", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert len(data) > 0
    assert data[0]["assessment_id"] == assessment_id
