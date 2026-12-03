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

    controls = client.get("/api/v1/controls", headers=headers).json()
    saved = client.put(
        f"/api/v1/assessments/{assessment_id}/questionnaire",
        headers=headers,
        json={"answers": [{"control_id": control["id"], "status": "met"} for control in controls]},
    )
    assert saved.status_code == 200
    score = client.post(f"/api/v1/assessments/{assessment_id}/score", headers=headers)
    assert score.status_code == 200
    
    # Delete the score results manually
    db_gen = get_db()
    db = next(db_gen)
    db.query(ScoreResult).filter(ScoreResult.assessment_id == assessment_id).delete()
    db.commit()
    
    # Fetching trend must not recompute or write missing scores.
    res = client.get(f"/api/v1/organizations/{auth['organization']['id']}/trend", headers=headers)
    assert res.status_code == 200
    assert res.json() == []
    assert db.query(ScoreResult).filter(ScoreResult.assessment_id == assessment_id).count() == 0
