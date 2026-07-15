from fastapi.testclient import TestClient
from tests.conftest import register_user
from app.db.session import get_db
from app.models import User
from app.main import app
from app.core.security import hash_password

def test_login_success(client: TestClient):
    email = "login_success@example.com"
    pwd = "correct-horse-battery"
    register_user(client, email)
    
    res = client.post("/api/v1/auth/login", json={"email": email, "password": pwd})
    assert res.status_code == 200
    data = res.json()
    assert "access_token" in data
    assert data["user"]["email"] == email

def test_admin_role_rejection(client: TestClient):
    email = "viewer@example.com"
    auth = register_user(client, email)
    
    # Directly modify the user role in DB to simulate a viewer user
    # since registration currently hardcodes "admin".
    db_gen = get_db()
    db = next(db_gen)
    user = db.query(User).filter(User.email == email).first()
    user.role = "viewer"
    db.commit()
    
    headers = {"Authorization": f"Bearer {auth['access_token']}"}
    
    # Try an admin route
    res = client.post("/api/v1/organizations", headers=headers, json={
        "name": "Another Org",
        "industry": "Finance",
        "size": "50-100"
    })
    
    assert res.status_code == 403
    assert res.json()["error_code"] == "ADMIN_REQUIRED"

def test_invalid_token_but_user_missing(client: TestClient):
    # Register, get token, then delete user
    email = "delete_me@example.com"
    auth = register_user(client, email)
    
    db_gen = get_db()
    db = next(db_gen)
    user = db.query(User).filter(User.email == email).first()
    db.delete(user)
    db.commit()
    
    headers = {"Authorization": f"Bearer {auth['access_token']}"}
    res = client.get("/api/v1/controls", headers=headers)
    assert res.status_code == 401
