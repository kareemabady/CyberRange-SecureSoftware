import sqlite3
import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    db_file = tmp_path / "test_cr002.sqlite"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()

    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(db_file),
        UPLOAD_FOLDER=str(upload_dir),
    )

    with app.test_client() as test_client:
        yield test_client


def test_player_cannot_escalate_privileges(client):
    # Login as a normal player
    login_response = client.post(
        "/login",
        data={
            "identity": "maya",
            "password": "MayaPass!2026",
        },
    )
    assert login_response.status_code == 302

    # Attempt privilege escalation through a forged POST parameter
    response = client.post(
        "/profile",
        data={
            "email": "maya.updated@example.com",
            "role": "admin",
        },
    )
    assert response.status_code == 302

    # Verify the database was not modified to grant admin privileges
    with sqlite3.connect(app.config["DATABASE"]) as conn:
        user = conn.execute(
            "SELECT role, email FROM users WHERE username = ?",
            ("maya",),
        ).fetchone()

    assert user is not None
    assert user[0] == "player"
    assert user[1] == "maya.updated@example.com"

    # Verify access to admin functionality is still denied
    admin_response = client.get("/manage")
    assert admin_response.status_code == 403


def test_profile_does_not_display_role_field(client):
    client.post(
        "/login",
        data={
            "identity": "maya",
            "password": "MayaPass!2026",
        },
    )

    response = client.get("/profile")

    assert response.status_code == 200
    assert b"Role preference" not in response.data