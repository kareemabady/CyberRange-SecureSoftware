import pytest
from flask import Flask
from flask.sessions import SecureCookieSessionInterface
from app import app

INITIAL_SECRET_KEY = app.config["SECRET_KEY"]


@pytest.fixture
def client(tmp_path):
    prev_secret = app.config.get("SECRET_KEY")
    db_file = tmp_path / "test_cr008.sqlite"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()
    app.config.update(
        TESTING=True,
        SECRET_KEY=INITIAL_SECRET_KEY,
        DATABASE=str(db_file),
        UPLOAD_FOLDER=str(upload_dir),
    )
    with app.test_client() as client:
        yield client
    app.config["SECRET_KEY"] = prev_secret


def test_secret_key_is_not_hardcoded_default():
    assert INITIAL_SECRET_KEY != "cyberrange-dev-secret-change-me"
    assert len(INITIAL_SECRET_KEY) >= 32


def test_forged_session_with_hardcoded_secret_rejected(client):
    fake_app = Flask("forged")
    fake_app.secret_key = "cyberrange-dev-secret-change-me"
    serializer = SecureCookieSessionInterface().get_signing_serializer(fake_app)
    forged_cookie = serializer.dumps({"user_id": 1, "role": "admin"})

    client.set_cookie("session", forged_cookie)
    res = client.get("/manage", follow_redirects=False)
    assert res.status_code == 302
    assert "/login" in res.headers["Location"]


def test_session_cookie_security_flags():
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"