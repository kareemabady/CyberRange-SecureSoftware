import pytest
from app import app, FAILED_LOGINS, MAX_LOGIN_ATTEMPTS


@pytest.fixture
def client(tmp_path):
    FAILED_LOGINS.clear()
    db_file = tmp_path / "test_cr006.sqlite"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(db_file),
        UPLOAD_FOLDER=str(upload_dir),
    )
    with app.test_client() as client:
        yield client
    FAILED_LOGINS.clear()


def test_login_rate_limit_blocks_brute_force(client):
    for _ in range(MAX_LOGIN_ATTEMPTS):
        res = client.post("/login", data={"identity": "admin", "password": "WrongPassword!"})
        assert res.status_code == 200
        assert b"Invalid credentials." in res.data

    blocked = client.post("/login", data={"identity": "admin", "password": "AdminPass!2026"})
    assert blocked.status_code == 429
    assert b"Too many failed login attempts." in blocked.data


def test_successful_login_resets_failed_attempts(client):
    for _ in range(MAX_LOGIN_ATTEMPTS - 1):
        client.post("/login", data={"identity": "maya", "password": "WrongPassword!"})

    ok = client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"}, follow_redirects=False)
    assert ok.status_code == 302
    assert "/dashboard" in ok.headers["Location"]