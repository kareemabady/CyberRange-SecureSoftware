import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    db_file = tmp_path / "test_cr001.sqlite"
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


def test_login_sqli_bypass_blocked(client):
    res = client.post(
        "/login",
        data={"identity": "' OR '1'='1", "password": "wrongpassword"},
        follow_redirects=False,
    )
    assert res.status_code == 200
    assert b"Invalid credentials." in res.data


def test_login_valid_user_succeeds(client):
    res = client.post(
        "/login",
        data={"identity": "maya", "password": "MayaPass!2026"},
        follow_redirects=False,
    )
    assert res.status_code == 302
    assert "/dashboard" in res.headers["Location"]


def test_search_sqli_union_blocked(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    payload = "' UNION SELECT 1, username, password_hash, 4 FROM users--"
    res = client.get("/search", query_string={"q": payload})
    assert res.status_code == 200
    assert b"scrypt:" not in res.data


def test_search_normal_query_works(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    res = client.get("/search", query_string={"q": "Cookie"})
    assert res.status_code == 200
    assert b"Cookie Crumbs" in res.data