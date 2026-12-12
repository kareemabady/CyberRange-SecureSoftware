import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    db_file = tmp_path / "test_cr003.sqlite"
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


def test_stored_xss_in_challenge_description_is_escaped(client):
    # Author creates a challenge containing a malicious script payload
    client.post("/login", data={"identity": "sara", "password": "SaraPass!2026"})
    payload = "<script>alert('XSS')</script><img src=x onerror=alert(1)>"
    res = client.post(
        "/manage/new",
        data={
            "title": "XSS Probe",
            "category": "Web",
            "description": payload,
            "points": "100",
            "flag": "flag{xss_test}",
            "hint": "Check HTML escaping",
        },
        follow_redirects=False,
    )
    assert res.status_code == 302

    # Player views the challenge and competition pages
    client.get("/logout")
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})

    chal_page = client.get("/challenge/5")
    assert chal_page.status_code == 200
    assert b"<script>alert('XSS')</script>" not in chal_page.data
    assert b"&lt;script&gt;alert(&#39;XSS&#39;)&lt;/script&gt;" in chal_page.data

    comp_page = client.get("/competition/1")
    assert comp_page.status_code == 200
    assert b"<script>alert('XSS')</script>" not in comp_page.data
    assert b"&lt;script&gt;alert(&#39;XSS&#39;)&lt;/script&gt;" in comp_page.data


def test_normal_challenge_description_renders_cleanly(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    res = client.get("/challenge/1")
    assert res.status_code == 200
    assert b"Inspect how identity and session state are handled." in res.data