import io
import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    db_file = tmp_path / "test_cr007.sqlite"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()
    (upload_dir / "valid_bundle.txt").write_text("challenge evidence data", encoding="utf-8")
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret",
        DATABASE=str(db_file),
        UPLOAD_FOLDER=str(upload_dir),
    )
    with app.test_client() as client:
        yield client


def test_path_traversal_download_blocked(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    res = client.get("/challenge-file/..%2Ftest_cr007.sqlite")
    assert res.status_code in (400, 404)
    assert b"SQLite format 3" not in res.data


def test_valid_challenge_file_download_works(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    res = client.get("/challenge-file/valid_bundle.txt")
    assert res.status_code == 200
    assert b"challenge evidence data" in res.data


def test_disallowed_file_upload_blocked(client):
    client.post("/login", data={"identity": "sara", "password": "SaraPass!2026"})
    data = {
        "title": "Malicious Upload",
        "category": "Web",
        "description": "Test",
        "points": "100",
        "flag": "flag{test}",
        "hint": "none",
        "file": (io.BytesIO(b"<script>alert(1)</script>"), "../../evil.html"),
    }
    res = client.post("/manage/new", data=data, content_type="multipart/form-data", follow_redirects=True)
    assert res.status_code == 200
    assert b"Invalid or unsupported file type." in res.data