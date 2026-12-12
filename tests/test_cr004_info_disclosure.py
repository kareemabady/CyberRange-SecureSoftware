import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    db_file = tmp_path / "test_cr004.sqlite"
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


def test_challenge_api_does_not_expose_flag_hash(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    res = client.get("/api/challenge/1")
    assert res.status_code == 200
    data = res.get_json()
    assert "flag_hash" not in data
    assert b"flag_hash" not in res.data
    assert data["title"] == "Cookie Crumbs"


def test_challenge_api_hides_unpublished_challenges_from_players(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    # Challenge 3 ("Team Spirit") has is_published = 0
    res = client.get("/api/challenge/3")
    assert res.status_code == 404


def test_challenge_api_allows_author_to_view_unpublished_without_flag_hash(client):
    client.post("/login", data={"identity": "sara", "password": "SaraPass!2026"})
    res = client.get("/api/challenge/3")
    assert res.status_code == 200
    data = res.get_json()
    assert "flag_hash" not in data
    assert data["title"] == "Team Spirit"