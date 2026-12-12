import sqlite3
import pytest
from app import app, db


@pytest.fixture
def client(tmp_path):
    db_file = tmp_path / "test_cr005.sqlite"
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


def test_duplicate_flag_submission_awards_points_once(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})

    res1 = client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"}, follow_redirects=True)
    assert res1.status_code == 200
    assert b"Correct flag! Points added." in res1.data

    res2 = client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"}, follow_redirects=True)
    assert res2.status_code == 200
    assert b"Challenge already solved by your team." in res2.data

    lb = client.get("/leaderboard/1").data.decode("utf-8")
    assert "<td>NullPointers</td><td>100</td>" in lb


def test_teammate_cannot_re_score_solved_challenge(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    client.get("/logout")

    client.post("/register", data={"username": "ali", "email": "ali@cyberrange.local", "password": "AliPass!2026"})
    client.post("/team/join", data={"team_id": "1", "invite_code": "NULL-2026"})

    res = client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"}, follow_redirects=True)
    assert b"Challenge already solved by your team." in res.data

    lb = client.get("/leaderboard/1").data.decode("utf-8")
    assert "<td>NullPointers</td><td>100</td>" in lb


def test_db_unique_constraint_prevents_race_condition_double_solve(client):
    client.get("/login")
    with app.app_context():
        conn = db()
        conn.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(1,1,100)")
        conn.commit()
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(1,1,100)")