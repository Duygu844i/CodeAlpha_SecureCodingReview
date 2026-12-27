"""Security regression tests for the remediated app."""
import pytest

from secure_app import app as secure


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(secure, "DB", str(tmp_path / "test.db"))
    secure.init_db()
    c = secure.app.test_client()
    c.post("/register", data={"name": "alice", "password": "correct-horse"})
    return c


def login(client, name="alice", password="correct-horse"):
    return client.post("/login", data={"name": name, "password": password},
                       base_url="https://localhost")


def test_normal_login(client):
    assert login(client).status_code == 200


def test_sql_injection_rejected(client):
    assert login(client, name="alice' --", password="x").status_code == 401


def test_password_not_stored_as_md5(client):
    with secure.db() as con:
        stored = con.execute("SELECT pw FROM users").fetchone()[0]
    assert stored.startswith(("scrypt:", "pbkdf2:"))


def test_xss_is_escaped(client):
    body = client.get("/hello", query_string={"name": "<script>x</script>"}).get_data(as_text=True)
    assert "<script>" not in body and "&lt;script&gt;" in body


def test_ping_needs_login(client):
    assert client.get("/ping").status_code == 401


def test_command_injection_rejected(client):
    login(client)
    r = client.get("/ping", query_string={"host": "127.0.0.1; id"}, base_url="https://localhost")
    assert r.status_code == 400


def test_path_traversal_blocked(client):
    assert client.get("/file", query_string={"name": "../app.py"}).status_code == 404


def test_public_file_served(client):
    assert client.get("/file", query_string={"name": "welcome.txt"}).status_code == 200


def test_security_headers(client):
    assert client.get("/hello").headers["X-Content-Type-Options"] == "nosniff"
