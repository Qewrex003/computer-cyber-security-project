
import pytest
import app as app_module

from security.passwords import hash_password


class FakeDB:
    def __init__(self):
        password_hash, salt, iterations = hash_password(
            "ValidCode9!"
        )

        self.user = {
            "id": 1,
            "password_hash": password_hash,
            "password_salt": salt,
            "pbkdf2_iterations": iterations,
            "failed_login_attempts": 0,
            "locked_until": None,
        }

        self.committed = False
        self.queries = []

    def cursor(self, dictionary=False):
        return FakeCursor(self)

    def commit(self):
        self.committed = True

    def rollback(self):
        pass

    def close(self):
        pass


class FakeCursor:
    def __init__(self, db):
        self.db = db

    def execute(self, query, params=None):
        self.db.queries.append((query, params))

        if "UPDATE users" in query:
            if "failed_login_attempts = 0" in query:
                self.db.user["failed_login_attempts"] = 0
                self.db.user["locked_until"] = None
            else:
                attempts, locked_until, user_id = params
                self.db.user["failed_login_attempts"] = attempts
                self.db.user["locked_until"] = locked_until

    def fetchone(self):
        return dict(self.db.user)

    def close(self):
        pass


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )
    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", False
    )

    return app_module.app.test_client()


def test_login_success(client, monkeypatch):
    db = FakeDB()

    monkeypatch.setattr(
        app_module, "get_db_connection", lambda: db
    )

    response = client.post("/login", data={
        "username": "testuser01",
        "password": "ValidCode9!"
    })

    assert response.status_code == 302
    assert "/dashboard" in response.headers["Location"]
    assert db.committed is True

    with client.session_transaction() as session:
        assert session["user_id"] == 1


def test_wrong_password(client, monkeypatch):
    db = FakeDB()

    monkeypatch.setattr(
        app_module, "get_db_connection", lambda: db
    )

    response = client.post("/login", data={
        "username": "testuser01",
        "password": "WrongCode9!"
    })

    assert response.status_code == 401
    assert db.user["failed_login_attempts"] == 1


def test_account_lockout(client, monkeypatch):
    db = FakeDB()

    monkeypatch.setattr(
        app_module, "get_db_connection", lambda: db
    )

    for _ in range(3):
        response = client.post("/login", data={
            "username": "testuser01",
            "password": "WrongCode9!"
        })

        assert response.status_code == 401

    assert db.user["failed_login_attempts"] == 3
    assert db.user["locked_until"] is not None

    # Even the correct password must be rejected
    response = client.post("/login", data={
        "username": "testuser01",
        "password": "ValidCode9!"
    })

    assert response.status_code == 401


def test_logout(client):
    with client.session_transaction() as session:
        session["user_id"] = 1

    response = client.post("/logout")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]

    with client.session_transaction() as session:
        assert "user_id" not in session

    response = client.get("/dashboard")
    assert response.status_code == 302


def test_login_csrf_protection(monkeypatch):
    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )
    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", True
    )

    client = app_module.app.test_client()

    response = client.post("/login", data={
        "username": "testuser01",
        "password": "ValidCode9!"
    })

    assert response.status_code == 400
