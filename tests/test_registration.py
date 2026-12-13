
import pytest
import mysql.connector
import app as app_module

from security.passwords import verify_password


# Fake database cursor
class FakeCursor:
    def __init__(self):
        self.query = None
        self.params = None
        self.error = None

    def execute(self, query, params):
        if self.error:
            raise self.error

        self.query = query
        self.params = params

    def close(self):
        pass


# Fake database connection
class FakeConnection:
    def __init__(self):
        self.fake_cursor = FakeCursor()
        self.committed = False
        self.rolled_back = False

    def cursor(self):
        return self.fake_cursor

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True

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


def test_successful_registration(client, monkeypatch):
    fake_db = FakeConnection()

    monkeypatch.setattr(
        app_module,
        "get_db_connection",
        lambda: fake_db
    )

    response = client.post("/register", data={
        "username": "testuser02",
        "email": "test02@example.com",
        "password": "ValidCode9!",
        "confirm_password": "ValidCode9!"
    })

    assert response.status_code == 302
    assert fake_db.committed is True

    query = fake_db.fake_cursor.query
    params = fake_db.fake_cursor.params

    assert "INSERT INTO users" in query
    assert "%s" in query
    assert params[0] == "testuser02"

    # Verify stored password hash
    assert len(params[2]) == 32
    assert len(params[3]) == 16

    assert verify_password(
        "ValidCode9!",
        params[2],
        params[3],
        params[4]
    ) is True


def test_weak_password_rejected(client, monkeypatch):
    def reject_database_connection():
        raise AssertionError(
            "Database should not be accessed"
        )

    monkeypatch.setattr(
        app_module,
        "get_db_connection",
        reject_database_connection
    )

    response = client.post("/register", data={
        "username": "testuser03",
        "email": "test03@example.com",
        "password": "123456",
        "confirm_password": "123456"
    })

    assert response.status_code == 400
    assert b"Password is too short" in response.data


def test_duplicate_user(client, monkeypatch):
    fake_db = FakeConnection()

    fake_db.fake_cursor.error = (
        mysql.connector.IntegrityError(
            errno=1062,
            msg="Duplicate entry"
        )
    )

    monkeypatch.setattr(
        app_module,
        "get_db_connection",
        lambda: fake_db
    )

    response = client.post("/register", data={
        "username": "testuser01",
        "email": "testuser01@example.com",
        "password": "ValidCode9!",
        "confirm_password": "ValidCode9!"
    })

    assert response.status_code == 409
    assert fake_db.rolled_back is True
    assert b"already registered" in response.data


def test_csrf_protection(monkeypatch):
    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )
    monkeypatch.setitem(
        app_module.app.config, "WTF_CSRF_ENABLED", True
    )

    client = app_module.app.test_client()

    response = client.post("/register", data={
        "username": "testuser04",
        "email": "test04@example.com",
        "password": "ValidCode9!",
        "confirm_password": "ValidCode9!"
    })

    # No CSRF token provided
    assert response.status_code == 400


def test_login_page():
    client = app_module.app.test_client()

    response = client.get("/login")

    assert response.status_code == 200
    assert b"Sign In" in response.data
    assert b'name="username"' in response.data
    assert b'name="password"' in response.data
    assert b'name="csrf_token"' in response.data
