
import pytest
import app as app_module


class FakeDatabase:
    def __init__(self):
        self.customers = []
        self.queries = []
        self.committed = False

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

        if "INSERT INTO customers" in query:
            name, email, phone = params

            self.db.customers.append({
                "id": len(self.db.customers) + 1,
                "full_name": name,
                "email": email,
                "phone": phone
            })

    def fetchall(self):
        return list(reversed(self.db.customers))[:20]

    def close(self):
        pass


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(
        app_module.app.config, "TESTING", True
    )
    monkeypatch.setitem(
        app_module.app.config,
        "WTF_CSRF_ENABLED", False
    )

    return app_module.app.test_client()


def authenticate(client):
    with client.session_transaction() as session:
        session["user_id"] = 1


def test_add_customer(client, monkeypatch):
    db = FakeDatabase()

    monkeypatch.setattr(
        app_module, "get_db_connection", lambda: db
    )

    authenticate(client)

    response = client.post("/customers", data={
        "full_name": "John Smith",
        "email": "john@example.com",
        "phone": "0501234567"
    })

    assert response.status_code == 302
    assert db.committed is True
    assert db.customers[0]["full_name"] == "John Smith"

    query, params = db.queries[0]

    # Check that SQL uses parameters
    assert "%s" in query
    assert "John Smith" not in query
    assert params[0] == "John Smith"


def test_anonymous_cannot_add(client, monkeypatch):
    def reject_database():
        raise AssertionError("Database must not be used")

    monkeypatch.setattr(
        app_module, "get_db_connection", reject_database
    )

    response = client.post("/customers", data={
        "full_name": "John Smith"
    })

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_invalid_customer_name(client, monkeypatch):
    authenticate(client)

    def reject_database():
        raise AssertionError("Invalid input reached database")

    monkeypatch.setattr(
        app_module, "get_db_connection", reject_database
    )

    response = client.post("/customers", data={
        "full_name": "A"
    })

    assert response.status_code == 302


def test_customer_csrf_protection(client, monkeypatch):
    monkeypatch.setitem(
        app_module.app.config,
        "WTF_CSRF_ENABLED", True
    )

    authenticate(client)

    response = client.post("/customers", data={
        "full_name": "John Smith"
    })

    assert response.status_code == 400


def test_customer_html_escaped(client, monkeypatch):
    db = FakeDatabase()

    monkeypatch.setattr(
        app_module, "get_db_connection", lambda: db
    )

    authenticate(client)

    name = "<script>alert(1)</script>"

    client.post("/customers", data={
        "full_name": name
    })

    response = client.get("/dashboard")

    assert response.status_code == 200

    # User content must not become executable HTML
    assert b"<script>alert(1)</script>" not in response.data

    # HTML special characters should be escaped
    assert b"&lt;script&gt;" in response.data
