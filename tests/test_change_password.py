
from unittest.mock import MagicMock

import pytest
import app as app_module

from security.passwords import hash_password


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


@pytest.fixture
def fake_database(monkeypatch):

    # Create a simulated user with a real PBKDF2 hash
    password_hash, salt, iterations = hash_password(
        "ValidCode9!"
    )

    db = MagicMock()
    cursor = db.cursor.return_value

    cursor.fetchone.return_value = {
        "id": 1,
        "password_hash": password_hash,
        "password_salt": salt,
        "pbkdf2_iterations": iterations
    }

    monkeypatch.setattr(
        app_module,
        "get_db_connection",
        lambda: db
    )

    return db, cursor


def authenticate(client):
    with client.session_transaction() as session:
        session["user_id"] = 1


def change_password_request(
    client,
    current="ValidCode9!",
    new="FreshStrong8!"
):
    return client.post("/change-password", data={
        "current_password": current,
        "new_password": new,
        "confirm_password": new
    })


# Test 1: Page requires authentication
def test_change_password_requires_login(client):

    response = client.get("/change-password")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]

    response = change_password_request(client)

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


# Test 2: Authenticated user can open the page
def test_change_password_page(client):

    authenticate(client)

    response = client.get("/change-password")

    assert response.status_code == 200
    assert b"Current Password" in response.data


# Test 3: Incorrect current password
def test_wrong_current_password(
    client, fake_database
):

    db, cursor = fake_database
    authenticate(client)

    response = change_password_request(
        client,
        current="WrongCode9!"
    )

    assert response.status_code == 401
    db.rollback.assert_called_once()
    db.commit.assert_not_called()


# Test 4: Reject weak new password
def test_weak_new_password(client, monkeypatch):

    authenticate(client)

    database_called = []

    def reject_database():
        database_called.append(True)
        raise AssertionError("Database should not be used")

    monkeypatch.setattr(
        app_module,
        "get_db_connection",
        reject_database
    )

    response = change_password_request(
        client,
        new="abc"
    )

    assert response.status_code == 400
    assert database_called == []


# Test 5: Reject current password reuse
def test_cannot_reuse_current_password(
    client, fake_database
):

    db, cursor = fake_database
    authenticate(client)

    response = change_password_request(
        client,
        new="ValidCode9!"
    )

    assert response.status_code == 409
    db.rollback.assert_called_once()
    db.commit.assert_not_called()


# Test 6: Reject previous password reuse
def test_cannot_reuse_previous_password(
    client, fake_database
):

    db, cursor = fake_database
    authenticate(client)

    old_hash, old_salt, old_iterations = hash_password(
        "LegacyCode7!"
    )

    cursor.fetchall.return_value = [{
        "password_hash": old_hash,
        "password_salt": old_salt,
        "pbkdf2_iterations": old_iterations
    }]

    response = change_password_request(
        client,
        new="LegacyCode7!"
    )

    assert response.status_code == 409
    db.rollback.assert_called_once()
    db.commit.assert_not_called()


# Test 7: Successful password update
def test_successful_password_change(
    client, fake_database
):

    db, cursor = fake_database
    authenticate(client)

    # First fetch: previous passwords
    # Second fetch: history IDs for cleanup
    cursor.fetchall.side_effect = [
        [],
        [{"id": 4}, {"id": 3}, {"id": 2}, {"id": 1}]
    ]

    response = change_password_request(client)

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]

    db.commit.assert_called_once()

    queries = [
        call.args[0]
        for call in cursor.execute.call_args_list
    ]

    assert any(
        "INSERT INTO password_history" in query
        for query in queries
    )

    assert any(
        "UPDATE users" in query
        for query in queries
    )

    assert any(
        "DELETE FROM password_history" in query
        for query in queries
    )

    # Verify that a new hash and salt were generated
    update_call = next(
        call
        for call in cursor.execute.call_args_list
        if "UPDATE users" in call.args[0]
    )

    new_hash, new_salt, iterations, user_id = (
        update_call.args[1][:4]
    )

    assert user_id == 1
    assert len(new_hash) == 32
    assert len(new_salt) == 16
    assert iterations > 0

    # Session must be cleared after password change
    with client.session_transaction() as session:
        assert "user_id" not in session


# Test 8: CSRF protection
def test_change_password_csrf(client, monkeypatch):

    authenticate(client)

    monkeypatch.setitem(
        app_module.app.config,
        "WTF_CSRF_ENABLED", True
    )

    response = change_password_request(client)

    assert response.status_code == 400
