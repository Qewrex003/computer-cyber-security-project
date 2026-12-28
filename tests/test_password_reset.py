
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
import app as app_module

from security.passwords import hash_password


# A dummy token with the required URL-safe format
TEST_TOKEN = "A" * 43


def utc_now():
    return datetime.now(timezone.utc).replace(
        tzinfo=None
    )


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


def mock_database(monkeypatch, fetchone_results,
                  fetchall_results=None):
    db = MagicMock()
    cursor = db.cursor.return_value

    cursor.fetchone.side_effect = fetchone_results

    if fetchall_results is not None:
        cursor.fetchall.side_effect = fetchall_results

    monkeypatch.setattr(
        app_module,
        "get_db_connection",
        lambda: db
    )

    return db, cursor


def reset_record(expired=False, used=False):
    return {
        "user_id": 1,
        "expires_at": utc_now() + timedelta(
            minutes=-5 if expired else 10
        ),
        "used_at": utc_now() if used else None
    }


def reset_post(client, password="FreshReset8!"):
    return client.post(
        f"/reset-password/{TEST_TOKEN}",
        data={
            "new_password": password,
            "confirm_password": password
        }
    )


# 1. Reject malformed token
def test_invalid_token_format(client):
    response = client.get(
        "/reset-password/invalid"
    )
    assert response.status_code == 400


# 2. Show form for valid token
def test_valid_reset_link(client, monkeypatch):
    mock_database(
        monkeypatch,
        [reset_record()]
    )

    response = client.get(
        f"/reset-password/{TEST_TOKEN}"
    )

    assert response.status_code == 200
    assert b"Reset Password" in response.data


# 3. Reject expired token
def test_expired_token(client, monkeypatch):
    mock_database(
        monkeypatch,
        [reset_record(expired=True)]
    )

    response = client.get(
        f"/reset-password/{TEST_TOKEN}"
    )

    assert response.status_code == 410


# 4. Reject previously used token
def test_used_token(client, monkeypatch):
    mock_database(
        monkeypatch,
        [reset_record(used=True)]
    )

    response = client.get(
        f"/reset-password/{TEST_TOKEN}"
    )

    assert response.status_code == 410


# 5. Reject weak password before database access
def test_weak_reset_password(client, monkeypatch):

    def reject_database():
        raise AssertionError(
            "Invalid password reached database"
        )

    monkeypatch.setattr(
        app_module,
        "get_db_connection",
        reject_database
    )

    response = reset_post(client, "abc")

    assert response.status_code == 400


# 6. Reject reuse of current password
def test_reset_rejects_current_password(
    client, monkeypatch
):
    old_hash, old_salt, iterations = hash_password(
        "OldValid9!"
    )

    user = {
        "id": 1,
        "password_hash": old_hash,
        "password_salt": old_salt,
        "pbkdf2_iterations": iterations
    }

    locked_token = {
        "id": 1,
        "expires_at": utc_now() + timedelta(minutes=10),
        "used_at": None
    }

    db, _ = mock_database(
        monkeypatch,
        [reset_record(), user, locked_token]
    )

    response = reset_post(client, "OldValid9!")

    assert response.status_code == 409
    db.rollback.assert_called_once()
    db.commit.assert_not_called()


# 7. Successful password reset
def test_successful_password_reset(
    client, monkeypatch
):
    old_hash, old_salt, iterations = hash_password(
        "OldValid9!"
    )

    user = {
        "id": 1,
        "password_hash": old_hash,
        "password_salt": old_salt,
        "pbkdf2_iterations": iterations
    }

    locked_token = {
        "id": 7,
        "expires_at": utc_now() + timedelta(minutes=10),
        "used_at": None
    }

    db, cursor = mock_database(
        monkeypatch,
        [reset_record(), user, locked_token],
        [
            [],  # No previous passwords
            [
                {"id": 4},
                {"id": 3},
                {"id": 2},
                {"id": 1}
            ]
        ]
    )

    response = reset_post(client)

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]

    db.commit.assert_called_once()

    queries = [
        call.args[0]
        for call in cursor.execute.call_args_list
    ]

    assert any(
        "INSERT INTO password_history" in q
        for q in queries
    )

    assert any(
        "UPDATE users" in q
        for q in queries
    )

    assert any(
        "SET used_at" in q
        for q in queries
    )

    assert any(
        "DELETE FROM password_history" in q
        for q in queries
    )


# 8. Unknown email must get a generic response
def test_forgot_unknown_email(client, monkeypatch):
    db, _ = mock_database(monkeypatch, [None])

    response = client.post(
        "/forgot-password",
        data={"email": "unknown@example.com"}
    )

    assert response.status_code == 200
    assert b"If this email is registered" in response.data
    db.commit.assert_called_once()


# 9. Existing email generates a hashed token
def test_forgot_existing_email(
    client, monkeypatch
):
    monkeypatch.setenv("FLASK_DEBUG", "0")

    db, cursor = mock_database(
        monkeypatch,
        [
            {"id": 1},  # Existing user
            None        # No recent reset request
        ]
    )

    response = client.post(
        "/forgot-password",
        data={"email": "testuser01@example.com"}
    )

    assert response.status_code == 200

    insert_call = next(
        call
        for call in cursor.execute.call_args_list
        if "INSERT INTO password_reset_tokens"
        in call.args[0]
    )

    user_id, token_hash, expires_at = (
        insert_call.args[1]
    )

    assert user_id == 1
    assert len(token_hash) == 32
    assert expires_at > utc_now()
    db.commit.assert_called_once()


# 10. CSRF protection
def test_forgot_password_csrf(client, monkeypatch):
    monkeypatch.setitem(
        app_module.app.config,
        "WTF_CSRF_ENABLED", True
    )

    response = client.post(
        "/forgot-password",
        data={"email": "test@example.com"}
    )

    assert response.status_code == 400
