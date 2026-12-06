
from security.passwords import validate_password


def test_valid_password():
    assert validate_password("ValidCode9!") == []


def test_short_password():
    errors = validate_password("Ab1!")
    assert "Password is too short" in errors


def test_missing_uppercase():
    errors = validate_password("lowercase123!")
    assert "Missing uppercase letter" in errors


def test_forbidden_word():
    errors = validate_password("Password123!")
    assert "Password contains a forbidden word" in errors
