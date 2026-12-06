
from security.passwords import (
    hash_password,
    verify_password
)


def test_hash_password():
    password_hash, salt, iterations = hash_password(
        "MySecure123!"
    )

    assert len(password_hash) == 32
    assert len(salt) == 16
    assert iterations == 600_000


def test_correct_password():
    password = "MySecure123!"

    password_hash, salt, iterations = hash_password(
        password
    )

    assert verify_password(
        password,
        password_hash,
        salt,
        iterations
    ) is True


def test_wrong_password():
    password_hash, salt, iterations = hash_password(
        "MySecure123!"
    )

    assert verify_password(
        "WrongPassword123!",
        password_hash,
        salt,
        iterations
    ) is False


def test_unique_salts():
    hash1, salt1, _ = hash_password("MySecure123!")
    hash2, salt2, _ = hash_password("MySecure123!")

    assert salt1 != salt2
    assert hash1 != hash2
