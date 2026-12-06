
import json
import string
from pathlib import Path
import hashlib
import hmac
import secrets

CONFIG_PATH = (
    Path(__file__).resolve().parent.parent
    / "config"
    / "password_policy.json"
)


def validate_password(password):
    with open(CONFIG_PATH, encoding="utf-8") as file:
        policy = json.load(file)

    errors = []

    if len(password) < policy["min_length"]:
        errors.append("Password is too short")

    if policy["require_uppercase"]:
        if not any(char.isupper() for char in password):
            errors.append("Missing uppercase letter")

    if policy["require_lowercase"]:
        if not any(char.islower() for char in password):
            errors.append("Missing lowercase letter")

    if policy["require_digits"]:
        if not any(char.isdigit() for char in password):
            errors.append("Missing digit")

    if policy["require_special"]:
        if not any(char in string.punctuation for char in password):
            errors.append("Missing special character")

    for word in policy["blocked_words"]:
        if word.casefold() in password.casefold():
            errors.append("Password contains a forbidden word")
            break

    return errors

# Password hashing configuration
PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
HASH_BYTES = 32


def hash_password(password: str):
    # Generate a unique random salt
    salt = secrets.token_bytes(SALT_BYTES)

    # Derive password hash using PBKDF2-HMAC-SHA256
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=HASH_BYTES
    )

    return password_hash, salt, PBKDF2_ITERATIONS


def verify_password(
    password: str,
    stored_hash: bytes,
    stored_salt: bytes,
    iterations: int
) -> bool:

    # Derive hash using the original salt and iterations
    calculated_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        stored_salt,
        iterations,
        dklen=HASH_BYTES
    )

    # Compare hashes securely
    return hmac.compare_digest(
        calculated_hash,
        stored_hash
    )
