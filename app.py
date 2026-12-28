
import os
import re
import json
from datetime import datetime, timedelta, timezone
import mysql.connector
import secrets
import hashlib
from dotenv import load_dotenv
from flask import (
    session,
    Flask,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_wtf.csrf import CSRFProtect

from db import get_db_connection
from security.passwords import (
    hash_password,
    validate_password,
    verify_password,
    PBKDF2_ITERATIONS,
    CONFIG_PATH,
)

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY must be set in .env")

csrf = CSRFProtect(app)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.getenv("FLASK_DEBUG") != "1"
    ),
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

@app.get("/")
def home():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "GET":
        return render_template("register.html", errors=[])

    # Step 1: Read user input
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    confirm_password = request.form.get(
        "confirm_password", ""
    )

    errors = []

    # Step 2: Validate username
    if not re.fullmatch(r"[A-Za-z0-9_]{3,50}", username):
        errors.append(
            "Username must contain 3-50 letters, "
            "digits or underscores"
        )

    # Step 3: Validate email
    if (
        len(email) > 254
        or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
    ):
        errors.append("Invalid email address")

    # Step 4: Validate password
    if password != confirm_password:
        errors.append("Passwords do not match")

    if not password or len(password) > 1024:
        errors.append("Invalid password length")
    else:
        errors.extend(validate_password(password))

    if errors:
        return render_template(
            "register.html",
            errors=errors,
            username=username,
            email=email,
        ), 400

    # Step 5: Hash password
    password_hash, salt, iterations = hash_password(
        password
    )

    connection = None
    cursor = None

    try:
        # Step 6: Connect to MySQL
        connection = get_db_connection()
        cursor = connection.cursor()

        # Step 7: Insert with SQL parameters
        query = """
            INSERT INTO users (
                username,
                email,
                password_hash,
                password_salt,
                pbkdf2_iterations
            )
            VALUES (%s, %s, %s, %s, %s)
        """

        cursor.execute(
            query,
            (
                username,
                email,
                password_hash,
                salt,
                iterations,
            )
        )

        connection.commit()

    except mysql.connector.IntegrityError as error:
        if connection is not None:
            connection.rollback()

        if error.errno == 1062:
            message = "Username or email already registered"
            status = 409
        else:
            message = "Registration unavailable"
            status = 503

        return render_template(
            "register.html",
            errors=[message],
            username=username,
            email=email,
        ), status

    except mysql.connector.Error:
        if connection is not None:
            connection.rollback()

        return render_template(
            "register.html",
            errors=["Database temporarily unavailable"],
            username=username,
            email=email,
        ), 503

    finally:
        if cursor is not None:
            cursor.close()
        if connection is not None:
            connection.close()

    flash("Account created successfully!", "success")
    return redirect(url_for("register"))


 
LOCK_MINUTES = 15


def login_failed():
    return render_template(
        "login.html",
        errors=["Invalid username or password"]
    ), 401


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":
        return render_template("login.html", errors=[])

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    # Basic input validation
    if (
        not username
        or len(username) > 50
        or not password
        or len(password) > 1024
    ):
        return login_failed()

    with open(CONFIG_PATH, encoding="utf-8") as file:
        policy = json.load(file)

    max_attempts = int(policy["max_login_attempts"])

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Find user and lock the row during authentication
        cursor.execute("""
            SELECT
                id,
                password_hash,
                password_salt,
                pbkdf2_iterations,
                failed_login_attempts,
                locked_until
            FROM users
            WHERE username = %s
            FOR UPDATE
        """, (username,))

        user = cursor.fetchone()

        # Prevent a large timing difference for unknown users
        if user is None:
            verify_password(
                password,
                b"\x00" * 32,
                b"\x00" * 16,
                PBKDF2_ITERATIONS
            )
            connection.rollback()
            return login_failed()

        # MySQL DATETIME values are stored as UTC here
        now = datetime.now(timezone.utc).replace(
            tzinfo=None
        )

        locked_until = user["locked_until"]

        # Reject login during temporary lockout
        if locked_until and locked_until > now:
            connection.rollback()
            return login_failed()

        # Verify entered password
        valid_password = verify_password(
            password,
            user["password_hash"],
            user["password_salt"],
            user["pbkdf2_iterations"]
        )

        if valid_password:

            # Reset failed attempts
            cursor.execute("""
                UPDATE users
                SET failed_login_attempts = 0,
                    locked_until = NULL
                WHERE id = %s
            """, (user["id"],))

            connection.commit()

            # Start authenticated session
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]

            flash("Login successful!", "success")
            return redirect(url_for("dashboard"))

        # Incorrect password
        attempts = user["failed_login_attempts"] or 0

        if locked_until and locked_until <= now:
            attempts = 0

        attempts += 1
        new_lock = None

        if attempts >= max_attempts:
            new_lock = now + timedelta(
                minutes=LOCK_MINUTES
            )

        cursor.execute("""
            UPDATE users
            SET failed_login_attempts = %s,
                locked_until = %s
            WHERE id = %s
        """, (attempts, new_lock, user["id"]))

        connection.commit()
        return login_failed()

    except mysql.connector.Error:
        if connection is not None:
            connection.rollback()

        return render_template(
            "login.html",
            errors=["Database temporarily unavailable"]
        ), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()



@app.get("/dashboard")
def dashboard():

    # Check authentication
    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Load last 20 customers
        cursor.execute("""
            SELECT id, full_name, email, phone
            FROM customers
            ORDER BY id DESC
            LIMIT 20
        """)

        customers = cursor.fetchall()

    except mysql.connector.Error:
        return "Database temporarily unavailable", 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()

    return render_template(
        "dashboard.html",
        customers=customers
    )


@app.post("/customers")
def add_customer():

    # Only authenticated users can add customers
    if "user_id" not in session:
        return redirect(url_for("login"))

    # Read input
    full_name = request.form.get(
        "full_name", ""
    ).strip()

    email = request.form.get(
        "email", ""
    ).strip().lower()

    phone = request.form.get(
        "phone", ""
    ).strip()

    # Validate customer name
    if not 2 <= len(full_name) <= 150:
        flash("Invalid customer name", "error")
        return redirect(url_for("dashboard"))

    # Validate optional email
    if email and (
        len(email) > 254
        or not re.fullmatch(
            r"[^@\s]+@[^@\s]+\.[^@\s]+",
            email
        )
    ):
        flash("Invalid email address", "error")
        return redirect(url_for("dashboard"))

    # Validate optional phone
    if phone and (
        len(phone) > 30
        or not re.fullmatch(
            r"[0-9+()\-\s]+",
            phone
        )
    ):
        flash("Invalid phone number", "error")
        return redirect(url_for("dashboard"))

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        query = """
            INSERT INTO customers (
                full_name,
                email,
                phone
            )
            VALUES (%s, %s, %s)
        """

        cursor.execute(
            query,
            (
                full_name,
                email or None,
                phone or None
            )
        )

        connection.commit()

    except mysql.connector.Error:
        if connection is not None:
            connection.rollback()

        flash("Could not add customer", "error")
        return redirect(url_for("dashboard"))

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()

    flash(
        f"Customer added: {full_name}",
        "success"
    )

    return redirect(url_for("dashboard"))



@app.post("/logout")
def logout():
    session.clear()
    flash("You have logged out.", "success")
    return redirect(url_for("login"))



@app.route("/change-password", methods=["GET", "POST"])
def change_password():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "GET":
        return render_template(
            "change_password.html", errors=[]
        )

    current_password = request.form.get(
        "current_password", ""
    )
    new_password = request.form.get(
        "new_password", ""
    )
    confirm_password = request.form.get(
        "confirm_password", ""
    )

    errors = []

    if not current_password or len(current_password) > 1024:
        errors.append("Invalid current password")

    if new_password != confirm_password:
        errors.append("New passwords do not match")

    if not new_password or len(new_password) > 1024:
        errors.append("Invalid new password")
    else:
        errors.extend(validate_password(new_password))

    if errors:
        return render_template(
            "change_password.html", errors=errors
        ), 400

    with open(CONFIG_PATH, encoding="utf-8") as file:
        policy = json.load(file)

    history_limit = int(policy["password_history"])
    user_id = session["user_id"]

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Lock the user row during password update
        cursor.execute("""
            SELECT id, password_hash, password_salt,
                   pbkdf2_iterations
            FROM users
            WHERE id = %s
            FOR UPDATE
        """, (user_id,))

        user = cursor.fetchone()

        if user is None:
            connection.rollback()
            session.clear()
            return redirect(url_for("login"))

        # Verify current password
        current_valid = verify_password(
            current_password,
            user["password_hash"],
            user["password_salt"],
            user["pbkdf2_iterations"]
        )

        if not current_valid:
            connection.rollback()
            return render_template(
                "change_password.html",
                errors=["Current password is incorrect"]
            ), 401

        # Reject reuse of current password
        if verify_password(
            new_password,
            user["password_hash"],
            user["password_salt"],
            user["pbkdf2_iterations"]
        ):
            connection.rollback()
            return render_template(
                "change_password.html",
                errors=["You cannot reuse a recent password"]
            ), 409

        # Check three previous passwords
        cursor.execute("""
            SELECT password_hash, password_salt,
                   pbkdf2_iterations
            FROM password_history
            WHERE user_id = %s
            ORDER BY id DESC
            LIMIT %s
        """, (user_id, history_limit))

        previous_passwords = cursor.fetchall()

        for previous in previous_passwords:
            if verify_password(
                new_password,
                previous["password_hash"],
                previous["password_salt"],
                previous["pbkdf2_iterations"]
            ):
                connection.rollback()
                return render_template(
                    "change_password.html",
                    errors=[
                        "You cannot reuse a recent password"
                    ]
                ), 409

        # Generate a new salt and hash
        new_hash, new_salt, new_iterations = (
            hash_password(new_password)
        )

        # Save old current password to history
        cursor.execute("""
            INSERT INTO password_history (
                user_id, password_hash,
                password_salt, pbkdf2_iterations
            )
            VALUES (%s, %s, %s, %s)
        """, (
            user_id,
            user["password_hash"],
            user["password_salt"],
            user["pbkdf2_iterations"]
        ))

        # Update current password
        cursor.execute("""
            UPDATE users
            SET password_hash = %s,
                password_salt = %s,
                pbkdf2_iterations = %s,
                failed_login_attempts = 0,
                locked_until = NULL
            WHERE id = %s
        """, (
            new_hash,
            new_salt,
            new_iterations,
            user_id
        ))

        # Keep only the last N password history records
        cursor.execute("""
            SELECT id
            FROM password_history
            WHERE user_id = %s
            ORDER BY id DESC
        """, (user_id,))

        history_ids = [
            record["id"] for record in cursor.fetchall()
        ]

        for old_id in history_ids[history_limit:]:
            cursor.execute("""
                DELETE FROM password_history
                WHERE id = %s AND user_id = %s
            """, (old_id, user_id))

        # Save everything atomically
        connection.commit()

    except mysql.connector.Error:
        if connection is not None:
            connection.rollback()

        return render_template(
            "change_password.html",
            errors=["Password update unavailable"]
        ), 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()

    session.clear()
    flash(
        "Password changed. Please log in again.",
        "success"
    )
    return redirect(url_for("login"))


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "GET":
        return render_template(
            "forgot_password.html",
            message=None,
            error=None
        )

    email = request.form.get("email", "").strip().lower()

    if (
        len(email) > 254
        or not re.fullmatch(
            r"[^@\s]+@[^@\s]+\.[^@\s]+", email
        )
    ):
        return render_template(
            "forgot_password.html",
            message=None,
            error="Invalid email address"
        ), 400

    # Same response for existing and unknown accounts
    generic_message = (
        "If this email is registered, "
        "a password reset link will be sent."
    )

    connection = None
    cursor = None
    reset_url = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Lock the user row to serialize reset requests
        cursor.execute("""
            SELECT id
            FROM users
            WHERE email = %s
            FOR UPDATE
        """, (email,))

        user = cursor.fetchone()

        if user is not None:

            user_id = user["id"]

            # Allow at most one token per minute per account
            cursor.execute("""
                SELECT id
                FROM password_reset_tokens
                WHERE user_id = %s
                  AND created_at >= NOW() - INTERVAL 60 SECOND
                LIMIT 1
            """, (user_id,))

            recent_request = cursor.fetchone()

            if recent_request is None:

                # Generate a cryptographically secure token
                token = secrets.token_urlsafe(32)

                # Store only its SHA-256 digest
                token_hash = hashlib.sha256(
                    token.encode("utf-8")
                ).digest()

                now = datetime.now(timezone.utc).replace(
                    tzinfo=None
                )

                expires_at = now + timedelta(minutes=15)

                # Expire previously issued active tokens
                cursor.execute("""
                    UPDATE password_reset_tokens
                    SET expires_at = %s
                    WHERE user_id = %s
                      AND used_at IS NULL
                      AND expires_at > %s
                """, (now, user_id, now))

                cursor.execute("""
                    INSERT INTO password_reset_tokens (
                        user_id,
                        token_hash,
                        expires_at
                    )
                    VALUES (%s, %s, %s)
                """, (
                    user_id,
                    token_hash,
                    expires_at
                ))

                # Use a fixed base URL, not the request Host header
                base_url = os.getenv(
                    "APP_BASE_URL",
                    "http://127.0.0.1:5000"
                ).rstrip("/")

                reset_url = (
                    base_url + url_for(
                        "reset_password",
                        token=token
                    )
                )

        connection.commit()

    except mysql.connector.Error:
        if connection is not None:
            connection.rollback()

        app.logger.exception("Password reset database error")

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()

    # Development-only delivery simulation.
    # Never log reset tokens in production.
    if reset_url is not None:
        if os.getenv("FLASK_DEBUG") == "1":
            print("\n[LOCAL DEV] Password reset link:")
            print(reset_url)
            print()

    return render_template(
        "forgot_password.html",
        message=generic_message,
        error=None
    )


@app.route(
    "/reset-password/<token>",
    methods=["GET", "POST"]
)
def reset_password(token):

    # Token from secrets.token_urlsafe(32):
    # 43 URL-safe characters
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        return "Invalid password reset link", 400

    token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).digest()

    now = datetime.now(timezone.utc).replace(
        tzinfo=None
    )

    if request.method == "POST":

        new_password = request.form.get(
            "new_password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        errors = []

        if new_password != confirm_password:
            errors.append("Passwords do not match")

        if not new_password or len(new_password) > 1024:
            errors.append("Invalid password length")
        else:
            errors.extend(validate_password(new_password))

        if errors:
            return render_template(
                "reset_password.html",
                token=token,
                errors=errors
            ), 400

    with open(CONFIG_PATH, encoding="utf-8") as file:
        policy = json.load(file)

    history_limit = int(policy["password_history"])

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # Find reset token by its hash
        cursor.execute("""
            SELECT user_id, expires_at, used_at
            FROM password_reset_tokens
            WHERE token_hash = %s
        """, (token_hash,))

        reset_record = cursor.fetchone()

        if reset_record is None:
            return "Invalid password reset link", 400

        if (
            reset_record["used_at"] is not None
            or reset_record["expires_at"] <= now
        ):
            return "Password reset link expired or used", 410

        # GET: show reset form
        if request.method == "GET":
            return render_template(
                "reset_password.html",
                token=token,
                errors=[]
            )

        user_id = reset_record["user_id"]

        # Lock the user row first
        cursor.execute("""
            SELECT id, password_hash, password_salt,
                   pbkdf2_iterations
            FROM users
            WHERE id = %s
            FOR UPDATE
        """, (user_id,))

        user = cursor.fetchone()

        if user is None:
            connection.rollback()
            return "Invalid password reset link", 400

        # Lock and recheck token within transaction
        cursor.execute("""
            SELECT id, expires_at, used_at
            FROM password_reset_tokens
            WHERE token_hash = %s
              AND user_id = %s
            FOR UPDATE
        """, (token_hash, user_id))

        locked_token = cursor.fetchone()

        now = datetime.now(timezone.utc).replace(
            tzinfo=None
        )

        if (
            locked_token is None
            or locked_token["used_at"] is not None
            or locked_token["expires_at"] <= now
        ):
            connection.rollback()
            return "Password reset link expired or used", 410

        # Check current password
        if verify_password(
            new_password,
            user["password_hash"],
            user["password_salt"],
            user["pbkdf2_iterations"]
        ):
            connection.rollback()
            return render_template(
                "reset_password.html",
                token=token,
                errors=["You cannot reuse a recent password"]
            ), 409

        # Check password history
        cursor.execute("""
            SELECT password_hash, password_salt,
                   pbkdf2_iterations
            FROM password_history
            WHERE user_id = %s
            ORDER BY id DESC
            LIMIT %s
        """, (user_id, history_limit))

        history = cursor.fetchall()

        for old_password in history:
            if verify_password(
                new_password,
                old_password["password_hash"],
                old_password["password_salt"],
                old_password["pbkdf2_iterations"]
            ):
                connection.rollback()
                return render_template(
                    "reset_password.html",
                    token=token,
                    errors=["You cannot reuse a recent password"]
                ), 409

        # Generate a new PBKDF2 hash with a fresh salt
        new_hash, new_salt, iterations = hash_password(
            new_password
        )

        # Archive current password
        cursor.execute("""
            INSERT INTO password_history (
                user_id, password_hash,
                password_salt, pbkdf2_iterations
            )
            VALUES (%s, %s, %s, %s)
        """, (
            user_id,
            user["password_hash"],
            user["password_salt"],
            user["pbkdf2_iterations"]
        ))

        # Update user's password
        cursor.execute("""
            UPDATE users
            SET password_hash = %s,
                password_salt = %s,
                pbkdf2_iterations = %s,
                failed_login_attempts = 0,
                locked_until = NULL
            WHERE id = %s
        """, (
            new_hash,
            new_salt,
            iterations,
            user_id
        ))

        # Keep only the last three password records
        cursor.execute("""
            SELECT id
            FROM password_history
            WHERE user_id = %s
            ORDER BY id DESC
        """, (user_id,))

        history_ids = [
            row["id"] for row in cursor.fetchall()
        ]

        for old_id in history_ids[history_limit:]:
            cursor.execute("""
                DELETE FROM password_history
                WHERE id = %s AND user_id = %s
            """, (old_id, user_id))

        # Mark this token as used
        cursor.execute("""
            UPDATE password_reset_tokens
            SET used_at = %s
            WHERE id = %s
        """, (now, locked_token["id"]))

        # Expire any other active reset tokens
        cursor.execute("""
            UPDATE password_reset_tokens
            SET expires_at = %s
            WHERE user_id = %s
              AND id <> %s
              AND used_at IS NULL
              AND expires_at > %s
        """, (
            now,
            user_id,
            locked_token["id"],
            now
        ))

        # Save everything in one transaction
        connection.commit()

    except mysql.connector.Error:
        if connection is not None:
            connection.rollback()

        app.logger.exception("Password reset failed")
        return "Password reset temporarily unavailable", 503

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()

    session.clear()

    flash(
        "Password reset successful. Please log in.",
        "success"
    )

    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=os.getenv("FLASK_DEBUG") == "1",
    )
