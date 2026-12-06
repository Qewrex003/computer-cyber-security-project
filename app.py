
import os
import re

import mysql.connector
from dotenv import load_dotenv
from flask import (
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
)

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY must be set in .env")

csrf = CSRFProtect(app)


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


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=os.getenv("FLASK_DEBUG") == "1",
    )
