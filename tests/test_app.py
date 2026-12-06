
from app import app


def test_homepage():
    client = app.test_client()

    response = client.get("/")

    assert response.status_code == 200
    assert b"Communication LTD" in response.data

def test_register_page():
    client = app.test_client()

    response = client.get("/register")

    assert response.status_code == 200
    assert b"Create Account" in response.data
    assert b'name="username"' in response.data
    assert b'name="password"' in response.data
