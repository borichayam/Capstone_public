"""Authentication tests — acceptance_criteria.md §1.

Covers: signup/login happy path, remember_me expiry branching, invalid
credential rejection (no field-level leakage), missing/invalid/expired token
rejection on protected endpoints, password reset request/confirm, soft-delete
locking out further logins.
"""

from __future__ import annotations

import jwt
import pytest

from .conftest import TEST_DB_PATH, auth_headers, unique_email
from generated.shared import db as data_db

pytestmark = pytest.mark.asyncio


async def test_signup_and_login_success(client):
    email = unique_email()
    password = "CorrectHorseBattery1"
    signup = await client.post("/api/auth/signup", json={"email": email, "password": password})
    assert signup.status_code == 201
    body = signup.json()
    assert body["email"] == email
    assert "id" in body

    login = await client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    login_body = login.json()
    assert login_body["token_type"] == "bearer"
    assert login_body["access_token"]
    assert login_body["expires_in"] > 0


async def test_signup_duplicate_email_rejected(client):
    email = unique_email()
    password = "CorrectHorseBattery1"
    first = await client.post("/api/auth/signup", json={"email": email, "password": password})
    assert first.status_code == 201
    second = await client.post("/api/auth/signup", json={"email": email, "password": password})
    assert second.status_code == 409


async def test_login_remember_me_changes_expiry(client):
    email = unique_email()
    password = "CorrectHorseBattery1"
    await client.post("/api/auth/signup", json={"email": email, "password": password})

    short = await client.post(
        "/api/auth/login", json={"email": email, "password": password, "remember_me": False}
    )
    long = await client.post(
        "/api/auth/login", json={"email": email, "password": password, "remember_me": True}
    )
    assert short.status_code == 200 and long.status_code == 200
    short_expires = short.json()["expires_in"]
    long_expires = long.json()["expires_in"]
    assert short_expires != long_expires
    assert long_expires > short_expires

    # Also verify the JWT `exp` claim itself differs accordingly (not just the
    # advertised expires_in field) by decoding without verifying signature.
    short_payload = jwt.decode(short.json()["access_token"], options={"verify_signature": False})
    long_payload = jwt.decode(long.json()["access_token"], options={"verify_signature": False})
    assert long_payload["exp"] > short_payload["exp"]


async def test_login_wrong_password_rejected_without_leaking_field(client):
    email = unique_email()
    password = "CorrectHorseBattery1"
    await client.post("/api/auth/signup", json={"email": email, "password": password})

    wrong = await client.post(
        "/api/auth/login", json={"email": email, "password": "wrong-password-xyz"}
    )
    assert wrong.status_code == 401
    detail = wrong.json()["detail"]

    nonexistent = await client.post(
        "/api/auth/login", json={"email": unique_email(), "password": "irrelevant123"}
    )
    assert nonexistent.status_code == 401
    # Same generic message regardless of whether the email exists — does not
    # leak "email not found" vs "wrong password" (acceptance_criteria.md §1).
    assert nonexistent.json()["detail"] == detail


async def test_protected_endpoint_requires_token(client):
    resp = await client.get("/api/users/me")
    assert resp.status_code == 401
    resp2 = await client.get("/api/homes")
    assert resp2.status_code == 401


async def test_protected_endpoint_rejects_forged_token(client):
    forged = jwt.encode({"sub": "1"}, "not-the-real-secret", algorithm="HS256")
    resp = await client.get("/api/users/me", headers=auth_headers(forged))
    assert resp.status_code == 401
    # No stack trace / internal detail leaked.
    assert "Traceback" not in resp.text
    assert "secret" not in resp.text.lower()


async def test_protected_endpoint_rejects_expired_token(client, signed_up_user):
    expired = jwt.encode(
        {"sub": str(signed_up_user["user_id"]), "iat": 0, "exp": 1},
        "pytest-only-jwt-secret-not-a-real-secret",
        algorithm="HS256",
    )
    resp = await client.get("/api/users/me", headers=auth_headers(expired))
    assert resp.status_code == 401


async def test_authenticated_me_roundtrip(client, signed_up_user):
    resp = await client.get("/api/users/me", headers=auth_headers(signed_up_user["token"]))
    assert resp.status_code == 200
    assert resp.json()["email"] == signed_up_user["email"]


async def test_password_reset_request_same_response_regardless_of_existence(client, signed_up_user):
    known = await client.post(
        "/api/auth/password-reset/request", json={"email": signed_up_user["email"]}
    )
    unknown = await client.post(
        "/api/auth/password-reset/request", json={"email": unique_email()}
    )
    assert known.status_code == 202
    assert unknown.status_code == 202
    # Both bodies must be indistinguishable (empty/no-content) so account
    # existence cannot be inferred via this endpoint.
    assert known.text == unknown.text


async def test_password_reset_confirm_flow_and_reuse_rejected(client, signed_up_user, conn):
    token = await data_db.generate_password_reset_token(conn, signed_up_user["user_id"])
    await conn.commit()

    new_password = "BrandNewPassword9"
    confirm = await client.post(
        "/api/auth/password-reset/confirm", json={"token": token, "new_password": new_password}
    )
    assert confirm.status_code == 204

    # Old password no longer works, new one does.
    old_login = await client.post(
        "/api/auth/login", json={"email": signed_up_user["email"], "password": signed_up_user["password"]}
    )
    assert old_login.status_code == 401
    new_login = await client.post(
        "/api/auth/login", json={"email": signed_up_user["email"], "password": new_password}
    )
    assert new_login.status_code == 200

    # Reusing the same (already-consumed) token is rejected.
    reuse = await client.post(
        "/api/auth/password-reset/confirm", json={"token": token, "new_password": "AnotherOne123"}
    )
    assert reuse.status_code == 400


async def test_password_reset_confirm_invalid_token_rejected(client):
    resp = await client.post(
        "/api/auth/password-reset/confirm",
        json={"token": "definitely-not-a-real-token", "new_password": "SomethingNew123"},
    )
    assert resp.status_code == 400


async def test_soft_deleted_account_cannot_login(client, signed_up_user):
    delete_resp = await client.delete(
        "/api/users/me", headers=auth_headers(signed_up_user["token"])
    )
    assert delete_resp.status_code == 204

    login = await client.post(
        "/api/auth/login",
        json={"email": signed_up_user["email"], "password": signed_up_user["password"]},
    )
    assert login.status_code == 401

    # The already-issued token must also stop working once the account is
    # soft-deleted (get_current_user checks deleted_at is NULL).
    me = await client.get("/api/users/me", headers=auth_headers(signed_up_user["token"]))
    assert me.status_code == 401


async def test_password_hash_is_not_plaintext(signed_up_user, conn):
    row = await data_db.get_user_by_id(conn, signed_up_user["user_id"])
    assert row["password_hash"] != signed_up_user["password"]
    # bcrypt hashes always start with one of these prefixes.
    assert row["password_hash"].startswith(("$2a$", "$2b$", "$2y$"))
