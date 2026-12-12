"""Authentication (JWT bearer) and role-based authorisation."""
from __future__ import annotations

import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.config import get_settings
from app.database import repo

ROLE_LEVEL = {"viewer": 1, "operator": 2, "approver": 3, "admin": 4}
_bearer = HTTPBearer(auto_error=False)
_ITER = 200_000


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _ITER)
    return f"pbkdf2${_ITER}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iters, salt, digest = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(dk.hex(), digest)
    except Exception:  # noqa: BLE001
        return False


def authenticate(username: str, password: str) -> dict[str, Any] | None:
    user = repo.get_user_by_name(username)
    if user and verify_password(password, user["password_hash"]):
        return user
    # constant-ish work for unknown users
    verify_password(password, "pbkdf2$200000$00$00")
    return None


def create_token(user: dict[str, Any]) -> str:
    s = get_settings()
    exp = datetime.now(timezone.utc) + timedelta(minutes=s.token_ttl_minutes)
    return jwt.encode({"sub": str(user["id"]), "role": user["role"], "exp": exp}, s.secret_key, algorithm="HS256")


def current_user(cred: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict[str, Any]:
    if cred is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    try:
        data = jwt.decode(cred.credentials, get_settings().secret_key, algorithms=["HS256"])
        user = repo.get_user(int(data["sub"]))
    except Exception:  # noqa: BLE001
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token") from None
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown user")
    return user  # role is always taken from the DB, never from the token


def require_role(minimum: str) -> Callable[..., dict[str, Any]]:
    def dep(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        if ROLE_LEVEL[user["role"]] < ROLE_LEVEL[minimum]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires role '{minimum}' or higher")
        return user
    return dep
