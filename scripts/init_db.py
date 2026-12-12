"""Initialise the database, default policy and demo users.

Passwords come from SENTINEL_BOOTSTRAP_PASSWORD; if unset a random one is generated and
printed ONCE (never stored in plain text).
"""
from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.database import repo  # noqa: E402
from app.database.db import init_db  # noqa: E402
from app.security.auth import hash_password  # noqa: E402
from app.services.policy_service import ensure_default_policy  # noqa: E402

USERS = [("viewer", "viewer"), ("alice", "operator"), ("bob", "approver"), ("admin", "admin")]


def main() -> None:
    init_db()
    ensure_default_policy()
    if repo.count_users():
        print("Users already exist; nothing to seed.")
        return
    pw = os.getenv("SENTINEL_BOOTSTRAP_PASSWORD", "").strip()
    generated = not pw or pw.startswith("change-me")
    if generated:
        pw = secrets.token_urlsafe(12)
    for name, role in USERS:
        repo.create_user(name, hash_password(pw), role)
    print("Database initialised. Users created: " + ", ".join(f"{n} ({r})" for n, r in USERS))
    if generated:
        print(f"Generated password for ALL demo users (shown once): {pw}")
    else:
        print("Password for all demo users is the value of SENTINEL_BOOTSTRAP_PASSWORD.")


if __name__ == "__main__":
    main()
