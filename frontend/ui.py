"""Shared Streamlit helpers: API client, login gate, styling."""
from __future__ import annotations

import os
from typing import Any, Optional

import requests
import streamlit as st

API_URL = os.getenv("SENTINEL_API_URL", "http://127.0.0.1:8000")
ROLE_LEVEL = {"viewer": 1, "operator": 2, "approver": 3, "admin": 4}
RISK_COLOR = {"LOW": "#16a34a", "MEDIUM": "#d97706", "HIGH": "#dc2626"}
DECISION_COLOR = {"ALLOW": "#16a34a", "REQUIRE_APPROVAL": "#d97706", "DENY": "#dc2626"}

CSS = """
<style>
.block-container {padding-top: 1.5rem; max-width: 1200px;}
.sai-badge {display:inline-block; padding:2px 10px; border-radius:999px; color:#fff; font-size:.78rem; font-weight:600;}
.sai-sim {display:inline-block; padding:2px 8px; border-radius:6px; background:#1e293b; color:#fbbf24; font-size:.72rem; font-weight:600; letter-spacing:.04em;}
.sai-card {border:1px solid rgba(148,163,184,.35); border-radius:12px; padding:14px 16px; margin-bottom:10px;}
.sai-title {font-weight:700; font-size:1.02rem;}
.sai-muted {color:#94a3b8; font-size:.85rem;}
</style>
"""


def badge(text: str, color: str) -> str:
    return f'<span class="sai-badge" style="background:{color}">{text}</span>'


def risk_badge(level: Optional[str]) -> str:
    return badge(level or "-", RISK_COLOR.get(level or "", "#64748b"))


def decision_badge(decision: Optional[str]) -> str:
    return badge((decision or "-").replace("_", " "), DECISION_COLOR.get(decision or "", "#64748b"))


SIM_TAG = '<span class="sai-sim">SIMULATED</span>'


class ApiError(Exception):
    pass


def api(method: str, path: str, **kw: Any) -> Any:
    headers = {"Authorization": f"Bearer {st.session_state.get('token', '')}"}
    try:
        r = requests.request(method, f"{API_URL}{path}", headers=headers, timeout=kw.pop("timeout", 60), **kw)
    except requests.RequestException:
        raise ApiError(f"Cannot reach the SentinelAI API at {API_URL}. Is it running?") from None
    if r.status_code == 401 and "token" in st.session_state:
        st.session_state.pop("token", None)
        st.rerun()
    if not r.ok:
        try:
            detail = r.json().get("detail", r.text)
        except ValueError:
            detail = r.text
        raise ApiError(f"{r.status_code}: {detail}")
    return r.json()


def require_login(min_role: str = "viewer") -> dict[str, Any]:
    st.markdown(CSS, unsafe_allow_html=True)
    if "token" not in st.session_state:
        st.title("🛡️ SentinelAI")
        st.caption("Agentic AI Security & Governance Platform")
        with st.form("login"):
            u = st.text_input("Username")
            p = st.text_input("Password", type="password")
            if st.form_submit_button("Sign in", type="primary"):
                try:
                    r = requests.post(f"{API_URL}/api/auth/login", json={"username": u, "password": p}, timeout=15)
                except requests.RequestException:
                    st.error(f"Cannot reach the SentinelAI API at {API_URL}.")
                    st.stop()
                if r.ok:
                    d = r.json()
                    st.session_state.update(token=d["access_token"], user=d["username"], role=d["role"])
                    st.rerun()
                st.error("Invalid username or password")
        st.stop()
    role = st.session_state["role"]
    with st.sidebar:
        st.markdown(f"**{st.session_state['user']}** · `{role}`")
        if st.button("Sign out"):
            for k in ("token", "user", "role"):
                st.session_state.pop(k, None)
            st.rerun()
    if ROLE_LEVEL[role] < ROLE_LEVEL[min_role]:
        st.warning(f"This page requires the '{min_role}' role or higher.")
        st.stop()
    return {"username": st.session_state["user"], "role": role}


def safe(fn, default=None):
    try:
        return fn()
    except ApiError as e:
        st.error(str(e))
        return default
