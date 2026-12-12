import streamlit as st
from ui import api, require_login, safe

user = require_login()
st.title("⚙️ System Settings")
s = safe(lambda: api("GET", "/api/settings/status"))
if s:
    c = st.columns(4)
    c[0].metric("API", s["api"])
    c[1].metric("Database", "ok" if s["database"]["ok"] else "ERROR")
    c[2].metric("Temporal", "connected" if s["temporal"]["ok"] else "unreachable")
    c[3].metric("Groq key", "configured" if s["groq"]["api_key_configured"] else "missing")
    st.write(f"**Agent mode:** `{s['agent_mode']}` ({'real LLM via Strands + Groq' if s['agent_mode'] == 'groq' else 'DEMO deterministic planner'})")
    st.write(f"**Groq model:** `{s['groq']['model']}` · connectivity: {s['groq']['connectivity']}")
    st.write(f"**Temporal:** {s['temporal']['detail']} · namespace `{s['temporal']['namespace']}` · queue `{s['temporal']['task_queue']}`")
    st.write(f"**Database file:** `{s['database']['path']}`")
    st.caption("API keys are never displayed.")
    if user["role"] == "admin" and st.button("Verify Groq connectivity (real request)"):
        r = safe(lambda: api("POST", "/api/settings/verify-groq"))
        if r:
            (st.success if r["ok"] else st.error)(r["detail"])
