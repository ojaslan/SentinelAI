import pandas as pd
import streamlit as st
from ui import api, require_login, safe

require_login()
st.title("📊 Security Dashboard")
st.caption("All figures are computed from the SentinelAI database.")
if st.button("Refresh"):
    st.rerun()
m = safe(lambda: api("GET", "/api/security/metrics"))
if m:
    c = st.columns(6)
    for col, (label, key) in zip(c, [("Agent actions", "total_actions"), ("Allowed", "allowed"), ("Denied", "denied"),
                                      ("Pending approvals", "pending_approvals"), ("High-risk", "high_risk"),
                                      ("Executions (simulated)", "executions_succeeded")]):
        col.metric(label, m[key])
    a, b = st.columns(2)
    with a:
        st.subheader("Risk distribution")
        rd = m["risk_distribution"]
        if rd:
            st.bar_chart(pd.DataFrame({"count": rd}).reindex(["LOW", "MEDIUM", "HIGH"]).fillna(0))
        else:
            st.info("No decisions yet. Run a task in the Agent Playground.")
    with b:
        st.subheader("Workflow activity")
        ws = m["workflow_status"]
        if ws:
            st.bar_chart(pd.DataFrame({"count": ws}))
        else:
            st.info("No workflows yet.")
    st.subheader("Recent security events")
    ev = safe(lambda: api("GET", "/api/security/events", params={"limit": 15}), [])
    if ev:
        st.dataframe(pd.DataFrame(ev)[["ts", "actor", "event_type", "tool_name", "risk_level", "decision", "workflow_id"]],
                     use_container_width=True, hide_index=True)
    else:
        st.info("No security events recorded yet.")
