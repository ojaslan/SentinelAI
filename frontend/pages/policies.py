import pandas as pd
import streamlit as st
from ui import api, require_login, safe

user = require_login()
st.title("📐 Policy Management")
p = safe(lambda: api("GET", "/api/policies"))
if p:
    st.markdown(f"Active policy version: **v{p['active_version']}** · approval timeout "
                f"**{p['config']['approval_timeout_seconds']}s** · disabled tools: `{p['config']['disabled_tools'] or 'none'}`")
    st.caption("Default-deny: any tool not listed below is rejected. Risk levels are fixed in code and cannot be changed "
               "by the agent or via this page.")
    st.dataframe(pd.DataFrame(p["rules"]).assign(environments=lambda d: d["environments"].map(", ".join),
                 allowed_parameters=lambda d: d["allowed_parameters"].map(lambda x: ", ".join(f"{k}:{v}" for k, v in x.items()))),
                 use_container_width=True, hide_index=True)
    if user["role"] == "admin":
        st.subheader("Safe configuration changes (admin)")
        st.caption("Supported: disable tools (tightening only) and change the approval timeout (60–86400 s). "
                   "Each change creates a new policy version.")
        tools = [r["tool"] for r in p["rules"] if r["decision"] != "DENY"]
        disabled = st.multiselect("Disabled tools", tools, default=[t for t in p["config"]["disabled_tools"] if t in tools])
        timeout = st.number_input("Approval timeout (seconds)", 60, 86400, int(p["config"]["approval_timeout_seconds"]))
        note = st.text_input("Change note")
        if st.button("Save as new version", type="primary"):
            r = safe(lambda: api("PUT", "/api/policies/config", json={"disabled_tools": disabled,
                                                                      "approval_timeout_seconds": int(timeout), "note": note}))
            if r:
                st.success(f"Policy v{r['active_version']} is now active")
                st.rerun()
    else:
        st.info("Only administrators can change policy configuration.")
    st.subheader("Version history")
    v = safe(lambda: api("GET", "/api/policies/versions"), [])
    if v:
        st.dataframe(pd.DataFrame(v).assign(config=lambda d: d["config"].astype(str))[
            ["version", "is_active", "created_by", "created_at", "note", "config"]], use_container_width=True, hide_index=True)
