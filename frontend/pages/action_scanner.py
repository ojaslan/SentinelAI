import json

import streamlit as st
from ui import api, decision_badge, require_login, risk_badge, safe

require_login("operator")
st.title("🔍 Security Scanner")
st.caption("Dry-run policy evaluation of a proposed action. Nothing is executed or queued.")
tool = st.text_input("Tool name", "delete_production_database")
env = st.selectbox("Environment", ["production", "staging", "development"])
params = st.text_area("Parameters (JSON)", '{"database": "orders-prod"}', height=80)
if st.button("Evaluate", type="primary"):
    try:
        p = json.loads(params or "{}")
    except json.JSONDecodeError:
        p = params  # sent as-is; the engine will reject it as malformed
    r = safe(lambda: api("POST", "/api/security/evaluate",
                         json={"proposal": {"tool_name": tool, "parameters": p, "environment": env}}))
    if r:
        st.markdown(f"{risk_badge(r['risk_level'])} {decision_badge(r['decision'])} · score **{r['risk_score']}/100** · "
                    f"rule `{r['rule_id']}` · policy v{r['policy_version']}", unsafe_allow_html=True)
        for reason in r["reasons"]:
            st.write("•", reason)
st.divider()
st.subheader("Recent denials and findings")
ev = safe(lambda: api("GET", "/api/audit", params={"decision": "DENY", "event_type": "policy.decision", "limit": 20}), [])
for e in ev:
    st.markdown(f"`{e['ts']}` **{e['tool_name']}** — {'; '.join(e['details'].get('reasons', []))}")
if not ev:
    st.info("No denials recorded yet.")
