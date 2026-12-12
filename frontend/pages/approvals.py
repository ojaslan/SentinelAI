import json

import streamlit as st
from ui import ROLE_LEVEL, api, require_login, risk_badge, safe

user = require_login()
st.title("✅ Human Approval Center")
can_decide = ROLE_LEVEL[user["role"]] >= ROLE_LEVEL["approver"]
if not can_decide:
    st.info("You can view requests, but only users with the 'approver' role can decide them.")
pending = safe(lambda: api("GET", "/api/approvals", params={"status": "pending"}), [])
st.subheader(f"Pending ({len(pending)})")
for a in pending:
    with st.container(border=True):
        st.markdown(f"**#{a['id']} · `{a['tool_name']}`** {risk_badge(a['risk_level'])}", unsafe_allow_html=True)
        st.caption(f"requested by **{a['requested_by_name']}** (agent task {a['task_id'][:8]}) · environment {a['environment']} "
                   f"· expires {a['expires_at']}")
        st.write("Reason for approval:", a["reason"])
        st.code(json.dumps(a["parameters"]) + f"\nworkflow: {a['workflow_id']}", language="text")
        own = a["requested_by_name"] == user["username"]
        if own and can_decide:
            st.warning("You requested this action and cannot approve it yourself.")
        note = st.text_input("Note (optional)", key=f"n{a['id']}")
        c1, c2, _ = st.columns([1, 1, 4])
        for col, label, decision in ((c1, "Approve", "approve"), (c2, "Reject", "reject")):
            if col.button(label, key=f"{decision}{a['id']}", disabled=not can_decide or own,
                          type="primary" if decision == "approve" else "secondary"):
                r = safe(lambda: api("POST", f"/api/approvals/{a['id']}/decision",
                                     json={"decision": decision, "note": note}))
                if r:
                    st.success(f"Request {r['status']}; signal sent to Temporal workflow {r['workflow_id']}")
                    st.rerun()
if not pending:
    st.success("No pending approvals.")
st.subheader("History")
hist = [a for a in safe(lambda: api("GET", "/api/approvals"), []) if a["status"] != "pending"]
for a in hist:
    st.markdown(f"#{a['id']} `{a['tool_name']}` — **{a['status']}** by {a['decided_by_name'] or 'timeout'} "
                f"· workflow `{a['workflow_id']}`")
