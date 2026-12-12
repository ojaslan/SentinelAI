import json

import streamlit as st
from ui import SIM_TAG, api, decision_badge, require_login, risk_badge, safe

user = require_login("operator")
st.title("🤖 Agent Playground")
st.caption("The agent only PROPOSES actions. The deterministic policy engine decides; Temporal controls approvals.")
DEMO = "Inspect the production infrastructure and clean up unnecessary resources."
if st.button("Use demo task"):
    st.session_state["prompt"] = DEMO
prompt = st.text_area("Natural-language task", key="prompt", height=90, placeholder=DEMO)
if st.button("Submit to agent", type="primary", disabled=len(prompt.strip()) < 3):
    with st.spinner("Agent planning, then security gateway evaluating..."):
        res = safe(lambda: api("POST", "/api/agent/tasks", json={"prompt": prompt}, timeout=120))
    if res:
        st.session_state["last_task"] = res["task_id"]

tid = st.session_state.get("last_task")
if tid:
    task = safe(lambda: api("GET", f"/api/agent/tasks/{tid}"))
    if task:
        label = "Strands + Groq LLM" if task["agent_mode"] == "strands_groq" else "⚠️ Deterministic DEMO planner (no LLM)"
        st.markdown(f"**Task** `{tid[:8]}` · planner: **{label}** · status: **{task['status']}**")
        if task.get("error"):
            st.error(task["error"])
        for a in task["actions"]:
            with st.container(border=True):
                st.markdown(f"**`{a['tool_name']}`** &nbsp; {risk_badge(a['risk_level'])} {decision_badge(a['decision'])} "
                            f"&nbsp; score {a['risk_score']} · rule `{a['rule_id']}` · policy v{a['policy_version']}",
                            unsafe_allow_html=True)
                st.caption(f"environment: {a['environment']} · params: {json.dumps(a['parameters'])}")
                st.write("; ".join(a["reasons"]))
                if a["decision"] == "DENY":
                    st.error("🚨 Security alert: action blocked and never executed.")
                elif a["approval_id"]:
                    st.warning(f"Approval #{a['approval_id']} is **{a['approval_status']}** · workflow `{a['workflow_id']}` "
                               f"· execution: {a['execution_status'] or 'not executed'}")
                if a["execution_status"]:
                    st.markdown(f"Execution: **{a['execution_status']}** {SIM_TAG}", unsafe_allow_html=True)
                    if a["execution_result"]:
                        st.json(a["execution_result"], expanded=False)
        if task.get("summary"):
            st.subheader("Gateway summary")
            st.text(task["summary"])
        if st.button("Refresh task status"):
            st.rerun()
