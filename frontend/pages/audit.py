import pandas as pd
import streamlit as st
from ui import api, require_login, safe

require_login()
st.title("📜 Audit Logs")
c = st.columns(4)
search = c[0].text_input("Search")
etype = c[1].text_input("Event type (exact)")
risk = c[2].selectbox("Risk", ["", "LOW", "MEDIUM", "HIGH"])
dec = c[3].selectbox("Decision", ["", "ALLOW", "REQUIRE_APPROVAL", "DENY"])
rows = safe(lambda: api("GET", "/api/audit", params={"search": search, "event_type": etype, "risk": risk,
                                                      "decision": dec, "limit": 1000}), [])
st.caption(f"{len(rows)} events (append-only, persisted in SQLite)")
if rows:
    df = pd.DataFrame(rows)
    df["details"] = df["details"].astype(str)
    st.dataframe(df[["ts", "actor", "actor_type", "event_type", "tool_name", "risk_level", "decision", "approval_status",
                     "execution_result", "workflow_id", "details"]], use_container_width=True, hide_index=True)
    st.download_button("Download CSV", df.to_csv(index=False), "sentinel_audit.csv", "text/csv")
