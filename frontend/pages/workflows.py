import pandas as pd
import streamlit as st
from ui import api, require_login, safe

require_login()
st.title("⏱️ Temporal Workflow Monitor")
live = st.toggle("Query Temporal for live status", value=False)
rows = safe(lambda: api("GET", "/api/workflows", params={"live": live}), [])
if rows:
    df = pd.DataFrame(rows)
    if live:
        df["temporal_status"] = [(r.get("temporal") or {}).get("temporal_status", "unreachable") for r in rows]
    cols = ["workflow_id", "workflow_type", "status", "approval_status", "execution_status", "started_at", "closed_at",
            "failure_info"] + (["temporal_status"] if live else [])
    st.dataframe(df[cols], use_container_width=True, hide_index=True)
    st.caption("Status values are written by Temporal activities as the workflow progresses.")
else:
    st.info("No workflows yet. A MEDIUM-risk action (e.g. restart staging service) starts one.")
if st.button("Refresh"):
    st.rerun()
