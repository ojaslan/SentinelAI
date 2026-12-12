"""SentinelAI dashboard entrypoint:  streamlit run frontend/streamlit_app.py"""
import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))  # lets pages import ui.py

st.set_page_config(page_title="SentinelAI", page_icon="🛡️", layout="wide")
pages = [
    st.Page("pages/dashboard.py", title="Security Dashboard", icon="📊", default=True),
    st.Page("pages/playground.py", title="Agent Playground", icon="🤖"),
    st.Page("pages/action_scanner.py", title="Security Scanner", icon="🔍"),
    st.Page("pages/mcp_scanner.py", title="MCP / Tool Scanner", icon="🧩"),
    st.Page("pages/approvals.py", title="Human Approval Center", icon="✅"),
    st.Page("pages/workflows.py", title="Workflow Monitor", icon="⏱️"),
    st.Page("pages/audit.py", title="Audit Logs", icon="📜"),
    st.Page("pages/policies.py", title="Policy Management", icon="📐"),
    st.Page("pages/settings.py", title="System Settings", icon="⚙️"),
]
st.navigation(pages).run()
