import json
from pathlib import Path

import pandas as pd
import streamlit as st
from ui import api, require_login, risk_badge, safe

require_login("operator")
st.title("🧩 MCP / Tool Scanner")
st.warning("Heuristic scanner: it flags suspicious capabilities but cannot guarantee a tool is safe or malware-free.")
samples = Path(__file__).resolve().parents[2] / "sample_manifests"
choice = st.selectbox("Load sample", ["(none)"] + sorted(p.name for p in samples.glob("*.json")))
default = (samples / choice).read_text() if choice != "(none)" and (samples / choice).exists() else ""
uploaded = st.file_uploader("...or upload a manifest (.json)", type="json")
text = st.text_area("Manifest JSON", uploaded.getvalue().decode() if uploaded else default, height=240)
if st.button("Scan", type="primary", disabled=not text.strip()):
    try:
        manifest = json.loads(text)
        if not isinstance(manifest, dict):
            raise ValueError
    except ValueError:
        st.error("Manifest must be a valid JSON object.")
        st.stop()
    r = safe(lambda: api("POST", "/api/scanner/scan", json={"manifest": manifest}))
    if r:
        st.markdown(f"**{r['name']}** {risk_badge(r['risk_category'])} · score **{r['risk_score']}/100** · "
                    f"scanned {r['scanned_at']}", unsafe_allow_html=True)
        st.caption(r["disclaimer"])
        for f in r["findings"]:
            with st.container(border=True):
                st.markdown(f"**{f['issue']}** · `{f['location']}` · +{f['points']}")
                st.write(f["explanation"])
                st.info("Mitigation: " + f["mitigation"])
        if not r["findings"]:
            st.success("No suspicious characteristics found by the heuristics (not a safety guarantee).")
st.divider()
st.subheader("Scan history")
hist = safe(lambda: api("GET", "/api/scanner/results"), [])
if hist:
    st.dataframe(pd.DataFrame(hist)[["scanned_at", "name", "risk_category", "risk_score", "scanned_by"]],
                 use_container_width=True, hide_index=True)
