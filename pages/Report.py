import pandas as pd
import streamlit as st

from db import connect, table
from health import service_health
from report import build, default_scans, evaluate, read, risk_reduction

st.set_page_config(page_title="Report", layout="wide")
st.title("Evaluation and report")

with connect() as con:
    scans = table(con, "SELECT id, started_at FROM scans ORDER BY id")
    if scans.empty:
        st.info("No scan yet. Use Scan now on the Attack paths page.")
        st.stop()
    names = {r.id: f"Scan {r.id}: {r.started_at:%Y-%m-%d %H:%M}" for r in scans.itertuples()}
    ids = list(names)
    first, last = default_scans(con)
    left, right = st.columns(2)
    before_id = left.selectbox("Before", ids, index=ids.index(first or ids[0]),
                               format_func=names.get)
    after_id = right.selectbox("After", ids, index=ids.index(last), format_func=names.get)
    if before_id >= after_id:
        st.info("Choose an 'after' scan that is newer than the 'before' scan.")
        st.stop()
    before, after = read(con, before_id), read(con, after_id)
    health = service_health(con, before_id, after_id)
    html = build(con, before_id, after_id)

with st.container(horizontal=True):
    st.metric("Paths before", len(before["paths"]), border=True)
    st.metric("Paths after", len(after["paths"]), border=True)
    st.metric("Path risk reduction", risk_reduction(before, after), border=True)
    st.metric("Findings still open", len(after["findings"]), border=True)

st.subheader("Service health")
if health["lost"]:
    st.error("Lost without a recorded fix: " + ", ".join(health["lost"]))
else:
    st.success(f"{len(health['still working'])} services still working. "
               f"Closed by a fix: {', '.join(health['closed by a fix']) or 'none'}.")

st.subheader("Accuracy of the 'before' scan")
st.dataframe(pd.DataFrame(evaluate(before), columns=[
    "What", "Precision", "Recall", "Missed", "Not in the key"]), hide_index=True)
st.caption("Metasploitable answer key: Rapid7's Metasploitable 2 guide.")
st.download_button("Download full report", html, "report.html", "text/html",
                   type="primary")
