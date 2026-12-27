import os

import pandas as pd
import streamlit as st

from report import build, evaluate, read

st.set_page_config(page_title="Report", layout="wide")
st.title("Evaluation and report")
if not os.path.exists("lab-before.db"):
    st.info("No 'before' scan saved. Copy lab.db to lab-before.db before the fix.")
    st.stop()

before, after = read("lab-before.db"), read("lab.db")
with st.container(horizontal=True):
    st.metric("Paths before", len(before["paths"]), border=True)
    st.metric("Paths after", len(after["paths"]), border=True)
    st.metric("Findings before", len(before["findings"]), border=True)
    st.metric("Findings after", len(after["findings"]), border=True)

st.subheader("Accuracy of the first scan")
st.dataframe(pd.DataFrame(evaluate(before), columns=[
    "What", "Precision", "Recall", "Missed", "Not in the key"]), hide_index=True)
st.caption("Metasploitable answer key: Rapid7's Metasploitable 2 guide.")
st.download_button("Download full report", build(), "report.html", "text/html",
                   type="primary")
