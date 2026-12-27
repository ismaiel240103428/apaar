import sqlite3

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Metasploitable", layout="wide")
st.title("Target: Metasploitable")
st.caption("CVEs are matched by software version, so some may not apply. "
           "Scores marked 'Our rule' are our own rating, not CVSS.")

db = sqlite3.connect("lab.db")
try:
    services = pd.read_sql("""SELECT * FROM meta_services
                              ORDER BY score DESC, cves DESC""", db)
    cves = pd.read_sql("SELECT * FROM meta_cves ORDER BY cvss DESC", db)
except pd.errors.DatabaseError:
    st.info("No scan yet. Run import_meta.py first.")
    st.stop()
finally:
    db.close()

with st.container(horizontal=True):
    st.metric("Open services", len(services), border=True)
    st.metric("Unique CVEs", cves["cve"].nunique(), border=True)
    st.metric("Critical services (9.0+)", int((services["score"] >= 9).sum()), border=True)
    st.metric("Need manual check", int(services["score"].isna().sum()), border=True)

st.subheader("Most dangerous ways in")
dot = ['digraph { rankdir=LR; bgcolor="transparent"; node [shape=box, style="rounded,filled", fillcolor="#ffffff1f", color="#9fd0ff", fontcolor="white", fontname="sans-serif"]; edge [fontcolor="white", fontname="sans-serif", penwidth=1.6];']
for r in services[services["score"].notna()].head(8).itertuples():
    color = "tomato" if r.score >= 9 else "gold"
    dot.append(f'"attacker" -> "{r.service} :{r.port}" [color={color}, label="{r.score}"];')
    dot.append(f'"{r.service} :{r.port}" -> "Metasploitable" [color={color}];')
st.graphviz_chart("\n".join(dot + ["}"]))
st.caption("Red: 9.0 or higher. Yellow: below 9.0. Top 8 services only.")

st.subheader("Services")
st.dataframe(services, hide_index=True)

st.subheader("CVEs")
ports = sorted(cves["port"].unique())
chosen = st.selectbox("Port", ["All", *ports])
st.dataframe(cves if chosen == "All" else cves[cves["port"] == chosen], hide_index=True)
