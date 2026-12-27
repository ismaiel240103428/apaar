import streamlit as st

from db import connect, latest_scan, table

st.set_page_config(page_title="Metasploitable", layout="wide")
st.title("Target: Metasploitable")
st.caption("CVEs are matched by software version, so some may not apply. "
           "Scores marked 'Our rule' are our own rating, not CVSS.")

with connect() as con:
    scan = latest_scan(con)
    services = table(con, """
        SELECT s.port, s.name AS service, s.version, f.severity AS score,
               count(c.cve) AS cves, coalesce(f.title, 'Needs manual check') AS reason,
               coalesce(f.source, 'Not rated') AS source
        FROM services s
        LEFT JOIN findings f USING (scan_id, host, port)
        LEFT JOIN cves c USING (scan_id, host, port)
        WHERE s.scan_id = %s AND s.host = 'meta'
        GROUP BY s.scan_id, s.host, s.port, f.scan_id, f.id
        ORDER BY f.severity DESC NULLS LAST, count(c.cve) DESC, s.port""", (scan,))
    cves = table(con, """SELECT port, cve, cvss FROM cves
                         WHERE scan_id = %s AND host = 'meta'
                         ORDER BY cvss DESC, cve""", (scan,))
if scan is None:
    st.info("No scan yet. Use Scan now on the Attack paths page.")
    st.stop()
services["score"] = services["score"].astype(float)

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
