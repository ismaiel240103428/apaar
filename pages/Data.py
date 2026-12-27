import streamlit as st

from db import connect, table
from graph import find_paths

QUERIES = {
    "Findings": "SELECT * FROM findings WHERE scan_id = %s ORDER BY likelihood DESC, id",
    "Services": "SELECT * FROM services WHERE scan_id = %s ORDER BY host, port",
    "CVEs": "SELECT * FROM cves WHERE scan_id = %s ORDER BY cvss DESC, cve",
    "Machines": "SELECT * FROM assets WHERE scan_id = %s ORDER BY ip",
    "Connections": "SELECT * FROM reach WHERE scan_id = %s",
    "Fixes": "SELECT * FROM fixes WHERE scan_id = %s ORDER BY id",
    "Scenarios": "SELECT * FROM scenarios WHERE scan_id = %s ORDER BY id",
}

st.set_page_config(page_title="Data", layout="wide")
st.title("Where the data comes from")
st.markdown("""
| Data | Source |
|---|---|
| Machines, open ports and versions | Nmap scan of our own lab |
| CVEs and CVSS scores | vulners, matched by software version |
| Connections between machines | Our own ping tests |
| Scores for services with no CVE | Our own rating, marked "Our rule" |
| Exploitability and confidence weights | Our own choice |
""")

with connect() as con:
    scans = table(con, """
        SELECT s.id, s.started_at, s.finished_at, s.tool,
               (SELECT count(*) FROM services v WHERE v.scan_id = s.id) AS services,
               (SELECT count(DISTINCT cve) FROM cves c WHERE c.scan_id = s.id) AS cves,
               (SELECT count(*) FROM findings f WHERE f.scan_id = s.id) AS findings
        FROM scans s ORDER BY s.id DESC LIMIT 50""")
    if scans.empty:
        st.info("No scan yet. Use Scan now on the Attack paths page.")
        st.stop()
    scans["paths"] = [len(find_paths(con, i)) for i in scans["id"]]

    st.subheader("Scan history")
    st.caption("Every scan is kept. Nothing is overwritten. Newest 50 shown.")
    st.dataframe(scans[["id", "started_at", "paths", "findings", "services", "cves",
                        "finished_at", "tool"]], hide_index=True)

    st.subheader("Look inside the database")
    left, right = st.columns(2)
    scan = left.selectbox("Scan", scans["id"].tolist())
    name = right.selectbox("Table", list(QUERIES))
    st.code(QUERIES[name].replace("%s", str(scan)), language="sql")
    st.dataframe(table(con, QUERIES[name], (scan,)), hide_index=True)
st.caption("PostgreSQL database: attack_path_db. Tests use attack_path_test_db.")
