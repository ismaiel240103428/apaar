import subprocess
import sys

import pandas as pd
import streamlit as st

from db import connect, latest_scan, table
from graph import find_paths
from health import impact
from real_fix import ALLOWED

st.set_page_config(page_title="Attack Path Analyzer", layout="wide")


def run(script, *args, answer=None):
    """Run one of the lab scripts. Returns (worked, output)."""
    r = subprocess.run([sys.executable, script, *args], input=answer,
                       capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def rescan():
    return run("scan.py")


def finish(ok, text):
    st.session_state.message = (ok, text)
    st.rerun()


with connect() as con:
    scan = latest_scan(con)
    paths = find_paths(con, scan)
    findings = table(con, """
        SELECT f.id, f.host, f.title, f.severity, f.exploitability, f.confidence,
               f.likelihood, f.source, f.fix, count(c.cve) AS cves
        FROM findings f LEFT JOIN cves c USING (scan_id, host, port)
        WHERE f.scan_id = %s
        GROUP BY f.scan_id, f.id ORDER BY f.likelihood DESC, f.id""", (scan,))
    reach = table(con, "SELECT src, dst FROM reach WHERE scan_id = %s", (scan,))
    log = table(con, """SELECT id, decided_at, scan_id, finding, result
                        FROM fixes ORDER BY id DESC""")
    left_after = {f: len(find_paths(con, scan, ignore=f)) for f in findings["id"]}
    impacts = {f: impact(con, scan, f) for f in findings["id"]}

st.title("Attack Path Analyzer")
st.caption("Isolated lab. Likelihood = severity/10 x exploitability x confidence. "
           "Path score = likelihoods multiplied x criticality of the database (10).")

if "message" in st.session_state:
    ok, text = st.session_state.pop("message")
    (st.success if ok else st.error)("Done" if ok else "Problem")
    st.code(text, language=None)

if st.button("Scan now"):
    with st.spinner("Scanning the lab..."):
        result = rescan()
    finish(*result)
if scan is None:
    st.info("No scan yet. Start the lab, then press Scan now.")
    st.stop()
st.caption(f"Showing scan {scan} from PostgreSQL.")

approved = log[log["result"] != "rejected"]
rate = f"{(approved['result'] == 'verified').mean():.0%}" if len(approved) else "n/a"
with st.container(horizontal=True):
    st.metric("Open attack paths", len(paths), border=True)
    st.metric("Highest risk score", paths[0][0] if paths else 0, border=True)
    st.metric("Open findings", len(findings), border=True)
    st.metric("Fix success rate", rate, border=True)

left, right = st.container(), st.container()  # graph gets the full width
with left:
    st.subheader("Attack graph")
    dot = ['digraph { rankdir=LR; bgcolor="transparent"; node [shape=box, style="rounded,filled", fillcolor="#ffffff1f", color="#9fd0ff", fontcolor="white", fontname="sans-serif"]; edge [fontcolor="white", fontname="sans-serif", penwidth=1.6];']
    for r in reach.itertuples():
        hits = findings[findings["host"] == r.dst]
        if hits.empty:
            dot.append(f'"{r.src}" -> "{r.dst}" [style=dashed, color=lightgray, label="no finding"];')
        else:
            top = hits.loc[hits["likelihood"].idxmax(), "id"]
            dot.append(f'"{r.src}" -> "{r.dst}" [color=tomato, label="{len(hits)} open, top {top}"];')
    st.graphviz_chart("\n".join(dot + ["}"]))
    st.caption("Red: open finding. Dashed: reachable, but no open finding.")

with right:
    st.subheader("Ranked paths")
    if paths:
        st.dataframe(
            pd.DataFrame([(s, " → ".join(p)) for s, p in paths],
                         columns=["Risk score", "Path"]),
            hide_index=True,
        )
    else:
        st.success("No open path reaches the database.")

st.subheader("Remediation")
if findings.empty:
    st.info("No open findings.")
else:
    fid = st.selectbox("Finding (best fix first)",
                       sorted(left_after, key=left_after.get))
    row = findings.set_index("id").loc[fid]
    st.markdown(f"**Problem:** {row['title']}  \n**Fix:** {row['fix']}  \n"
                f"**Open paths:** {len(paths)} → {left_after[fid]} expected  \n"
                f"**Effect on services:** {impacts[fid]}")
    host, port = fid.split(":")
    approve = reject = False
    if (host, int(port)) in ALLOWED:
        st.warning("Approving stops this service on the real container.")
        with st.container(horizontal=True):
            approve = st.button("Approve and fix", type="primary")
            reject = st.button("Reject")
    else:
        st.info("No automatic fix for this service. Block it by hand on the machine, "
                "then press Scan now to check the result.")
    if approve:
        with st.spinner("Applying the fix and scanning again..."):
            ok, output = run("real_fix.py", fid, answer="yes\n")
            ok = ok and "Result: verified" in output
            if ok:
                ok, scan_output = rescan()
                output += "\n" + scan_output
        finish(ok, output)
    if reject:
        finish(*run("real_fix.py", fid, answer="no\n"))

st.subheader("Findings")
st.dataframe(findings, hide_index=True)

st.subheader("Audit log")
st.dataframe(log, hide_index=True)
st.download_button("Download audit log (CSV)", log.to_csv(index=False), "audit.csv")
