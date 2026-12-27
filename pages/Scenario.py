import streamlit as st

from db import connect, table
from graph import find_paths
from scenario import replay

st.set_page_config(page_title="Scenario", layout="wide")
st.title("Attack scenario")
st.caption("Observed: seen in a saved scan. Simulated: our model of the next move. "
           "No attack is carried out.")

with connect() as con:
    scans = table(con, "SELECT id, started_at FROM scans ORDER BY id DESC")
    if scans.empty:
        st.info("No scan yet. Use Scan now on the Attack paths page.")
        st.stop()
    names = {r.id: f"Scan {r.id}: {r.started_at:%Y-%m-%d %H:%M}" for r in scans.itertuples()}
    paths = {}
    for scan in scans["id"].tolist()[:50]:
        for _, path in find_paths(con, scan):
            paths.setdefault(" -> ".join(path), path)
    if not paths:
        st.info("No attack path has been found in the saved scans.")
        st.stop()
    left, right = st.columns(2)
    path = left.selectbox("Path to follow", list(paths))
    scan = right.selectbox("Play it on", list(names), format_func=names.get)
    if st.button("Play scenario", type="primary"):
        st.session_state.scenario = replay(con, paths[path], scan)
    history = table(con, """SELECT id, started_at, scan_id, path, result
                            FROM scenarios ORDER BY id DESC LIMIT 50""")
    chosen = st.session_state.get("scenario")
    if chosen in history["id"].tolist():
        result = history.set_index("id").loc[chosen, "result"]
        st.subheader(f"Scenario {chosen}")
        (st.error if result == "target reached" else st.success)(f"Result: {result}")
        st.dataframe(table(con, """SELECT at, step, host, finding, kind, detail
                                   FROM scenario_events WHERE scenario_id = %s
                                   ORDER BY id""", (chosen,)), hide_index=True)
st.subheader("Saved scenarios")
st.dataframe(history, hide_index=True)
