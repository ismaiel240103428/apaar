import streamlit as st

page = st.navigation([
    st.Page("dashboard.py", title="Attack paths", icon=":material/route:", default=True),
    st.Page("pages/Metasploitable.py", title="Target", icon=":material/bug_report:"),
    st.Page("pages/Scenario.py", title="Scenario", icon=":material/play_circle:"),
    st.Page("pages/Report.py", title="Report", icon=":material/description:"),
    st.Page("pages/Data.py", title="Data", icon=":material/database:"),
])
st.html("""<style>
[data-testid="stApp"] {
  background:
    radial-gradient(circle at 85% 8%, #2b7fff99 0, transparent 38%),
    radial-gradient(circle at 25% 95%, #12b5d680 0, transparent 40%),
    linear-gradient(135deg, #071634, #0e2f6b);
}
[data-testid="stHeader"] { background: transparent; }
[data-testid="stMetric"], [data-testid="stGraphVizChart"], [data-testid="stSidebar"],
[data-testid="stAlertContainer"] {
  background: rgba(255, 255, 255, 0.09);
  border: 1px solid rgba(255, 255, 255, 0.24);
  backdrop-filter: blur(12px);
  box-shadow: 0 8px 24px rgba(2, 10, 30, 0.3);
}
[data-testid="stMetric"], [data-testid="stGraphVizChart"] { border-radius: 16px; }
[data-testid="stGraphVizChart"] { padding: 20px; box-sizing: border-box; }
[data-testid="stDataFrame"] { box-shadow: 0 8px 24px rgba(2, 10, 30, 0.3); }
[data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] p { color: #cfe0f7 !important; opacity: 1 !important; }
</style>""")
page.run()
