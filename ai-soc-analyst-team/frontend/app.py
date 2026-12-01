"""
SOC Dashboard entry point. Four pages per spec:
  1. Incident Queue
  2. Investigation Details
  3. Agent Workflow View
  4. Analytics Dashboard

This phase wires navigation + the Incident Queue page against the live
/metrics and /alerts endpoints; the other three pages are stubbed with a
clear "coming in Phase 2/3" notice rather than fake charts, so the Phase 1
drop never shows misleading data.
"""
import httpx
import streamlit as st

API_BASE = "http://backend:8000"

st.set_page_config(page_title="AI SOC Analyst Team", layout="wide")

PAGES = {
    "Incident Queue": "incident_queue",
    "Investigation Details": "investigation_details",
    "Agent Workflow View": "agent_workflow_view",
    "Analytics Dashboard": "analytics_dashboard",
}

st.sidebar.title("AI SOC Analyst Team")
page = st.sidebar.radio("Navigate", list(PAGES.keys()))


def render_incident_queue():
    st.header("Incident Queue")
    try:
        with httpx.Client(base_url=API_BASE, timeout=5.0) as client:
            alerts = client.get("/alerts").json()
            metrics = client.get("/metrics").json()
    except httpx.HTTPError as exc:
        st.error(f"Could not reach backend: {exc}")
        return

    col1, col2 = st.columns(2)
    col1.metric("Open incidents", metrics.get("open_incidents", 0))
    col2.metric("Investigations in progress", metrics.get("investigations_in_progress", 0))

    st.subheader("Alerts")
    if not alerts:
        st.info("No alerts yet. POST to /alerts to create one.")
    else:
        st.dataframe(alerts, use_container_width=True)


def render_stub(name: str, phase: str):
    st.header(name)
    st.info(f"{name} lands in {phase} — once the relevant agents are implemented, "
            f"this page renders their real output rather than placeholder data.")


if page == "Incident Queue":
    render_incident_queue()
elif page == "Investigation Details":
    render_stub("Investigation Details", "Phase 2 (depends on Threat Intel / "
                "Log Analysis / MITRE Mapping agents)")
elif page == "Agent Workflow View":
    render_stub("Agent Workflow View", "Phase 2 (depends on LangSmith trace export)")
elif page == "Analytics Dashboard":
    render_stub("Analytics Dashboard", "Phase 3 (depends on the evaluation framework)")
