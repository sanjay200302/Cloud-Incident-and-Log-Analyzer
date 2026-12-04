import time
from datetime import datetime
from pathlib import Path

import streamlit as st

from src.agents import create_agents, get_project_client
from src.orchestrator import run_agent_step

# --- Page Config ---
st.set_page_config(
    page_title="Multi-Agent Cloud Incident Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

LOG_FILE_PATH = Path("src/logs/sample_logs.txt")


def load_sample_logs() -> str:
    if LOG_FILE_PATH.exists():
        return LOG_FILE_PATH.read_text(encoding="utf-8")
    return (
        "2026-12-04T21:10:01Z ERROR [db-service] Connection pool exhausted: timeout after 30000ms\n"
        "2026-12-04T21:10:05Z WARN  [api-gateway] Upstream latency spike > 4500ms on /v1/checkout\n"
        "2026-12-04T21:10:09Z CRITICAL [auth-service] Redis session store unreachable (ECONNREFUSED)\n"
        "2026-12-04T21:10:12Z INFO  [health-check] Worker node-03 heartbeat ok\n"
    )


def parse_log_metrics(raw_logs: str) -> dict:
    lines = [line.strip() for line in raw_logs.splitlines() if line.strip()]
    counts = {"CRITICAL": 0, "ERROR": 0, "WARN": 0, "INFO": 0}
    for line in lines:
        upper = line.upper()
        if "CRITICAL" in upper or "FATAL" in upper:
            counts["CRITICAL"] += 1
        elif "ERROR" in upper:
            counts["ERROR"] += 1
        elif "WARN" in upper:
            counts["WARN"] += 1
        else:
            counts["INFO"] += 1
    return {"total": len(lines), "counts": counts}


# --- Session State Init ---
if "logs_text" not in st.session_state:
    st.session_state.logs_text = load_sample_logs()
if "results" not in st.session_state:
    st.session_state.results = None


# --- Sidebar Controls ---
with st.sidebar:
    st.header("⚙️ Control Panel")
    st.caption("Model: `gpt-4.1-mini` (Microsoft Foundry)")

    log_source = st.radio(
        "Log Ingestion Source",
        ["Sample Server Logs", "Upload Log File (.txt / .log)", "Paste Custom Logs"],
    )

    if log_source == "Sample Server Logs":
        if st.button("Reload `sample_logs.txt`", use_container_width=True):
            st.session_state.logs_text = load_sample_logs()
    elif log_source == "Upload Log File (.txt / .log)":
        uploaded = st.file_uploader("Choose a log file", type=["txt", "log"])
        if uploaded is not None:
            st.session_state.logs_text = uploaded.read().decode("utf-8", errors="replace")
    else:
        st.session_state.logs_text = st.text_area(
            "Paste raw logs here",
            value=st.session_state.logs_text,
            height=220,
        )

    st.divider()
    simulate_stream = st.checkbox("Simulate live log streaming", value=True)
    stream_speed = st.slider("Stream delay (sec/line)", 0.02, 0.30, 0.06, 0.02)

    run_btn = st.button(
        "🚀 Run Multi-Agent Analysis",
        type="primary",
        use_container_width=True,
    )


# --- Header & KPI Row ---
st.title("🛡️ Multi-Agent Cloud Incident & Log Analyzer")
st.markdown(
    "Automated **Triage → Runbook Investigation → Guardrail Critic** pipeline powered by **Microsoft Foundry**."
)

metrics = parse_log_metrics(st.session_state.logs_text)
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Log Lines", metrics["total"])
c2.metric("Critical Events", metrics["counts"]["CRITICAL"])
c3.metric("Errors", metrics["counts"]["ERROR"])
c4.metric("Warnings", metrics["counts"]["WARN"])


# --- Log Telemetry & Severity Breakdown ---
col_logs, col_chart = st.columns([2, 1])

with col_logs:
    st.subheader("📡 Incoming Cloud Logs")
    log_placeholder = st.empty()
    log_placeholder.code(st.session_state.logs_text, language="log")

with col_chart:
    st.subheader("📊 Severity Breakdown")
    total_lines = max(metrics["total"], 1)
    for level, count in metrics["counts"].items():
        pct = int((count / total_lines) * 100)
        st.write(f"**{level}**: {count} ({pct}%)")
        st.progress(count / total_lines)


# --- Execute Multi-Agent Pipeline ---
if run_btn:
    if not st.session_state.logs_text.strip():
        st.warning("Please provide or load log data before starting the analysis.")
    else:
        # Optional live log replay animation for competition demo
        if simulate_stream:
            lines = st.session_state.logs_text.splitlines()
            streamed = []
            for line in lines[:40]:  # cap animation at 40 lines for snappy demo
                streamed.append(line)
                log_placeholder.code("\n".join(streamed), language="log")
                time.sleep(stream_speed)
            log_placeholder.code(st.session_state.logs_text, language="log")

        triage_agent = investigator_agent = critic_agent = None
        client = None

        with st.status("Initializing Microsoft Foundry Agents...", expanded=True) as status:
            try:
                client = get_project_client()
                triage_agent, investigator_agent, critic_agent = create_agents(client)

                # Step 1: Triage Agent
                status.update(label="[1/3] Log Triage Agent scanning incidents...", state="running")
                st.write("🔍 **Triage Agent**: Filtering critical anomalies & grouping incidents...")
                triage_prompt = (
                    "Analyze these cloud server logs and summarize all distinct critical/error incidents:\n\n"
                    f"{st.session_state.logs_text}"
                )
                triage_output = run_agent_step(client, triage_agent.id, triage_prompt)

                # Step 2: Investigation Agent
                status.update(label="[2/3] Investigator Agent retrieving runbooks...", state="running")
                st.write("📚 **Investigator Agent**: Matching incidents against operational runbooks...")
                investigation_output = run_agent_step(
                    client,
                    investigator_agent.id,
                    f"Investigate these triaged incidents using the runbook tool:\n\n{triage_output}",
                )

                # Step 3: Guardrail Critic Agent
                status.update(label="[3/3] Guardrail Critic validating safety & remediations...", state="running")
                st.write("🛡️ **Guardrail Critic Agent**: Verifying safe remediation commands & generating final report...")
                final_report = run_agent_step(
                    client,
                    critic_agent.id,
                    f"Create the final guarded incident report from these findings:\n\n{investigation_output}",
                )

                st.session_state.results = {
                    "triage": triage_output,
                    "investigation": investigation_output,
                    "final_report": final_report,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
                status.update(label="Multi-Agent Analysis Complete!", state="complete", expanded=False)

            except Exception as exc:
                status.update(label="Agent Pipeline Failed", state="error")
                st.error(f"Execution error: {exc}")

            finally:
                if client is not None:
                    for agent in (triage_agent, investigator_agent, critic_agent):
                        if agent is not None:
                            try:
                                client.delete_agent(agent.id)
                            except Exception:
                                pass


# --- Render Results ---
if st.session_state.results:
    res = st.session_state.results
    st.divider()
    st.subheader(f"📋 Incident Analysis Report (Generated at {res['timestamp']})")

    tab_final, tab_triage, tab_investigate = st.tabs(
        [
            "🛡️ Final Guarded Report",
            "1️⃣ Triage Summary",
            "2️⃣ Runbook Investigation",
        ]
    )

    with tab_final:
        st.markdown(res["final_report"])
        st.download_button(
            label="⬇️ Download Incident Report (.md)",
            data=res["final_report"],
            file_name=f"incident_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md",
            mime="text/markdown",
        )

    with tab_triage:
        st.markdown(res["triage"])

    with tab_investigate:
        st.markdown(res["investigation"])
