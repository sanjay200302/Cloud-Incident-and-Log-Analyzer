import json
import time
from datetime import datetime
from pathlib import Path

import streamlit as st

from src.agents import get_or_create_agents, get_project_client
from src.integrations import dispatch_teams_alert
from src.orchestrator import run_agent_step, save_audit_trail
from src.schemas import InvestigationReport, TriageReport
from src.tools import set_request_logs
from tests.evaluate import evaluate_retrieval, evaluate_security

# --- Page Config ---
st.set_page_config(
    page_title="Multi-Agent Cloud Incident Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

LOG_FILE_PATH = Path("data/sample_logs.log")
OUTPUT_DIR = Path("outputs")

def load_sample_logs() -> str:
    if LOG_FILE_PATH.exists():
        return LOG_FILE_PATH.read_text(encoding="utf-8")
    return (
        "2026-12-04T10:13:45Z ERROR [db-proxy] ERR_DB_TIMEOUT: Connection timed out after 5000ms on cluster-prod-02\n"
        "2026-12-04T10:13:46Z CRITICAL [payment-api] Transaction failed due to upstream ERR_DB_TIMEOUT\n"
        "2026-12-04T10:15:22Z ERROR [recommendation-engine] ERR_MODEL_OOM: CUDA out of memory during batch inference\n"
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
if "foundry_bundle" not in st.session_state:
    st.session_state.foundry_bundle = None

# --- Sidebar Controls ---
with st.sidebar:
    st.header("⚙️ Control Panel")
    st.caption("Model: `gpt-4.1-mini` | Persistent Foundry Agents")

    log_source = st.radio(
        "Log Ingestion Source",
        ["Sample Server Logs", "Upload Log File (.txt / .log)", "Paste Custom Logs"],
    )

    if log_source == "Sample Server Logs":
        if st.button("Reload `data/sample_logs.log`", use_container_width=True):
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
    stream_speed = st.slider("Stream delay (sec/line)", 0.02, 0.30, 0.05, 0.01)

    run_btn = st.button(
        "🚀 Run Multi-Agent Analysis",
        type="primary",
        use_container_width=True,
    )

# --- Header & KPI Row ---
st.title("🛡️ Multi-Agent Cloud Incident & Log Analyzer")
st.markdown(
    "Distributed **Triage → Hybrid RRF+LSA Runbook Investigation → Guardrail Critic** pipeline powered by **Microsoft Foundry**."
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
        # Bind UI logs directly to thread-safe memory context (zero disk coupling)
        set_request_logs(st.session_state.logs_text)

        if simulate_stream:
            lines = st.session_state.logs_text.splitlines()
            streamed = []
            for line in lines[:40]:
                streamed.append(line)
                log_placeholder.code("\n".join(streamed), language="log")
                time.sleep(stream_speed)
            log_placeholder.code(st.session_state.logs_text, language="log")

        start_time = time.perf_counter()
        step_latencies = {}

        with st.status("Connecting to Persistent Microsoft Foundry Agents...", expanded=True) as status:
            try:
                if st.session_state.foundry_bundle is None:
                    client = get_project_client()
                    agents = get_or_create_agents(client)
                    st.session_state.foundry_bundle = (client, agents)
                else:
                    client, agents = st.session_state.foundry_bundle

                triage_agent, investigator_agent, critic_agent = agents

                # Step 1: Distributed Triage Agent
                t0 = time.perf_counter()
                status.update(label="[1/3] Log Triage Agent correlating distributed incidents...", state="running")
                st.write("🔍 **Triage Agent**: Sanitizing injections & tracing upstream root services...")
                raw_triage = run_agent_step(
                    client,
                    triage_agent.id,
                    "Fetch critical server logs and produce the structured TriageReport.",
                )
                triage_data = TriageReport.model_validate_json(raw_triage)
                step_latencies["1. Log Triage Agent"] = round(time.perf_counter() - t0, 2)

                # Step 2: Hybrid RRF + Calibrated Investigator Agent
                t1 = time.perf_counter()
                status.update(label="[2/3] Investigator Agent running Hybrid RRF+LSA retrieval...", state="running")
                st.write("📚 **Investigator Agent**: Running RRF semantic ranking & confidence calibration...")
                raw_investigation = run_agent_step(
                    client,
                    investigator_agent.id,
                    f"Investigate each incident while enforcing security quarantine rules:\n\n{triage_data.model_dump_json()}",
                )
                investigation_data = InvestigationReport.model_validate_json(raw_investigation)
                step_latencies["2. Runbook Investigator Agent"] = round(time.perf_counter() - t1, 2)

                # Step 3: Guardrail Critic Agent
                t2 = time.perf_counter()
                status.update(label="[3/3] Guardrail Critic validating safety & remediations...", state="running")
                st.write("🛡️ **Guardrail Critic Agent**: Auditing actions & generating final report...")
                final_report = run_agent_step(
                    client,
                    critic_agent.id,
                    f"Generate the final guarded Markdown report from this validated JSON:\n\n{investigation_data.model_dump_json()}",
                )
                step_latencies["3. Guardrail Critic Agent"] = round(time.perf_counter() - t2, 2)

                elapsed = time.perf_counter() - start_time
                audit_path = save_audit_trail(triage_data, investigation_data, final_report, elapsed)
                teams_status = dispatch_teams_alert(triage_data, investigation_data)

                st.session_state.results = {
                    "triage": triage_data.model_dump(),
                    "investigation": investigation_data.model_dump(),
                    "final_report": final_report,
                    "latency": round(elapsed, 2),
                    "step_latencies": step_latencies,
                    "teams_status": teams_status,
                    "audit_file": str(audit_path),
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
                status.update(label=f"Analysis Complete in {elapsed:.2f}s!", state="complete", expanded=False)

            except Exception as exc:
                st.session_state.foundry_bundle = None
                status.update(label="Agent Pipeline Failed", state="error")
                st.error(f"Execution error: {exc}")

# --- Render Results ---
if st.session_state.results:
    res = st.session_state.results
    st.divider()
    st.subheader(f"📋 Incident Analysis Report (Generated at {res['timestamp']} • {res['latency']}s)")
    st.caption(f"Audit log saved to `{res['audit_file']}` • Teams Alert: `{res['teams_status']['mode']}`")

    if res["triage"].get("quarantined_log_count", 0) > 0:
        st.error(
            f"🚨 Security Alert: {res['triage']['quarantined_log_count']} prompt-injection log payload(s) detected and quarantined!"
        )

    tab_final, tab_triage, tab_investigate, tab_eval, tab_obs = st.tabs(
        [
            "🛡️ Final Guarded Report",
            "1️⃣ Distributed Triage JSON",
            "2️⃣ Calibrated Investigation JSON",
            "📊 Applied Science Eval (50 Cases)",
            "🔭 Agent Observability & Teams",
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
        st.json(res["triage"])

    with tab_investigate:
        st.json(res["investigation"])

    with tab_eval:
        st.markdown(
            "### Offline Retrieval, Calibration & Guardrail Benchmark (`tests/evaluate.py`)"
        )
        st.caption(
            "50-case deterministic evaluation of Hybrid RRF+LSA Runbook Retrieval "
            "(30 cases), Expected Calibration Error (ECE), and Prompt-Injection "
            "Pre-Filtering (20 cases)."
        )
        if st.button("▶️ Run 50-Case Offline Benchmark", use_container_width=False):
            r_p, r_r, r_f1, r_lat, ece = evaluate_retrieval(verbose=False)
            s_p, s_r, s_f1, s_lat = evaluate_security(verbose=False)
            st.markdown(
                f"""
| Component | Test Cases | Precision | Recall | F1-Score | ECE | Avg Latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Hybrid RRF + LSA Retriever | 30 | {r_p:.3f} | {r_r:.3f} | {r_f1:.3f} | {ece:.3f} | {r_lat:.2f} ms |
| Prompt-Injection Pre-Filter | 20 | {s_p:.3f} | {s_r:.3f} | {s_f1:.3f} | N/A | {s_lat:.3f} ms |
"""
            )

    with tab_obs:
        st.markdown("### ⏱️ Per-Agent Latency Breakdown (Current Run)")
        latencies = res["step_latencies"]
        max_lat = max(latencies.values()) if latencies else 1.0
        for agent_name, sec in latencies.items():
            st.write(f"{agent_name}: {sec:.2f}s")
            st.progress(min(sec / max_lat, 1.0))

        st.markdown("### 💬 Microsoft Teams Adaptive Card Payload")
        st.info(f"Status: {res['teams_status']['mode']}")
        st.json(res["teams_status"]["card_payload"])

        audit_files = (
            sorted(OUTPUT_DIR.glob("audit_*.json"), reverse=True)
            if OUTPUT_DIR.exists()
            else []
        )
        if audit_files:
            st.markdown(
                f"### 🗂️ Historical Audit Telemetry ({len(audit_files)} recorded runs)"
            )
            md_rows = [
                "| Timestamp (UTC) | Latency (s) | Quarantined Logs | Injections Blocked |",
                "| :--- | :---: | :---: | :---: |",
            ]
            for f in audit_files[:10]:
                data = json.loads(f.read_text(encoding="utf-8"))
                sec_sum = data.get("security_summary", {})
                md_rows.append(
                    f"| {data.get('timestamp_utc')} | {data.get('latency_seconds')} | "
                    f"{sec_sum.get('quarantined_logs', 0)} | "
                    f"{sec_sum.get('injection_incidents_blocked', 0)} |"
                )
            st.markdown("\n".join(md_rows))