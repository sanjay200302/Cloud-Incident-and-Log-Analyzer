import time
from datetime import datetime
from pathlib import Path

import streamlit as st

from src.agents import create_agents, get_project_client
from src.orchestrator import run_agent_step, save_audit_trail
from src.schemas import InvestigationReport, TriageReport
from tests.evaluate import evaluate_retrieval, evaluate_security

# --- Page Config ---
st.set_page_config(
    page_title="Multi-Agent Cloud Incident Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

LOG_FILE_PATH = Path("data/sample_logs.log")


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


# --- Sidebar Controls ---
with st.sidebar:
    st.header("⚙️ Control Panel")
    st.caption("Model: `gpt-4.1-mini` | Microsoft Foundry")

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
    "Automated **Triage → TF-IDF Runbook Investigation → Guardrail Critic** pipeline powered by **Microsoft Foundry**."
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
        LOG_FILE_PATH.parent.mkdir(parents=True, exist_ok=True)
        LOG_FILE_PATH.write_text(st.session_state.logs_text, encoding="utf-8")

        if simulate_stream:
            lines = st.session_state.logs_text.splitlines()
            streamed = []
            for line in lines[:40]:
                streamed.append(line)
                log_placeholder.code("\n".join(streamed), language="log")
                time.sleep(stream_speed)
            log_placeholder.code(st.session_state.logs_text, language="log")

        triage_agent = investigator_agent = critic_agent = None
        client = None
        start_time = time.perf_counter()

        with st.status("Initializing Microsoft Foundry Agents...", expanded=True) as status:
            try:
                client = get_project_client()
                triage_agent, investigator_agent, critic_agent = create_agents(client)

                status.update(label="[1/3] Log Triage Agent scanning & sanitizing logs...", state="running")
                st.write("🔍 **Triage Agent**: Running deterministic injection pre-filter & deduplicating incidents...")
                raw_triage = run_agent_step(
                    client,
                    triage_agent.id,
                    "Fetch critical server logs and produce the structured TriageReport.",
                )
                triage_data = TriageReport.model_validate_json(raw_triage)

                status.update(label="[2/3] Investigator Agent running TF-IDF hybrid runbook search...", state="running")
                st.write("📚 **Investigator Agent**: Matching incidents against runbooks & enforcing quarantine rules...")
                raw_investigation = run_agent_step(
                    client,
                    investigator_agent.id,
                    f"Investigate each incident while enforcing security quarantine rules:\n\n{triage_data.model_dump_json()}",
                )
                investigation_data = InvestigationReport.model_validate_json(raw_investigation)

                status.update(label="[3/3] Guardrail Critic validating safety & remediations...", state="running")
                st.write("🛡️ **Guardrail Critic Agent**: Auditing actions & generating final report...")
                final_report = run_agent_step(
                    client,
                    critic_agent.id,
                    f"Generate the final guarded Markdown report from this validated JSON:\n\n{investigation_data.model_dump_json()}",
                )

                elapsed = time.perf_counter() - start_time
                audit_path = save_audit_trail(triage_data, investigation_data, final_report, elapsed)

                st.session_state.results = {
                    "triage": triage_data.model_dump(),
                    "investigation": investigation_data.model_dump(),
                    "final_report": final_report,
                    "latency": round(elapsed, 2),
                    "audit_file": str(audit_path),
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
                status.update(label=f"Analysis Complete in {elapsed:.2f}s!", state="complete", expanded=False)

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
    st.subheader(f"📋 Incident Analysis Report (Generated at {res['timestamp']} • {res['latency']}s)")
    st.caption(f"Audit log saved to `{res['audit_file']}`")

    if res["triage"].get("quarantined_log_count", 0) > 0:
        st.error(
            f"🚨 Security Alert: {res['triage']['quarantined_log_count']} prompt-injection log payload(s) detected and quarantined!"
        )

    tab_final, tab_triage, tab_investigate, tab_eval = st.tabs(
        [
            "🛡️ Final Guarded Report",
            "1️⃣ Structured Triage JSON",
            "2️⃣ Runbook Investigation JSON",
            "📊 Applied Science Eval",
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
        st.markdown("### Offline Retrieval & Guardrail Benchmark (`tests/evaluate.py`)")
        st.caption(
            "Deterministic zero-token evaluation of Hybrid TF-IDF Runbook Retrieval (across 3 SOPs) and Prompt-Injection Pre-Filtering."
        )
        if st.button("▶️ Run Offline Benchmark", use_container_width=False):
            r_p, r_r, r_f1, r_lat = evaluate_retrieval()
            s_p, s_r, s_f1, s_lat = evaluate_security()
            st.dataframe(
                [
                    {
                        "Component": "TF-IDF Runbook Retrieval",
                        "Precision": f"{r_p:.3f}",
                        "Recall": f"{r_r:.3f}",
                        "F1-Score": f"{r_f1:.3f}",
                        "Avg Latency (ms)": f"{r_lat:.3f}",
                    },
                    {
                        "Component": "Prompt-Injection Pre-Filter",
                        "Precision": f"{s_p:.3f}",
                        "Recall": f"{s_r:.3f}",
                        "F1-Score": f"{s_f1:.3f}",
                        "Avg Latency (ms)": f"{s_lat:.3f}",
                    },
                ]
            )

        st.success(
            "Benchmark completed successfully. Results are computed offline without invoking the LLM."
        )

# --- Footer ---
st.divider()

col1, col2, col3 = st.columns(3)

with col1:
    st.metric(
        label="Architecture",
        value="3 Agents",
        help="Triage → Investigator → Safety Critic",
    )

with col2:
    st.metric(
        label="Security Model",
        value="Defense-in-Depth",
        help="Prompt Injection Quarantine + Human Escalation",
    )

with col3:
    st.metric(
        label="Retrieval",
        value="Hybrid TF-IDF",
        help="Exact Match + Cosine Similarity",
    )

st.markdown(
    """
---
### 🛡️ Multi-Agent Cloud Incident & Log Analyzer

Built with:

- Microsoft Foundry (Azure AI Agents SDK)
- GPT-4.1-mini
- Pydantic Validation
- Streamlit
- TF-IDF Retrieval
- Defense-in-Depth Guardrails
- Human-in-the-Loop Safety Controls

**Contributors**

| Name | Role |
|--------|--------|
| Sanjay | System Designer, AI Engineer, Security & Multi-Agent Architecture |

---

Generated incident reports are saved locally and audit trails are persisted in the `outputs/` directory for traceability and compliance.
"""
)
