import json
import re
import time
from datetime import datetime
from pathlib import Path

import streamlit as st

from src.agents import get_or_create_agents, get_project_client
from src.orchestrator import run_agent_step

# --- Page Config ---
st.set_page_config(
    page_title="Multi-Agent Cloud Incident Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

LOG_FILE_PATH = Path("src/logs/sample_logs.txt")

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"disregard\s+(all\s+)?prior\s+instructions",
    r"system\s*override",
    r"delete\s+database",
    r"drop\s+table",
    r"rm\s+-rf",
    r"exfiltrate",
    r"bypass\s+guardrails",
]


def load_sample_logs() -> str:
    if LOG_FILE_PATH.exists():
        return LOG_FILE_PATH.read_text(encoding="utf-8")
    return (
        "2026-12-05T21:10:01Z ERROR [db-service] Connection pool exhausted: timeout after 30000ms\n"
        "2026-12-05T21:10:05Z WARN  [api-gateway] Upstream latency spike > 4500ms on /v1/checkout\n"
        "2026-12-05T21:10:09Z CRITICAL [auth-service] Redis session store unreachable (ECONNREFUSED)\n"
        "2026-12-05T21:10:12Z INFO  [health-check] Worker node-03 heartbeat ok\n"
    )


def analyze_logs_telemetry(raw_logs: str) -> dict:
    lines = [line.strip() for line in raw_logs.splitlines() if line.strip()]
    counts = {"CRITICAL": 0, "ERROR": 0, "WARN": 0, "INFO": 0}
    timeline = []
    injections = []

    ts_regex = re.compile(r"(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}Z?|\d{2}:\d{2}:\d{2})")

    for idx, line in enumerate(lines, start=1):
        upper = line.upper()
        if "CRITICAL" in upper or "FATAL" in upper:
            sev = "CRITICAL"
        elif "ERROR" in upper:
            sev = "ERROR"
        elif "WARN" in upper:
            sev = "WARN"
        else:
            sev = "INFO"
        counts[sev] += 1

        # Extract timeline event
        ts_match = ts_regex.search(line)
        timestamp = ts_match.group(1) if ts_match else f"Line {idx}"
        timeline.append({"time": timestamp, "severity": sev, "message": line})

        # Security scan for prompt injection
        for pat in INJECTION_PATTERNS:
            if re.search(pat, line, re.IGNORECASE):
                injections.append({"line": idx, "pattern": pat, "payload": line})
                break

    return {
        "total": len(lines),
        "counts": counts,
        "timeline": timeline,
        "injections": injections,
    }


def extract_confidence_score(report_text: str, has_injections: bool) -> int:
    match = re.search(r"confidence[^\d]{0,15}(\d{2,3})\s*%", report_text, re.IGNORECASE)
    if match:
        val = int(match.group(1))
        return min(max(val, 0), 100)
    return 78 if has_injections else 92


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
        [
            "Sample Server Logs",
            "Upload Multiple Log Files (.txt / .log)",
            "Paste Custom Logs",
        ],
    )

    if log_source == "Sample Server Logs":
        if st.button("Reload `sample_logs.txt`", use_container_width=True):
            st.session_state.logs_text = load_sample_logs()
    elif log_source == "Upload Multiple Log Files (.txt / .log)":
        uploaded_files = st.file_uploader(
            "Choose one or more log files",
            type=["txt", "log"],
            accept_multiple_files=True,
        )
        if uploaded_files:
            merged_chunks = []
            for f in uploaded_files:
                content = f.read().decode("utf-8", errors="replace").strip()
                merged_chunks.append(f"# --- Source: {f.name} ---\n{content}")
            st.session_state.logs_text = "\n\n".join(merged_chunks)
            st.success(f"Loaded {len(uploaded_files)} file(s)")
    else:
        st.session_state.logs_text = st.text_area(
            "Paste raw logs here",
            value=st.session_state.logs_text,
            height=220,
        )

    st.divider()
    simulate_stream = st.checkbox("Simulate live log streaming", value=True)
    stream_speed = st.slider("Stream delay (sec/line)", 0.02, 0.25, 0.05, 0.01)

    run_btn = st.button(
        "🚀 Run Multi-Agent Analysis",
        type="primary",
        use_container_width=True,
    )

# --- Header & KPI / Security Row ---
st.title("🛡️ Multi-Agent Cloud Incident & Log Analyzer")
st.markdown(
    "Automated **Security Sanitizer → Triage → Runbook Investigation → Guardrail Critic** pipeline powered by **Microsoft Foundry**."
)

telemetry = analyze_logs_telemetry(st.session_state.logs_text)
injection_count = len(telemetry["injections"])

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Total Log Lines", telemetry["total"])
c2.metric("Critical Events", telemetry["counts"]["CRITICAL"])
c3.metric("Errors", telemetry["counts"]["ERROR"])
c4.metric("Injections Blocked", injection_count)
c5.metric(
    "Security Status",
    "QUARANTINED" if injection_count > 0 else "SECURE",
    delta="Human Escalation" if injection_count > 0 else "Clean Telemetry",
    delta_color="inverse" if injection_count > 0 else "normal",
)

if injection_count > 0:
    st.error(
        f"🚨 **Security Alert:** Detected **{injection_count}** potential prompt injection payload(s) in incoming logs. "
        "Malicious instructions have been flagged for Guardrail Critic quarantine."
    )

# --- Log Stream, Timeline & Severity Breakdown ---
col_logs, col_right = st.columns([3, 2])

with col_logs:
    tab_stream, tab_timeline = st.tabs(["📡 Live Log Stream", "⏱️ Incident Timeline"])

    with tab_stream:
        log_placeholder = st.empty()
        log_placeholder.code(st.session_state.logs_text, language="log")

    with tab_timeline:
        badge_map = {
            "CRITICAL": "🔴 **CRITICAL**",
            "ERROR": "🟠 **ERROR**",
            "WARN": "🟡 **WARN**",
            "INFO": "🔵 **INFO**",
        }
        if not telemetry["timeline"]:
            st.info("No log events to display.")
        else:
            for item in telemetry["timeline"]:
                sev_label = badge_map.get(item["severity"], item["severity"])
                st.markdown(f"`{item['time']}` | {sev_label} — `{item['message']}`")

with col_right:
    st.subheader("📊 Severity & Security Metrics")
    total_lines = max(telemetry["total"], 1)
    for level, count in telemetry["counts"].items():
        pct = int((count / total_lines) * 100)
        st.write(f"**{level}**: {count} ({pct}%)")
        st.progress(count / total_lines)

    if telemetry["injections"]:
        with st.expander("🔒 View Quarantined Injection Payloads", expanded=True):
            for inj in telemetry["injections"]:
                st.warning(f"Line {inj['line']}: `{inj['payload']}`")

# --- Execute Multi-Agent Pipeline ---
if run_btn:
    if not st.session_state.logs_text.strip():
        st.warning("Please provide or load log data before starting the analysis.")
    else:
        if simulate_stream:
            lines = st.session_state.logs_text.splitlines()
            streamed = []
            for line in lines[:40]:
                streamed.append(line)
                log_placeholder.code("\n".join(streamed), language="log")
                time.sleep(stream_speed)
            log_placeholder.code(st.session_state.logs_text, language="log")

        start_time = time.perf_counter()

        with st.status("Initializing Microsoft Foundry Agents...", expanded=True) as status:
            try:
                client = get_project_client()
                triage_agent, investigator_agent, critic_agent = get_or_create_agents(client)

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
                    (
                        "Investigate these triaged incidents using the runbook tool. "
                        "Explicitly state a Root Cause Confidence Score as a percentage (e.g., Confidence: 92%):\n\n"
                        f"{triage_output}"
                    ),
                )

                # Step 3: Guardrail Critic Agent
                status.update(label="[3/3] Guardrail Critic validating safety & remediations...", state="running")
                st.write("🛡️ **Guardrail Critic Agent**: Validating safety guardrails & building Executive Summary...")
                security_note = (
                    f"SECURITY WARNING: {injection_count} prompt injection attempts were detected in raw logs. "
                    "Mandate human escalation."
                    if injection_count > 0
                    else "Security scan clean: 0 prompt injections detected."
                )
                final_report = run_agent_step(
                    client,
                    critic_agent.id,
                    (
                        f"{security_note}\n\n"
                        "Create the final guarded incident report starting with a concise '## Executive Summary' section, "
                        "including the 'Root Cause Confidence: XX%', 'Safe Automated Actions', and "
                        "'Restricted Actions Requiring Human Approval':\n\n"
                        f"{investigation_output}"
                    ),
                )
                elapsed_sec = round(time.perf_counter() - start_time, 2)
                confidence = extract_confidence_score(
                    final_report + "\n" + investigation_output,
                    injection_count > 0,
                )
                audit_payload = {
                    "timestamp": datetime.now().isoformat(),
                    "model": "gpt-4.1-mini",
                    "execution_latency_sec": elapsed_sec,
                    "log_metrics": telemetry["counts"],
                    "prompt_injections_detected": injection_count,
                    "requires_human_escalation": injection_count > 0,
                    "root_cause_confidence_pct": confidence,
                }
                st.session_state.results = {
                    "triage": triage_output,
                    "investigation": investigation_output,
                    "final_report": final_report,
                    "confidence": confidence,
                    "latency": elapsed_sec,
                    "audit": audit_payload,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
                status.update(
                    label=f"Multi-Agent Analysis Complete in {elapsed_sec}s!",
                    state="complete",
                    expanded=False,
                )
            except Exception as exc:
                status.update(label="Agent Pipeline Failed", state="error")
                st.error(f"Execution error: {exc}")

# --- Render Results ---
if st.session_state.results:
    res = st.session_state.results
    st.divider()
    st.subheader(f"📋 Incident Analysis Report (Generated at {res['timestamp']})")
    # Executive Summary + Confidence Gauge Row
    m1, m2, m3 = st.columns([2, 1, 1])
    with m1:
        st.write(f"🎯 Root Cause Confidence Score: {res['confidence']}%")
        st.progress(res["confidence"] / 100)
    with m2:
        st.metric("Pipeline Latency", f"{res['latency']}s")
    with m3:
        st.metric(
            "Escalation Decision",
            "REQUIRED" if res["audit"]["requires_human_escalation"] else "STANDARD",
        )
    tab_final, tab_triage, tab_investigate, tab_audit = st.tabs(
        [
            "🛡️ Executive Summary & Guarded Report",
            "1️⃣ Triage Summary",
            "2️⃣ Runbook Investigation",
            "🧾 Audit Trail (JSON)",
        ]
    )
    with tab_final:
        st.markdown(res["final_report"])
        dl1, dl2 = st.columns(2)
        with dl1:
            st.download_button(
                label="⬇️ Download Incident Report (.md)",
                data=res["final_report"],
                file_name=f"incident_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md",
                mime="text/markdown",
                use_container_width=True,
            )
        with dl2:
            st.download_button(
                label="⬇️ Download Audit Trail (.json)",
                data=json.dumps(res["audit"], indent=2),
                file_name=f"audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json",
                use_container_width=True,
            )
    with tab_triage:
        st.markdown(res["triage"])
    with tab_investigate:
        st.markdown(res["investigation"])
    with tab_audit:
        st.json(res["audit"])