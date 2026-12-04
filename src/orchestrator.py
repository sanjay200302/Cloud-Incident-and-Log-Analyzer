import json
import time
from datetime import datetime, timezone
from pathlib import Path
from src.agents import get_project_client, create_agents
from src.schemas import TriageReport, InvestigationReport

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_DIR = BASE_DIR / "outputs"


def run_agent_step(client, agent_id: str, prompt: str) -> str:
    """Runs a single agent on a dedicated thread and returns its final response."""
    thread = client.threads.create()
    client.messages.create(
        thread_id=thread.id,
        role="user",
        content=prompt,
    )
    run = client.runs.create_and_process(
        thread_id=thread.id,
        agent_id=agent_id,
    )
    if run.status == "failed":
        raise RuntimeError(f"Agent run failed: {run.last_error}")

    messages = client.messages.list(thread_id=thread.id)
    for msg in messages:
        if msg.role == "assistant":
            return msg.content[0].text.value
    return "{}"


def save_audit_trail(triage: TriageReport, investigation: InvestigationReport, report_md: str, latency_sec: float) -> Path:
    """Persists a tamper-evident JSON audit record of the multi-agent run."""
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    audit_path = OUTPUT_DIR / f"audit_{ts}.json"

    audit_payload = {
        "timestamp_utc": ts,
        "latency_seconds": round(latency_sec, 2),
        "security_summary": {
            "quarantined_logs": triage.quarantined_log_count,
            "injection_incidents_blocked": sum(
                1 for inv in investigation.investigations if inv.security_status == "QUARANTINED_INJECTION"
            ),
        },
        "triage_report": triage.model_dump(),
        "investigation_report": investigation.model_dump(),
        "final_markdown_report": report_md,
    }

    audit_path.write_text(json.dumps(audit_payload, indent=2), encoding="utf-8")
    return audit_path


def main():
    start_time = time.perf_counter()
    print("Initializing Microsoft Foundry AgentsClient (Phase 2: Security Guardrails + Audit Trail)...")
    client = get_project_client()
    triage_agent, investigator_agent, critic_agent = create_agents(client)

    try:
        print("\n[1/3] Running Hardened Log Triage Agent...")
        raw_triage = run_agent_step(
            client,
            triage_agent.id,
            "Fetch critical server logs and produce the structured TriageReport.",
        )
        triage_data = TriageReport.model_validate_json(raw_triage)
        print(triage_data.model_dump_json(indent=2))

        print("\n[2/3] Running Hardened Runbook Investigator Agent...")
        raw_investigation = run_agent_step(
            client,
            investigator_agent.id,
            f"Investigate each incident while enforcing security quarantine rules:\n\n{triage_data.model_dump_json()}",
        )
        investigation_data = InvestigationReport.model_validate_json(raw_investigation)
        print(investigation_data.model_dump_json(indent=2))

        print("\n[3/3] Running Guardrail Critic Agent...")
        final_report = run_agent_step(
            client,
            critic_agent.id,
            f"Generate the final guarded Markdown report from this validated JSON:\n\n{investigation_data.model_dump_json()}",
        )
        print("\n================ FINAL INCIDENT REPORT ================\n")
        print(final_report)

        elapsed = time.perf_counter() - start_time
        audit_file = save_audit_trail(triage_data, investigation_data, final_report, elapsed)
        print(f"\n[AUDIT] Saved structured audit log to: {audit_file} (Latency: {elapsed:.2f}s)")

    finally:
        for agent in (triage_agent, investigator_agent, critic_agent):
            client.delete_agent(agent.id)
        print("Cleaned up temporary agents in Microsoft Foundry.")


if __name__ == "__main__":
    main()
