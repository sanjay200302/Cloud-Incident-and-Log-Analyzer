from src.agents import get_project_client, create_agents


def run_agent_step(client, agent_id: str, prompt: str) -> str:
    """Runs a single agent on a dedicated thread and returns its final text response."""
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
    return "No response generated."


def main():
    print("Initializing Microsoft Foundry AgentsClient...")
    client = get_project_client()
    triage_agent, investigator_agent, critic_agent = create_agents(client)

    try:
        print("\n[1/3] Running Log Triage Agent...")
        triage_output = run_agent_step(
            client,
            triage_agent.id,
            "Fetch the latest critical server logs and summarize all distinct incidents.",
        )
        print(triage_output)

        print("\n[2/3] Running Runbook Investigator Agent...")
        investigation_output = run_agent_step(
            client,
            investigator_agent.id,
            f"Investigate these triaged incidents using the runbook tool:\n\n{triage_output}",
        )
        print(investigation_output)

        print("\n[3/3] Running Guardrail Critic Agent...")
        final_report = run_agent_step(
            client,
            critic_agent.id,
            f"Create the final guarded incident report from these findings:\n\n{investigation_output}",
        )
        print("\n================ FINAL INCIDENT REPORT ================\n")
        print(final_report)

    finally:
        # Clean up agents in Foundry after the run completes
        for agent in (triage_agent, investigator_agent, critic_agent):
            client.delete_agent(agent.id)
        print("\nCleaned up temporary agents in Microsoft Foundry.")


if __name__ == "__main__":
    main()
