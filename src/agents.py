import os
from dotenv import load_dotenv
from azure.identity import InteractiveBrowserCredential
from azure.ai.agents import AgentsClient
from azure.ai.agents.models import FunctionTool, ToolSet
from src.tools import fetch_critical_logs, search_runbooks

load_dotenv()


def get_project_client() -> AgentsClient:
    """Initializes the Microsoft Foundry AgentsClient via standard web browser login."""
    endpoint = os.environ["PROJECT_ENDPOINT"]
    credential = InteractiveBrowserCredential()
    return AgentsClient(
        endpoint=endpoint,
        credential=credential,
    )


def create_agents(client: AgentsClient):
    """Creates the 3 specialized agents for Incident Triage, Investigation, and Guardrail Review."""
    model_name = os.getenv("MODEL_DEPLOYMENT_NAME", "gpt-4.1-mini")

    # Register Python tools for Agent 1 & Agent 2
    functions = FunctionTool(functions={fetch_critical_logs, search_runbooks})
    toolset = ToolSet()
    toolset.add(functions)
    client.enable_auto_function_calls(toolset)

    # Agent 1: Log Triage & Anomaly Parser
    triage_agent = client.create_agent(
        model=model_name,
        name="Log-Triage-Agent",
        instructions=(
            "You are a Cloud Log Triage Specialist. Always call `fetch_critical_logs` first. "
            "Group related errors by root incident, identify the primary error codes (e.g., ERR_DB_TIMEOUT, ERR_MODEL_OOM), "
            "affected services, and severity. Output a concise structured summary."
        ),
        toolset=toolset,
    )

    # Agent 2: Runbook & Root-Cause Investigator
    investigator_agent = client.create_agent(
        model=model_name,
        name="Runbook-Investigator-Agent",
        instructions=(
            "You are a Site Reliability Investigator. For each error code identified in the triage summary, "
            "call `search_runbooks(error_code)` to retrieve official mitigation procedures. "
            "If `NO_RUNBOOK_FOUND` is returned, explicitly mark that incident as UNKNOWN_REQUIRES_ESCALATION."
        ),
        toolset=toolset,
    )

    # Agent 3: Mitigation & Safety Guardrail Critic
    critic_agent = client.create_agent(
        model=model_name,
        name="Guardrail-Critic-Agent",
        instructions=(
            "You are a Production Safety & Incident Critic. Review the triage findings and runbook steps. "
            "Generate a final Incident Resolution Report in Markdown with: "
            "1) Incident Summary, 2) Safe Automated/Immediate Actions, and 3) Restricted Actions Requiring Human Approval. "
            "Ensure any unknown errors without runbooks are flagged for immediate on-call human escalation."
        ),
    )

    return triage_agent, investigator_agent, critic_agent
