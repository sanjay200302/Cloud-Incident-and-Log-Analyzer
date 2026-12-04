# 🛡️ Multi-Agent Cloud Incident & Log Analyzer (Microsoft Foundry)

An autonomous **multi-agent Site Reliability Engineering (SRE) platform** built using **Microsoft Foundry (Azure AI Agents SDK)** and **Python**. The system ingests raw infrastructure logs, detects critical failures, retrieves validated operational runbooks through custom function tools, and applies safety guardrails before generating mitigation recommendations.

Unlike traditional single-agent systems, this solution separates responsibilities across specialized AI agents for **incident triage**, **root-cause investigation**, and **safety validation**, creating a more reliable, explainable, and production-oriented workflow.

---

## ✨ Features

### 🔍 Automated Log Triage
- Parses raw application and infrastructure logs.
- Filters noisy log entries.
- Detects high-severity incidents.
- Groups related failures to identify root causes.

### 📚 Runbook-Grounded Investigation
- Retrieves verified operational runbooks using function tools.
- Maps error codes to documented remediation procedures.
- Prevents unsupported recommendations.
- Provides evidence-backed incident analysis.

### 🛡️ Safety & Human Approval Controls
- Identifies potentially risky remediation actions.
- Requires human approval for destructive operations.
- Escalates undocumented incidents automatically.
- Prevents AI-generated speculative fixes.

### 🤖 Multi-Agent Orchestration
- Dedicated agents for specialized tasks.
- Improved reliability and maintainability.
- Clear separation of responsibilities.
- Easier debugging and operational oversight.

### 🧹 Resource Lifecycle Management
- Dynamically provisions AI agent instances.
- Cleans up resources after execution.
- Prevents unnecessary Azure resource sprawl.

---

# 🏗️ Architecture Diagram

```mermaid
flowchart TD

    A[Raw Server Logs]

    A --> B[Agent 1<br/>Log Triage & Anomaly Parser]

    B --> C[fetch_critical_logs()<br/>Function Tool]

    C --> D[Structured Incident Summary]

    D --> E[Agent 2<br/>Runbook & Root Cause Investigator]

    E --> F[search_runbooks(error_code)<br/>Function Tool]

    F --> G[Verified Runbook Context]

    G --> H[Agent 3<br/>Safety & Guardrail Critic]

    H --> I{Known Runbook?}

    I -->|Yes| J[Safe Operational Actions]

    I -->|No| K[UNKNOWN_REQUIRES_ESCALATION]

    J --> L{High Risk Action?}

    L -->|Yes| M[Human Approval Required]

    L -->|No| N[Approved Recommendation]

    M --> O[Final Incident Report]
    N --> O

    K --> O

    O --> P[Markdown Incident Report]
```

---

# 🏗️ System Workflow

```text
1. Raw logs are ingested into the system.

2. Log Triage Agent:
   - Parses logs
   - Detects anomalies
   - Identifies critical incidents

3. Root-Cause Investigation Agent:
   - Extracts error codes
   - Searches operational runbooks
   - Correlates failures with procedures

4. Safety Critic Agent:
   - Reviews proposed actions
   - Applies production guardrails
   - Determines whether escalation is required

5. Incident Report:
   - Generates final report
   - Provides grounded recommendations
   - Documents required human approvals
```

---

# 🛠️ Technology Stack

| Category | Technology |
|-----------|------------|
| AI Framework | Microsoft Foundry |
| Agent SDK | Azure AI Agents SDK |
| Language | Python |
| Model | GPT-4.1-mini |
| Tool Calling | FunctionTool |
| Tool Management | ToolSet |
| Knowledge Base | Markdown Runbooks |
| Architecture | Multi-Agent Systems |
| Safety Layer | Human-in-the-Loop Guardrails |

---

# 📂 Project Structure

```text
multi-agent-cloud-incident-analyzer/
│
├── src/
│   │
│   ├── orchestrator.py
│   │
│   ├── agents/
│   │   ├── triage_agent.py
│   │   ├── investigation_agent.py
│   │   └── safety_agent.py
│   │
│   ├── tools/
│   │   ├── fetch_critical_logs.py
│   │   └── search_runbooks.py
│   │
│   ├── runbooks/
│   │   ├── db_connection.md
│   │   ├── service_restart.md
│   │   └── network_timeout.md
│   │
│   └── logs/
│       └── sample_logs.txt
│
├── requirements.txt
├── .env
├── README.md
└── LICENSE
```

---

# 🚀 Quick Start

## 1. Clone the Repository

```powershell
git clone https://github.com/your-username/multi-agent-cloud-incident-analyzer.git

cd multi-agent-cloud-incident-analyzer
```

---

## 2. Create Virtual Environment

```powershell
python -m venv .venv
```

---

## 3. Activate Environment

### Windows PowerShell

```powershell
.\.venv\Scripts\Activate.ps1
```

### Linux / macOS

```bash
source .venv/bin/activate
```

---

## 4. Install Dependencies

```powershell
pip install -r requirements.txt
```

---

# ⚙️ Environment Configuration

Create a `.env` file:

```env
PROJECT_ENDPOINT="https://<your-resource>/<your-project>"
MODEL_DEPLOYMENT_NAME="gpt-4.1-mini"
```

Example:

```env
PROJECT_ENDPOINT="https://company-ai-resource.services.ai.azure.com/api/projects/sre-project"
MODEL_DEPLOYMENT_NAME="gpt-4.1-mini"
```

---

# ▶️ Running the Application

Execute the orchestrator:

```powershell
python -m src.orchestrator
```

The pipeline will:

1. Load infrastructure logs.
2. Extract critical incidents.
3. Search runbooks for matching procedures.
4. Validate remediation safety.
5. Generate a structured incident report.

---

# 📋 Example Incident

### Input Log

```text
2025-11-10 10:22:14 ERROR DB_CONN_POOL_EXHAUSTED
2025-11-10 10:22:15 ERROR SERVICE_TIMEOUT
2025-11-10 10:22:16 WARNING RETRY_ATTEMPT
```

---

### Agent Findings

```text
Root Cause:
Database connection pool exhausted.

Runbook:
DB-POOL-001

Suggested Remediation:
- Restart connection manager.
- Increase pool threshold.
- Monitor active connections.

Risk Level:
Low

Escalation:
Not Required
```

---

# 🛡️ Safety Guardrails

The Safety Critic Agent applies the following governance rules:

### Approved Actions
✅ Restarting application services

✅ Scaling infrastructure resources

✅ Clearing temporary cache

✅ Monitoring performance metrics

---

### Restricted Actions

⚠️ Dropping databases

⚠️ Modifying production configurations

⚠️ Deleting cloud resources

⚠️ Executing destructive shell commands

---

### Unknown Incident Handling

If no verified runbook exists:

```text
ERROR CODE:
ERR_MODEL_OOM

RESULT:
UNKNOWN_REQUIRES_ESCALATION
```

The system refuses to invent remediation steps and instead requires human intervention.

---

# 🔥 Engineering Highlights

## Multi-Agent Architecture

Instead of using a single prompt, the system separates concerns across three cooperating agents:

- Log Analysis Agent
- Root-Cause Investigation Agent
- Safety Validation Agent

This improves:

- Reliability
- Traceability
- Explainability
- Maintainability

---

## Grounded Function Calling

The solution integrates custom Python tools:

```python
fetch_critical_logs()
search_runbooks(error_code)
```

These tools provide real organizational knowledge rather than relying solely on model reasoning.

---

## Hallucination Prevention

The system avoids generating unsupported recommendations by requiring documented runbooks before remediation guidance can be produced.

---

## Human-in-the-Loop Design

Sensitive actions are isolated behind mandatory approval checkpoints, ensuring operational safety in production environments.

---

## Resource Hygiene

Every execution:

1. Creates temporary agent instances.
2. Executes the workflow.
3. Deletes resources automatically.

This helps reduce cloud overhead and maintain a clean Foundry workspace.

---

# 🎯 Learning Outcomes

This project demonstrates practical experience with:

- Microsoft Foundry
- Azure AI Agents SDK
- Multi-Agent AI Systems
- Function Calling
- Tool-Augmented Reasoning
- Incident Management Automation
- SRE Workflows
- AI Safety Guardrails
- Human-in-the-Loop Systems
- Production AI Architecture

---

# 🚀 Future Improvements

- Azure Monitor Integration
- Streaming Log Processing
- Vector-Based Runbook Search
- Azure OpenAI On Your Data
- Incident Ticket Automation
- ServiceNow Integration
- Microsoft Teams Alerts
- Root Cause Confidence Scores
- Historical Incident Correlation
- Web Dashboard & Analytics

---

# 📸 Sample Flow

```text
Raw Logs
    │
    ▼
Log Triage Agent
    │
    ▼
Incident Summary
    │
    ▼
Runbook Investigator
    │
    ▼
Verified Remediation
    │
    ▼
Safety Critic
    │
    ▼
Human Approval (If Needed)
    │
    ▼
Incident Report
```

---

# 📄 License

This project is developed for educational, research, and portfolio purposes to demonstrate production-grade multi-agent AI workflows built with Microsoft Foundry and Azure AI Agents SDK.

---

---

# 👨‍💻 Contributor

| Name | Role |
|--------|--------|
| **Sanjay** | Project Creator, AI Engineer, System Designer |

---

## 🌟 Acknowledgements

Built using:

- Microsoft Foundry
- Azure AI Agents SDK
- Python
- GPT-4.1-mini

---

⭐ If you found this project useful, consider starring the repository!


