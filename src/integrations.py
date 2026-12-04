import json
import os
import urllib.request
from datetime import datetime, timezone
from src.schemas import InvestigationReport, TriageReport

def build_teams_adaptive_card(triage: TriageReport, investigation: InvestigationReport) -> dict:
    """Builds a Microsoft Teams Adaptive Card v1.4 payload for critical/quarantined incidents."""
    facts = [
        {"title": "Quarantined Injections", "value": str(triage.quarantined_log_count)},
        {"title": "Total Correlated Incidents", "value": str(len(investigation.investigations))},
    ]
    for inv in investigation.investigations:
        status_badge = "🚨 QUARANTINED" if inv.security_status == "QUARANTINED_INJECTION" else (
            "⚠️ ESCALATE" if inv.requires_human_escalation else "✅ AUTO-MITIGATE"
        )
        facts.append({
            "title": f"{inv.incident_id} ({inv.upstream_root_service})",
            "value": f"{inv.error_code} | Conf: {inv.calibrated_confidence:.2f} | {status_badge}",
        })

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "text": "🛡️ Microsoft Foundry SRE Incident Alert",
                            "color": "Attention",
                        },
                        {
                            "type": "TextBlock",
                            "text": f"Generated at {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')}",
                            "isSubtle": True,
                            "spacing": "None",
                        },
                        {"type": "FactSet", "facts": facts},
                    ],
                },
            }
        ],
    }

def dispatch_teams_alert(triage: TriageReport, investigation: InvestigationReport) -> dict:
    """Dispatches the Adaptive Card to Microsoft Teams if TEAMS_WEBHOOK_URL is set, else returns dry-run preview."""
    card = build_teams_adaptive_card(triage, investigation)
    webhook_url = os.getenv("TEAMS_WEBHOOK_URL", "").strip()

    if not webhook_url:
        return {
            "delivered": False,
            "mode": "DRY_RUN_PREVIEW (Set TEAMS_WEBHOOK_URL in .env for live delivery)",
            "card_payload": card,
        }

    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(card).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return {
            "delivered": True,
            "mode": f"LIVE_WEBHOOK (HTTP {resp.status})",
            "card_payload": card,
        }
