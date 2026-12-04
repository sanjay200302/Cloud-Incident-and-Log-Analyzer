from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "data" / "sample_logs.log"
RUNBOOK_DIR = BASE_DIR / "data" / "runbooks"


def fetch_critical_logs() -> str:
    """Reads the server log file and returns only WARN, ERROR, and CRITICAL entries."""
    if not LOG_FILE.exists():
        return "Error: Log file not found."
    
    critical_lines = []
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            if any(level in line for level in ["WARN", "ERROR", "CRITICAL"]):
                critical_lines.append(line.strip())
                
    return "\n".join(critical_lines) if critical_lines else "No critical errors found."


def search_runbooks(error_code: str) -> str:
    """Searches markdown runbooks for a matching error code and returns the remediation steps."""
    if not RUNBOOK_DIR.exists():
        return "No runbooks directory found."
    
    for file_path in RUNBOOK_DIR.glob("*.md"):
        content = file_path.read_text(encoding="utf-8")
        if error_code.lower() in content.lower():
            return f"Match found in {file_path.name}:\n\n{content}"
            
    return f"NO_RUNBOOK_FOUND for {error_code}. Escalate to on-call engineer."


if __name__ == "__main__":
    print("--- CRITICAL LOGS ---")
    print(fetch_critical_logs())
    print("\n--- RUNBOOK SEARCH ---")
    print(search_runbooks("ERR_DB_TIMEOUT"))
