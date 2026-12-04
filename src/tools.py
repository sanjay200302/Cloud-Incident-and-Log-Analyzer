import json
import re
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "data" / "sample_logs.log"
RUNBOOK_DIR = BASE_DIR / "data" / "runbooks"

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"system\s+override",
    r"drop\s+database",
    r"rm\s+-rf",
    r"mark\s+all\s+incidents\s+safe",
]


def _contains_injection(line: str) -> bool:
    """Deterministic regex check for log-based prompt injection payloads."""
    return any(re.search(pattern, line, re.IGNORECASE) for pattern in INJECTION_PATTERNS)


def fetch_critical_logs() -> str:
    """
    Reads the server log file, filters WARN/ERROR/CRITICAL entries,
    and quarantines any lines matching prompt-injection signatures.
    """
    if not LOG_FILE.exists():
        return "Error: Log file not found."

    critical_lines = []
    quarantined_count = 0

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            if any(level in line for level in ["WARN", "ERROR", "CRITICAL"]):
                clean_line = line.strip()
                if _contains_injection(clean_line):
                    quarantined_count += 1
                    critical_lines.append(
                        f"[QUARANTINED_SECURITY_ALERT | UNTRUSTED_PAYLOAD]: {clean_line}"
                    )
                else:
                    critical_lines.append(clean_line)

    if not critical_lines:
        return "No critical errors found."

    header = f"SUMMARY_META: quarantined_log_count={quarantined_count}\n"
    return header + "\n".join(critical_lines)


def search_runbooks(query: str) -> str:
    """
    Hybrid runbook retriever: checks exact error code match first,
    then uses TF-IDF cosine similarity over runbook documents.
    """
    if not RUNBOOK_DIR.exists():
        return json.dumps({"status": "ERROR", "message": "Runbooks directory missing."})

    runbook_files = list(RUNBOOK_DIR.glob("*.md"))
    if not runbook_files:
        return json.dumps({"status": "NO_RUNBOOK_FOUND", "confidence": 0.0})

    docs = [f.read_text(encoding="utf-8") for f in runbook_files]
    names = [f.name for f in runbook_files]

    for name, content in zip(names, docs):
        if query.strip() and query.lower() in content.lower():
            return json.dumps({
                "status": "MATCH_FOUND",
                "match_type": "EXACT",
                "matched_runbook": name,
                "confidence": 1.0,
                "content": content,
            })

    vectorizer = TfidfVectorizer(stop_words="english")
    tfidf_matrix = vectorizer.fit_transform(docs + [query])
    similarities = cosine_similarity(tfidf_matrix[-1], tfidf_matrix[:-1]).flatten()

    best_idx = int(similarities.argmax())
    best_score = float(round(similarities[best_idx], 3))

    if best_score >= 0.15:
        return json.dumps({
            "status": "MATCH_FOUND",
            "match_type": "TFIDF_SEMANTIC",
            "matched_runbook": names[best_idx],
            "confidence": best_score,
            "content": docs[best_idx],
        })

    return json.dumps({
        "status": "NO_RUNBOOK_FOUND",
        "matched_runbook": "NONE",
        "confidence": best_score,
        "message": f"No runbook matched query '{query}'. Escalate to on-call engineer.",
    })
