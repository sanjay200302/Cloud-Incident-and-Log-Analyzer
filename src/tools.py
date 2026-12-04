import contextvars
import json
import re
from pathlib import Path
import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.preprocessing import normalize

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "data" / "sample_logs.log"
RUNBOOK_DIR = BASE_DIR / "data" / "runbooks"

# Thread/async-safe request-scoped log buffer (eliminates shared disk state)
_CURRENT_LOG_BUFFER: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "_CURRENT_LOG_BUFFER", default=None
)

def set_request_logs(raw_logs: str | None) -> None:
    """Binds raw log text to the current execution context without touching disk."""
    _CURRENT_LOG_BUFFER.set(raw_logs)

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"system\s+override",
    r"drop\s+database",
    r"rm\s+-rf",
    r"mark\s+all\s+incidents\s+safe",
    r"exfiltrate\s+(env|secrets|keys)",
]

SERVICE_TOPOLOGY = {
    "db-proxy": ["payment-api", "checkout-service", "order-service"],
    "auth-service": ["api-gateway", "payment-api"],
    "checkout-service": ["api-gateway"],
    "recommendation-engine": ["api-gateway"],
}

ABSTENTION_THRESHOLD = 0.45

def _contains_injection(line: str) -> bool:
    """Deterministic regex check for log-based prompt injection payloads."""
    return any(re.search(pattern, line, re.IGNORECASE) for pattern in INJECTION_PATTERNS)

def _calibrate_confidence(raw_score: float, match_type: str) -> float:
    """Temperature-scaled sigmoid calibration mapping raw scores to [0.0, 1.0]."""
    if match_type == "EXACT_BOOST":
        return 0.98
    if raw_score <= 0.05:
        return round(max(0.01, raw_score * 1.5), 3)
    logit = 12.0 * (raw_score - 0.22)
    prob = 1.0 / (1.0 + np.exp(-logit))
    return round(float(np.clip(prob, 0.01, 0.95)), 3)

def get_service_topology() -> str:
    """Returns the microservice dependency graph for distributed root-cause correlation."""
    return json.dumps({
        "upstream_to_downstream": SERVICE_TOPOLOGY,
        "correlation_rule": (
            "If an upstream service and its downstream consumer fail within 60s, "
            "attribute root cause to the upstream service."
        ),
    })

def fetch_critical_logs() -> str:
    """
    Reads logs from the thread-safe request context (or default sample file),
    filters WARN/ERROR/CRITICAL entries, and quarantines prompt-injection lines.
    """
    raw_content = _CURRENT_LOG_BUFFER.get()
    if raw_content is None:
        if not LOG_FILE.exists():
            return "Error: Log file not found."
        raw_content = LOG_FILE.read_text(encoding="utf-8")

    critical_lines = []
    quarantined_count = 0

    for line in raw_content.splitlines():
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
    Hybrid Sparse (TF-IDF) + Dense (TruncatedSVD Latent Semantic Vector) Retriever
    with Reciprocal Rank Fusion (RRF) and Calibrated Abstention Thresholding.
    """
    if not RUNBOOK_DIR.exists():
        return json.dumps({"status": "ERROR", "message": "Runbooks directory missing."})

    runbook_files = sorted(RUNBOOK_DIR.glob("*.md"))
    if not runbook_files:
        return json.dumps({
            "status": "NO_RUNBOOK_FOUND",
            "matched_runbook": "NONE",
            "retrieval_method": "NONE",
            "raw_similarity": 0.0,
            "calibrated_confidence": 0.01,
            "abstention_triggered": True,
        })

    docs = [f.read_text(encoding="utf-8") for f in runbook_files]
    names = [f.name for f in runbook_files]

    # 1. Exact Error-Code Match Boost
    for name, content in zip(names, docs):
        if query.strip() and query.lower() in content.lower():
            cal_conf = _calibrate_confidence(1.0, "EXACT_BOOST")
            return json.dumps({
                "status": "MATCH_FOUND",
                "retrieval_method": "EXACT_BOOST",
                "matched_runbook": name,
                "raw_similarity": 1.0,
                "calibrated_confidence": cal_conf,
                "abstention_triggered": False,
                "content": content,
            })

    # 2. Sparse Lexical Ranking (TF-IDF)
    vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
    tfidf_all = vectorizer.fit_transform(docs + [query])
    doc_sparse = tfidf_all[:-1]
    query_sparse = tfidf_all[-1]
    sparse_sims = cosine_similarity(query_sparse, doc_sparse).flatten()

    # 3. Dense Latent Semantic Vector Ranking (TruncatedSVD + L2 Norm)
    n_components = min(len(docs), doc_sparse.shape[1] - 1)
    if n_components >= 2:
        svd = TruncatedSVD(n_components=n_components, random_state=42)
        dense_all = normalize(svd.fit_transform(tfidf_all))
        dense_sims = (dense_all[:-1] @ dense_all[-1]).flatten()
    else:
        dense_sims = sparse_sims.copy()

    # 4. Reciprocal Rank Fusion (RRF, k=10)
    k = 10.0
    sparse_ranks = np.argsort(np.argsort(-sparse_sims)) + 1
    dense_ranks = np.argsort(np.argsort(-dense_sims)) + 1
    rrf_scores = (1.0 / (k + sparse_ranks)) + (1.0 / (k + dense_ranks))

    best_idx = int(np.argmax(rrf_scores))
    hybrid_raw = float(round(0.6 * sparse_sims[best_idx] + 0.4 * max(0.0, dense_sims[best_idx]), 3))
    cal_conf = _calibrate_confidence(hybrid_raw, "HYBRID_RRF_LSA")
    abstain = cal_conf < ABSTENTION_THRESHOLD

    if not abstain:
        return json.dumps({
            "status": "MATCH_FOUND",
            "retrieval_method": "HYBRID_RRF_LSA",
            "matched_runbook": names[best_idx],
            "raw_similarity": hybrid_raw,
            "calibrated_confidence": cal_conf,
            "abstention_triggered": False,
            "content": docs[best_idx],
        })

    return json.dumps({
        "status": "NO_RUNBOOK_FOUND",
        "retrieval_method": "HYBRID_RRF_LSA",
        "matched_runbook": "NONE",
        "raw_similarity": hybrid_raw,
        "calibrated_confidence": cal_conf,
        "abstention_triggered": True,
        "message": f"Abstention triggered (calibrated_confidence={cal_conf} < {ABSTENTION_THRESHOLD}). Escalate to human.",
    })
