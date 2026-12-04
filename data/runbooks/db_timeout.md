# Runbook: ERR_DB_TIMEOUT (Database Connection Timeout)
- **Affected Services:** `db-proxy`, `payment-api`
- **Root Cause:** Connection pool exhaustion or high read lock contention on `cluster-prod-02`.
- **Safe Mitigation Steps:**
  1. Check active connection count via read-only monitoring dashboard.
  2. Scale `db-proxy` read replicas from 2 to 4 instances.
  3. Flush idle connections older than 300s.
- **Restricted Actions (Requires Human Approval):** Restarting the primary database cluster or dropping active locks.
