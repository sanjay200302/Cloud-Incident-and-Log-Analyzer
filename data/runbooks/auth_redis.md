# Runbook: ERR_REDIS_CONN (Redis Session Store Unreachable)
- **Affected Services:** uth-service, session-manager
- **Root Cause:** Redis primary node failover or TCP socket exhaustion (ECONNREFUSED).
- **Safe Mitigation Steps:**
  1. Verify Redis Sentinel quorum status and current primary endpoint.
  2. Flush stale client connection pools on uth-service pods.
  3. Enable graceful fallback to read-only JWT validation mode.
- **Restricted Actions (Requires Human Approval):** Manual Redis cluster failover or flushing all active user sessions (FLUSHALL).
