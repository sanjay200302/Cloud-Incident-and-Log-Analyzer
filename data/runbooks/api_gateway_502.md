# Runbook: ERR_UPSTREAM_502 (API Gateway Upstream Timeout)
- **Affected Services:** pi-gateway, checkout-service
- **Root Cause:** Upstream worker thread saturation causing HTTP 502/504 latency spikes (>4500ms).
- **Safe Mitigation Steps:**
  1. Enable circuit-breaker rate limiting on /v1/checkout non-critical routes.
  2. Scale checkout-service horizontal pod autoscaler target by +2 replicas.
  3. Inspect upstream p99 latency histograms in telemetry dashboard.
- **Restricted Actions (Requires Human Approval):** Rolling back production API gateway routing tables or disabling WAF rules.
