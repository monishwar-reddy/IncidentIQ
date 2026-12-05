# API Gateway Runbook

## Upstream 504 Gateway Timeout Triage

When `api-gateway` emits `504 Gateway Timeout` or `upstream request timeout` errors:

1. Correlate the `corr_id` / `request_id` downstream to identify which upstream service (`auth-service`, `orders-service`, or `payments-service`) failed to respond within the gateway timeout budget.
2. Check upstream service latency and error logs before modifying gateway timeout thresholds; increasing gateway timeouts during downstream saturation can amplify thread exhaustion.
3. Verify whether the gateway circuit breaker has tripped for the affected upstream route.

Verification:
- Confirm P95 gateway latency returns within SLO (< 300ms) and HTTP 5xx rate returns to baseline.
