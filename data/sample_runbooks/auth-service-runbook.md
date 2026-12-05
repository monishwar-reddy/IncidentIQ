# Authentication Service Runbook

## Database Dependency Failures

When `auth-service` logs `ConnectionError`, `CannotAcquireConnectionException`, or `Unable to validate session against user store`:

1. Check whether `db-service` / primary PostgreSQL is experiencing connection pool saturation or network reachability issues before restarting `auth-service` pods.
2. Verify `auth-service` healthcheck endpoint (`/health/ready`) and check if JWKS public key caching is still serving stateless JWT reads.
3. Inspect connection pool utilization metrics for `auth-db-pool`.

Verification:
- Confirm `auth-service` error rate drops below 0.1% over a 2-minute window.
- Confirm `/health/ready` returns HTTP 200 across all replicas.

## Token Signing Key Rotation Issues

If `auth-service` logs `InvalidSignatureException` across all tenants simultaneously, verify the active `JWKS_KEY_ID` in the secret store matches the signing key version.
