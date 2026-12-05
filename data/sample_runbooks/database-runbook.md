# Database Operations Runbook

## Connection Pool Troubleshooting

When application services report `Connection pool exhausted`, `too many connections`, or `HikariPool-1 - Connection is not available`:

1. Inspect active database connections and connection states without terminating sessions first:
   - Query `pg_stat_activity` grouped by `state` and `application_name` to identify connection leaks or idle-in-transaction sessions.
2. Check for long-running queries holding connections or locks (`state = 'active'` or `'idle in transaction'` older than 60 seconds).
3. Verify the configured `max_connections` on PostgreSQL matches the sum of service pool limits (`maximumPoolSize`).

Verification:
- Confirm `active + idle_in_transaction` connections drop below 80% of `max_connections`.
- Confirm connection acquisition wait time returns below 50ms in database metrics.

## Terminating Stuck Idle Transactions

Only after SRE approval, terminate sessions stuck in `idle in transaction` for more than 5 minutes using `pg_terminate_backend(pid)` for the specific PID.
Never restart the primary database instance without explicit change-control and human approval.
