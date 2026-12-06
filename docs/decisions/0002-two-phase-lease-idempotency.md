# ADR 0002: Two-Phase Lease-Then-Commit Idempotency

- **Status:** Accepted
- **Date:** 2026-12-05 (retroactively documented 2026-12-07)

## Context

Single-phase idempotency guards that immediately write a 24-hour TTL lock before executing user logic silently drop webhook events for 24 hours if the server crashes (`SIGKILL` / OOM / deploy restart) mid-handler.

## Decision

Implement two-phase lease-then-commit in `src/idempotency/index.ts`:
1. Acquire a short processing lease (`leaseSeconds`, default 30s) before executing the handler.
2. On success, call `commit(key, ttlSeconds)` (default 86,400s / 24h).
3. On thrown error, call `release(key)` so provider retries execute immediately.
4. On hard process crash, the short lease expires automatically so the next retry recovers the event.

## Consequences

- **Positive:** Prevents both concurrent double-processing and 24-hour silent event loss on crash.
- **Trade-offs:** Custom `IdempotencyStore` implementations must support `acquire`, `commit`, and `release` (though `commit` can be optional/fallback-compatible).
