# IAOGPT concurrent task runtime

This change adds a durable, bounded execution substrate. It does not claim that
IAOGPT is already a 24/7 paid-work service.

## Implemented

- SQLite WAL queue with durable records and atomic BEGIN IMMEDIATE claims.
- Idempotency keys prevent duplicate submissions.
- Worker leases recover tasks after process loss; retries use bounded backoff.
- Explicit handler registry: payloads are data, never executable code.
- Adaptive in-process concurrency starts at 1 by default, scales up by one after
  sustained backlog, and backs down after idle periods.
- Hard concurrency cap defaults to 8 and cannot exceed 64.
- Queue states distinguish queued, running, succeeded and terminal failed tasks.

## Configuration

- IAO_WORKER_CONCURRENCY (default 1)
- IAO_WORKER_MAX_CONCURRENCY (default 8; hard ceiling 64)

A production deployment must mount IAO_STATE_DIR on durable storage and run
the worker as a supervised persistent process. Multiple worker processes may
share this SQLite database only on a local filesystem with SQLite locking
semantics; use PostgreSQL for multi-host workers. This change does not provision
hosting, credentials, paid-task adapters, or Binance Merchant API approval.

## Activation boundary

No task is accepted for paid execution unless an explicit handler exists for
its task type. No marketplace account is impersonated, no human-only task is
automated, and no payment is recorded as income until a verified payment event
and delivery evidence exist. The worker does not make Binance withdrawals or
transfers.
