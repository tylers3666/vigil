# ADR 0001: Go for services, PostgreSQL for storage

**Status:** accepted · **Date:** 2026-12-16

## Context

Vigil is a portfolio and learning project. It has to run for free on a single arm64 Windows laptop, and as much of it as possible should be built in-house rather than assembled from existing SIEM products.

## Decision

**Go for the agent and services.**
- It compiles to a single static binary for Linux and Windows on amd64 and arm64, with no runtime to install on monitored hosts.
- Its standard library covers HTTP, TLS, JSON and concurrency well, so few dependencies are needed.
- It's widely used in security and infrastructure tooling (for example osquery extensions, Falco tooling, Velociraptor and many cloud security tools), so the experience carries over to real jobs.

**PostgreSQL for event storage, at least to start.**
- It's free, runs anywhere, and is something most employers use.
- `jsonb` stores the full event, and indexed columns make common filters fast.
- Daily partitions make dropping old data cheap.

## Alternatives considered

- **ClickHouse:** much faster for large-scale log analytics, but more to operate and learn on day one. We can revisit it if query speed becomes the bottleneck. The storage layer will sit behind an interface so it can be swapped.
- **OpenSearch/Elasticsearch:** strong full-text search, but heavy on memory and would make the project feel like "configure Elastic" instead of "build it."
- **Python:** faster to prototype, but distributing an agent is harder and it's slower at high volumes.

## Consequences

- Event volume will be limited to what a single PostgreSQL instance handles, which is far more than a home lab produces.
- A storage interface (`Store`) has to be defined in phase 3 to keep a ClickHouse migration possible.
