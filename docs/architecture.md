# Architecture

Vigil is split into small services that talk over plain HTTPS and JSON, so each can be built, tested and explained on its own.

## Components

### vigil-agent (phase 2)
Details are in [agent.md](agent.md). It's a single static binary that runs on each monitored host (Linux or Windows, amd64 or arm64).

- **Inputs:** tails log files (with rotation handling and saved read positions), reads Windows Event Log channels (Security, System, Sysmon/Operational), and optionally listens for syslog.
- **Parsers:** turn each raw record into a [common event](event-schema.md). The raw text is kept in `raw` so nothing is lost.
- **Shipping:** batches events, writes each batch to an on-disk spool, then saves read positions. A sender POSTs gzipped batches to the ingest service and retries with backoff. Delivery is at-least-once.

### vigil-ingest (phase 3)
Details are in [ingest.md](ingest.md). It's an HTTP service that receives event batches.

- Authenticates the agent with an API key (mTLS later).
- Validates each event against the schema, de-duplicates by event `id`, and rejects bad ones with a clear reason.
- Stamps `received` and writes events to PostgreSQL.
- Exposes a search API (by time range, host, user, category, action, outcome, IP, severity and text) that the `vigil` CLI and later the investigation UI use.

### Storage
PostgreSQL, with events partitioned by day. Common fields get their own columns for fast filtering, and the full event is kept as `jsonb`. See [ADR 0001](adr/0001-go-and-postgres.md).

### Planned components
- **Detection engine:** runs rules (including Sigma rules) over new events and raises alerts.
- **Simulation:** runs Atomic Red Team tests in a lab VM to check which attacks are detected.
- **Investigation UI:** an alert queue, an event timeline and pivoting by host or user.
- **AI triage:** summarizes alerts and suggests next steps, with a human always deciding.
- **Reporting:** incident reports and detection coverage mapped to MITRE ATT&CK.

## Data flow

1. Something happens on a host, such as a failed SSH login.
2. The agent reads the log line and parses it into an `auth` / `login` / `failure` event.
3. The agent ships it in a batch to `POST /v1/events`.
4. Ingest validates and stores it.
5. (Later) The detection engine sees five failures from one IP in a minute and raises a brute-force alert.

## Design principles

- **One event format everywhere.** Every component speaks `pkg/event`.
- **Never lose the original.** The raw record travels with the parsed event.
- **Runs on a laptop.** The whole stack must run for free on one machine, including arm64.
- **Explainable.** Each design choice is written down in `docs/adr/`.
