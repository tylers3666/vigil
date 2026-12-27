# Vigil

[![CI](https://github.com/tylers3666/vigil/actions/workflows/ci.yml/badge.svg)](https://github.com/tylers3666/vigil/actions/workflows/ci.yml)
[![Demo](https://github.com/tylers3666/vigil/actions/workflows/demo.yml/badge.svg)](https://github.com/tylers3666/vigil/actions/workflows/demo.yml)

Vigil is a security operations platform I'm building from scratch in Go. It covers the whole path a SOC analyst works through: collect logs, detect suspicious activity, simulate attacks to test detections, investigate alerts, and report on them.

The point is to understand how these systems work by building each part myself rather than wiring together off-the-shelf tools.

> **Status (v0.1):** log collection works end to end. A cross-platform agent reads Linux auth logs and the Windows Event Log (Security, System and Sysmon), and ships events reliably to an ingest service. The ingest service stores them in PostgreSQL, and the `vigil` CLI searches them. The detection engine is next.

## See it in 2 minutes

You need Docker, plus Go to run the CLI (or grab a `vigil` binary from [Releases](https://github.com/tylers3666/vigil/releases)). One command starts PostgreSQL, the ingest service, a real agent, and a fake server whose `auth.log` shows an SSH intrusion:

```bash
git clone https://github.com/tylers3666/vigil && cd vigil
make demo
export VIGIL_API_KEY=vigil-dev-key-change-me
go run ./cmd/vigil search -since 1h -src-ip 203.0.113.66     # or use a release binary
```

The simulated attacker guesses passwords, gets in as `deploy`, escalates with sudo, downloads a script and creates a backdoor account. Here is how it looks from the analyst's side:

```
$ vigil search -since 1h -src-ip 203.0.113.66 -limit 4
TIME (UTC)           HOST         EVENT       OUTCOME  SEV  USER      SOURCE IP     MESSAGE
2026-12-17 04:36:33  web-prod-01  auth/login  success  1    deploy    203.0.113.66  Accepted password for deploy from 203.0.113.66 port 50403 ssh2
2026-12-17 04:36:28  web-prod-01  auth/login  failure  4    admin     203.0.113.66  Failed password for invalid user admin from 203.0.113.66 port 49150 ssh2
2026-12-17 04:36:27  web-prod-01  auth/login  failure  3    deploy    203.0.113.66  Failed password for deploy from 203.0.113.66 port 42384 ssh2
2026-12-17 04:36:26  web-prod-01  auth/login  failure  4    postgres  203.0.113.66  Failed password for invalid user postgres from 203.0.113.66 port 43565 ssh2

$ vigil search -since 1h -user deploy -category process
TIME (UTC)           HOST         EVENT                         OUTCOME  SEV  USER    SOURCE IP  MESSAGE
2026-12-17 04:38:13  web-prod-01  process/privilege_escalation  success  2    deploy  -          deploy : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow
2026-12-17 04:37:58  web-prod-01  process/privilege_escalation  success  2    deploy  -          deploy : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/sbin/usermod -aG sudo …
2026-12-17 04:37:48  web-prod-01  process/privilege_escalation  success  2    deploy  -          deploy : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash /tmp/.x.sh
2026-12-17 04:37:38  web-prod-01  process/privilege_escalation  success  2    deploy  -          deploy : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/curl -fsSL http://…

$ vigil search -since 1h -action user_create
TIME (UTC)           HOST         EVENT             OUTCOME  SEV  USER       SOURCE IP  MESSAGE
2026-12-17 04:37:50  web-prod-01  auth/user_create  success  4    sysupdate  -          new user: name=sysupdate, UID=1003, GID=1003, home=/home/sysupdate, shell=/bin/…
```

Today an analyst has to go looking for this. The next phase, the detection engine, will raise it as an alert automatically. The [Demo workflow](.github/workflows/demo.yml) runs this scenario on every push and fails if the attack doesn't make it into storage.

Stop the demo with `make down`.

## Architecture

```mermaid
flowchart LR
    subgraph hosts [Monitored hosts]
        L[auth.log / syslog] --> A1[vigil-agent]
        W[Windows Event Log<br/>Security, System, Sysmon] --> A2[vigil-agent]
    end
    A1 -- "HTTPS, gzip JSON batches<br/>API key, retries, disk spool" --> I[vigil-ingest]
    A2 --> I
    I -- "validate, de-duplicate" --> P[(PostgreSQL<br/>daily partitions)]
    C[vigil CLI] -- "GET /v1/events" --> I
    P -.-> D[detection engine<br/>next]
```

| Component | What it does | Docs |
|---|---|---|
| `vigil-agent` | Tails log files (with rotation and resume) and the Windows Event Log. Parses SSH, sudo, PAM, account changes, logons, process creation and Sysmon. Spools to disk before acknowledging, so nothing is lost when the network or server is down. Runs on Linux and Windows, amd64 and arm64 | [agent.md](docs/agent.md) |
| `vigil-ingest` | Authenticated HTTP API. Validates each event, de-duplicates resends, stores in partitioned PostgreSQL, enforces retention, and serves search | [ingest.md](docs/ingest.md) |
| `vigil` | Analyst CLI: search by time, host, user, IP, category, action, outcome, severity or text | [ingest.md](docs/ingest.md#get-v1events) |
| `pkg/event` | One event format shared by every component | [event-schema.md](docs/event-schema.md) |

Design notes are in [architecture.md](docs/architecture.md) and the [ADRs](docs/adr/).

## Roadmap

| Phase | What | Status |
|---|---|---|
| 1 | Foundation: repo, event schema, dev stack, CI | ✅ |
| 2 | Collector agent: Linux logs, Windows Event Log and Sysmon, reliable shipping | ✅ |
| 3 | Ingest service: events API, PostgreSQL storage, search API and CLI | ✅ |
| 4 | Demo scenario and v0.1 release | ✅ |
| 5 | Detection engine: streaming rules, thresholds (such as brute force), Sigma rule support, alerts | ⏳ next |
| later | Attack simulation (Atomic Red Team), investigation UI, AI-assisted triage, reporting with MITRE ATT&CK coverage | planned |

## Development

You need Go 1.24 or newer and Docker. On a Windows laptop, use WSL2 (see [dev-setup.md](docs/dev-setup.md)).

```bash
make test     # unit tests (set VIGIL_TEST_DATABASE_URL to include PostgreSQL tests)
make lint     # golangci-lint
make build    # binaries into bin/
make cross    # agent for Linux and Windows on amd64 and arm64 into dist/
make up       # PostgreSQL + ingest only
make demo     # ...plus the simulated intrusion
```

CI runs the tests on Linux (against a real PostgreSQL) and on Windows (including a real Event Log read), lints for both platforms, builds the Docker image, and runs the demo end to end. Publishing a GitHub release attaches binaries for every platform, with checksums.

## Repository layout

```
cmd/agent/        collector agent
cmd/ingest/       ingest service
cmd/vigil/        analyst CLI
cmd/loggen/       demo log generator
internal/agent/   agent internals: config, tail, parse, winlog, ship, state
internal/ingest/  ingest internals: HTTP API and storage
internal/loggen/  demo scenarios
pkg/event/        common event format
pkg/alert/        alert format
internal/detect/  detection engine and rule formats
rules/            built-in detection rules, one YAML file each
deploy/           Docker Compose stack and demo config
configs/          example agent configs for Linux and Windows
docs/             architecture, schema, components, setup and ADRs
```

## License

MIT
