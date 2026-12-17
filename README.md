# Vigil

[![CI](https://github.com/tylers3666/vigil/actions/workflows/ci.yml/badge.svg)](https://github.com/tylers3666/vigil/actions/workflows/ci.yml)

Vigil is a security operations platform I'm building from scratch in Go. It covers the whole path a SOC analyst works through: collect logs, detect suspicious activity, simulate attacks to test detections, investigate alerts, and report on them.

The point is to understand how these systems work by building each part myself rather than wiring together off-the-shelf tools.

> **Status:** early development. The foundation and the common event format are in place. The collector agent is next.

## Architecture

```
 ┌──────────────┐   HTTPS/JSON    ┌──────────────┐        ┌────────────┐
 │ vigil-agent  │ ──────────────▶ │ vigil-ingest │ ─────▶ │ PostgreSQL │
 │ (each host)  │  batched events │  validate,   │        └─────┬──────┘
 └──────────────┘                 │  store       │              │
   tails: auth.log, syslog,       └──────────────┘              ▼
   Windows Event Log, Sysmon                           detection engine (planned)
```

See [docs/architecture.md](docs/architecture.md) for the full design.

## Roadmap

| Phase | What | Status |
|---|---|---|
| 1 | Foundation: repo, event schema, dev stack, CI | ✅ done |
| 2 | Collector agent: file tailing, Windows Event Log, Sysmon, shipping | ⏳ next |
| 3 | Ingest service: events API, PostgreSQL storage, search | planned |
| 4 | Demo data and v0.1 release | planned |
| later | Detection engine (with Sigma rules), attack simulation, investigation UI, AI-assisted triage, reporting | planned |

## Quick start

You need Go 1.24 or newer and Docker. On Windows, use WSL2. See [docs/dev-setup.md](docs/dev-setup.md).

```bash
make test     # unit tests
make lint     # golangci-lint
make build    # binaries into bin/
make cross    # agent for linux/windows on amd64/arm64 into dist/
make up       # start PostgreSQL and the ingest service
curl localhost:8080/healthz
```

## Repository layout

```
cmd/agent/      collector agent entrypoint
cmd/ingest/     ingest service entrypoint
pkg/event/      common event format, shared by every component
internal/       private packages
deploy/         Docker Compose dev stack
docs/           architecture, schema, setup and design decisions
```

## License

MIT
