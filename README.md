# Vigil

[![CI](https://github.com/tylers3666/vigil/actions/workflows/ci.yml/badge.svg)](https://github.com/tylers3666/vigil/actions/workflows/ci.yml)

Vigil is a security operations platform I'm building from scratch in Go. It covers the whole path a SOC analyst works through: collect logs, detect suspicious activity, simulate attacks to test detections, investigate alerts, and report on them.

The point is to understand how these systems work by building each part myself rather than wiring together off-the-shelf tools.

> **Status:** log collection works end to end. The agent reads Linux auth and syslog files and the Windows Event Log (Security, System and Sysmon). The ingest service stores events in PostgreSQL, and the `vigil` CLI searches them. Demo data and a v0.1 release are next.

## Architecture

```
 ┌──────────────┐   HTTPS/JSON    ┌──────────────┐        ┌────────────┐
 │ vigil-agent  │ ──────────────▶ │ vigil-ingest │ ─────▶ │ PostgreSQL │
 │ (each host)  │  batched events │  validate,   │        └─────┬──────┘
 └──────────────┘                 │  store       │              │
   tails: auth.log, syslog,       └──────────────┘              ▼
   Windows Event Log, Sysmon                           detection engine (planned)
```

See [docs/architecture.md](docs/architecture.md) for the full design, [docs/agent.md](docs/agent.md) for the collector, and [docs/ingest.md](docs/ingest.md) for the ingest service, API and CLI.

## Roadmap

| Phase | What | Status |
|---|---|---|
| 1 | Foundation: repo, event schema, dev stack, CI | ✅ done |
| 2a | Collector agent: file tailing, auth/syslog parsing, reliable shipping | ✅ done |
| 2b | Collector agent: Windows Event Log and Sysmon | ✅ done |
| 3 | Ingest service: events API, PostgreSQL storage, search API and CLI | ✅ done |
| 4 | Demo data and v0.1 release | ⏳ next |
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

# search what's been collected
export VIGIL_API_KEY=vigil-dev-key-change-me
./bin/vigil search -since 24h -category auth -outcome failure
```

To see the agent work on its own, set `output.type: stdout` in a copy of [configs/vigil-agent.example.yaml](configs/vigil-agent.example.yaml) and follow [docs/agent.md](docs/agent.md).

## Repository layout

```
cmd/agent/      collector agent entrypoint
cmd/ingest/     ingest service entrypoint
cmd/vigil/      analyst CLI
internal/agent/ agent internals: config, tail, parse, winlog, ship, state
internal/ingest/ ingest internals: HTTP API and storage
pkg/event/      common event format, shared by every component
internal/       private packages
deploy/         Docker Compose dev stack
configs/        example configuration files
docs/           architecture, schema, setup and design decisions
```

## License

MIT
