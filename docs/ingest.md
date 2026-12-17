# vigil-ingest and the vigil CLI

`vigil-ingest` receives event batches from agents, validates them, stores them in PostgreSQL, and serves searches. `vigil` is the command-line tool analysts use to search.

## Run it

```bash
make up                                   # PostgreSQL + ingest on localhost:8080
export VIGIL_SERVER=http://localhost:8080
export VIGIL_API_KEY=vigil-dev-key-change-me   # the dev key from deploy/docker-compose.yml

# point an agent at it: in the agent config set
#   output: {type: http, url: http://localhost:8080/v1/events, api_key: vigil-dev-key-change-me}

make build
./bin/vigil search -since 24h
./bin/vigil search -category auth -outcome failure -since 1h
./bin/vigil search -src-ip 203.0.113.7 -json | jq .
```

Example output:

```
TIME (UTC)           HOST  EVENT                         OUTCOME  SEV  USER   SOURCE IP    MESSAGE
2026-12-17 04:25:00  web1  process/privilege_escalation  success  2    tyler  -            tyler : TTY=pts/0 ; PWD=/home/tyler ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow
2026-12-17 04:23:04  web1  auth/login                    failure  4    admin  203.0.113.7  Failed password for invalid user admin from 203.0.113.7 port 51123 ssh2
```

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `INGEST_ADDR` | `:8080` | Listen address |
| `DATABASE_URL` | (none) | PostgreSQL URL. If unset, events are kept in memory only |
| `INGEST_API_KEYS` | (required) | Comma-separated keys, at least 16 characters each |
| `INGEST_ALLOW_NO_AUTH` | `false` | `true` runs without keys. Only for local experiments |
| `RETENTION_DAYS` | `30` | Drop data older than this. `0` keeps it forever |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | (none) | Serve HTTPS |

## API

All `/v1` endpoints need `Authorization: Bearer <api key>`.

### `POST /v1/events`
The body is an `event.Batch` (`{"agent": "...", "sent_at": "...", "events": [...]}`), optionally gzipped (`Content-Encoding: gzip`). Limits: 10 MiB on the wire, 64 MiB decompressed, 10,000 events.

Each event is validated on its own. Valid events are stored even if others in the batch are rejected:

```json
{"accepted": 498, "duplicates": 0, "rejected": [{"index": 17, "id": "…", "error": "category \"bogus\" is not one of …"}]}
```

| Status | Meaning | What the agent does |
|---|---|---|
| 200 | Stored (some events may be rejected; see body) | Deletes the batch |
| 400 | Malformed, or every event invalid | Moves the batch to `spool/rejected/` |
| 401 | Bad or missing key | Retries, so fixing the key loses nothing |
| 413 | Too large | Moves the batch to `spool/rejected/` |
| 503 | Database unavailable | Retries with backoff |

Resending a batch is harmless: events with an `id` and `timestamp` that are already stored are counted as `duplicates` and skipped.

### `GET /v1/events`
Filters (all optional): `from`/`since` and `to` (RFC 3339 or a duration ago, such as `24h`), `host`, `user` (both case-insensitive), `agent`, `category`, `action`, `outcome`, `src_ip`, `min_severity`, `q` (case-insensitive text in the message), `limit` (default 100, max 1000), and `cursor`.

Results are newest first. If there are more, the response includes `next`, which you pass back as `cursor`. This is keyset pagination on `(timestamp, id)`, so pages stay consistent while new events arrive.

### `GET /healthz`
Returns 200 when the database is reachable, and 503 when it isn't.

## Storage design

- **One table, partitioned by day** (`events_p20261217`, …). Partitions are created automatically on first insert for that day. Retention drops whole partitions, which is instant compared to `DELETE`.
- **Columns for common filters** (time, host, user, IPs, category/action, severity), indexed newest first. The **full event is kept as `jsonb`** in `doc`, so nothing the agent sent is lost.
- **Primary key `(id, ts)`** with `ON CONFLICT DO NOTHING` provides de-duplication. PostgreSQL requires the partition key in the primary key, and a resent event always has the same `id` and `ts`.
- **Migrations** are embedded SQL files applied in order at startup, under an advisory lock so several replicas can start at once.
- IP addresses are stored as `inet` (`::ffff:1.2.3.4` is stored as `1.2.3.4`). Values that aren't IPs, such as Windows' `-`, are stored as NULL.

## Security notes

- API keys are compared in constant time, against every configured key.
- Request bodies are size-capped before and after decompression, which blocks gzip bombs.
- The search API uses parameterized SQL only. LIKE wildcards in `q` are escaped, so `100%` matches literally.
- Agents and analysts currently share keys. Separate read and write keys, plus TLS by default, are on the roadmap.
