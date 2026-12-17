# Event schema (v0.1)

Every log record is normalized into one JSON shape, defined in [`pkg/event`](../pkg/event/event.go). The design borrows ideas from OCSF and ECS: each event gets a **category**, an **action** and an **outcome**, plus typed sub-objects. It stays far smaller than either standard.

## Fields

| Field | Required | Description |
|---|---|---|
| `schema_version` | yes | Currently `0.1` |
| `id` | yes | UUIDv4 assigned by the agent |
| `timestamp` | yes | When it happened, in UTC (RFC 3339). Must be no more than 5 minutes in the future |
| `received` | | Set by ingest |
| `source.agent` | yes | ID of the agent that collected it |
| `source.type` | yes | `file`, `syslog`, `wineventlog`, ... |
| `source.name` | | e.g. `/var/log/auth.log` or `Security` |
| `category` | yes | `auth`, `process`, `network`, `file`, `system`, `other` |
| `action` | yes | snake_case verb: `login`, `logout`, `process_start`, `connection_open`, ... |
| `outcome` | | `success`, `failure`, `unknown` |
| `severity` | | 0 (info) to 10 (critical) |
| `host.name` | yes | Hostname |
| `host.os`, `host.ips` | | |
| `user` | | `name`, `domain`, `id` |
| `process` | | `pid`, `name`, `path`, `command_line`, `parent_pid`, `parent_name` |
| `network` | | `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol` |
| `message` | | Human-readable summary |
| `raw` | | The original record, unchanged |
| `attributes` | | Extra source-specific key/value pairs |

## Example: failed SSH login

```json
{
  "schema_version": "0.1",
  "id": "3f6c2a8e-6b1d-4c7a-9a3e-2f1b0c9d8e7f",
  "timestamp": "2026-12-17T02:15:04Z",
  "source": { "agent": "wsl-01", "type": "file", "name": "/var/log/auth.log" },
  "category": "auth",
  "action": "login",
  "outcome": "failure",
  "severity": 3,
  "host": { "name": "wsl-ubuntu", "os": "linux" },
  "user": { "name": "root" },
  "network": { "src_ip": "203.0.113.7", "src_port": 51122, "dst_port": 22, "protocol": "tcp" },
  "message": "Failed password for root from 203.0.113.7",
  "raw": "Dec 17 02:15:04 wsl-ubuntu sshd[812]: Failed password for root from 203.0.113.7 port 51122 ssh2"
}
```

## Versioning

Adding an optional field doesn't change the version. Renaming or removing a field, or making one required, bumps `schema_version`.
