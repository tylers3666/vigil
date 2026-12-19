# Alert schema (v0.1)

When a detection rule matches, the detection engine raises an alert, defined in [`pkg/alert`](../pkg/alert/alert.go). An alert points to the events that caused it by ID instead of copying them, so the full evidence stays in one place.

## Fields

| Field | Required | Description |
|---|---|---|
| `schema_version` | yes | Currently `0.1` |
| `id` | yes | UUIDv4 assigned by the engine |
| `created` | yes | When the engine raised it, in UTC |
| `rule.id` | yes | Stable rule ID, e.g. `vigil-ssh-brute-force` or a Sigma rule's UUID |
| `rule.name` | yes | Human-readable rule name |
| `rule.techniques` | | MITRE ATT&CK technique IDs, e.g. `T1110.001` |
| `title` | yes | One-line summary, e.g. `SSH brute force from 203.0.113.66` |
| `severity` | | 0 (info) to 10 (critical), the same scale as events |
| `status` | yes | `open`, `acknowledged` or `closed`. New alerts are `open` |
| `first_seen`, `last_seen` | yes | Timestamps of the earliest and latest matching events |
| `host`, `user`, `src_ip` | | The entities involved, for filtering and pivoting |
| `event_ids` | yes | IDs of the matching events, at most 100 |
| `event_count` | yes | How many events matched in total, which can be more than 100 |

## Example: SSH brute force

```json
{
  "schema_version": "0.1",
  "id": "9b2d1c4e-7a3f-4e8b-b1c2-5d6e7f8a9b0c",
  "created": "2026-12-17T04:36:31Z",
  "rule": { "id": "vigil-ssh-brute-force", "name": "SSH brute force", "techniques": ["T1110.001"] },
  "title": "SSH brute force from 203.0.113.66",
  "severity": 6,
  "status": "open",
  "first_seen": "2026-12-17T04:36:12Z",
  "last_seen": "2026-12-17T04:36:28Z",
  "host": "web-prod-01",
  "src_ip": "203.0.113.66",
  "event_ids": ["3f6c2a8e-6b1d-4c7a-9a3e-2f1b0c9d8e7f", "..."],
  "event_count": 14
}
```

## Versioning

The same rule as events: adding an optional field doesn't change the version. Renaming or removing a field, or making one required, bumps `schema_version`.
