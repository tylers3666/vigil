# Changelog

## v0.1.0

The first release: log collection works end to end.

### Agent (`vigil-agent`)
- Tails log files with rotation, truncation and resume handling. It polls, so it behaves the same on Linux, Windows and WSL
- Parsers for syslog headers and Linux auth logs: sshd, PAM, sudo, useradd/userdel
- Windows Event Log input through `wevtapi.dll`: Security logons and failures, process creation, account and group changes, log clearing, scheduled tasks, service installs, and Sysmon process, network, file and DNS events
- Reliable delivery: disk spool before acknowledging, exponential backoff with jitter, rejected batches set aside, and a spool size cap
- Binaries for Linux and Windows on amd64 and arm64

### Ingest service (`vigil-ingest`)
- `POST /v1/events`: API key auth, gzip, size limits, per-event validation with partial acceptance
- PostgreSQL storage with daily partitions, de-duplication of resent events, and retention
- `GET /v1/events`: filtered search with keyset pagination

### Tools
- `vigil search` CLI
- `loggen` and `make demo`: a simulated SSH intrusion through the whole pipeline
