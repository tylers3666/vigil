# vigil-agent

The agent runs on each monitored host (Linux or Windows). It reads log files and the Windows Event Log, turns each line into a [common event](event-schema.md), and ships the events to the ingest service.

```
 log file ──▶ tail ──▶ parse ──▶ batch ──▶ spool (disk) ──▶ send ──▶ vigil-ingest
                                    │
                                    └──▶ save read position
```

## Try it

```bash
make build
cp configs/vigil-agent.example.yaml vigil-agent.yaml   # set output.type: stdout to start
./bin/agent -config vigil-agent.yaml -check             # validate the config
sudo ./bin/agent -config vigil-agent.yaml               # auth.log is only readable by root/adm
```

In another terminal, try a failed SSH login (`ssh nobody@localhost`) and watch the event appear. In WSL you may need to `sudo apt install openssh-server rsyslog` and start both services first.

## How it works

### Tailing (`internal/agent/tail`)
- It polls the file every `poll_interval` (default 1s) instead of using inotify, so it behaves the same on Linux, Windows and WSL.
- **Rotation:** when the path starts pointing at a different file (detected by inode on Linux and by file index on Windows), the agent finishes reading the old file and then starts the new one from the beginning.
- **Truncation:** if the file shrinks below the read position, the agent starts over from the top.
- **Partial lines** are held until their newline arrives. Lines over 1 MiB are split.
- A file that doesn't exist yet is waited for, and read from the start once it appears.

### Parsing (`internal/agent/parse`)

| Parser | Understands |
|---|---|
| `raw` | Nothing. The line becomes the message, timestamped when it was read |
| `syslog` | The BSD (`Dec 17 02:15:04 host prog[pid]:`) and RFC 3339 syslog headers |
| `auth` | `syslog`, plus sshd logins, invalid users, PAM sessions and auth failures, sudo (including "NOT in sudoers"), and useradd/userdel |

Lines a parser doesn't recognise still become events, keeping the original text in `raw`, so nothing is silently dropped.

Events mapped by the `auth` parser:

| Log line | category / action / outcome | severity |
|---|---|---|
| sshd `Accepted ...` | auth / login / success | 1 |
| sshd `Failed ...` | auth / login / failure | 3 (4 for invalid users) |
| sshd `Invalid user ...` | auth / login / failure | 4 |
| PAM `authentication failure` | auth / login / failure | 3 |
| PAM `session opened/closed` | auth / session_start, session_end | 0 |
| sudo command | process / privilege_escalation / success | 2 |
| sudo refused | process / privilege_escalation / failure | 4 (6 if not in sudoers) |
| useradd / userdel | auth / user_create, user_delete | 4 |

### Windows Event Log (`internal/agent/winlog`)

`wineventlog` inputs read event log channels through the Windows Event Log API (`wevtapi.dll`). Every `poll_interval`, the agent asks for records with an `EventRecordID` greater than the last one it read, renders each one as XML, and maps it to a common event. The record ID is saved as the read position, so restarts resume exactly. A cleared log, which restarts numbering, is detected and followed.

Mapped events:

| Channel / provider | Event ID | category / action | severity |
|---|---|---|---|
| Security | 4624 / 4625 | auth / login success, failure (with logon type, source IP and status codes) | 1 (2 for RDP) / 3 |
| Security | 4634, 4647 | auth / logout | 0 |
| Security | 4672 | auth / privileged_logon | 2 |
| Security | 4688 | process / process_start | 1 |
| Security | 4720 / 4726 | auth / user_create, user_delete | 4 |
| Security | 4728, 4732, 4756 | auth / group_member_add | 5 (7 for Administrators) |
| Security | 4740 | auth / account_lockout | 5 |
| Security | 4698 | system / scheduled_task_create | 5 |
| Security | 1102 | system / log_clear | 8 |
| System | 7045 | system / service_install | 6 |
| Sysmon | 1 | process / process_start (with hashes and parent command line) | 1 |
| Sysmon | 3 | network / connection_open | 1 |
| Sysmon | 11 | file / file_create | 0 |
| Sysmon | 22 | network / dns_query | 0 |

Any other event becomes `other / event_<id>`, with its data fields kept as `data.*` attributes and severity taken from the event level. The full XML is always kept in `raw`.

**Setup on Windows** (from an Administrator PowerShell):

```powershell
# Log process creation (4688), including command lines
auditpol /set /subcategory:"Process Creation" /success:enable
reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# Log failed logons (4625)
auditpol /set /subcategory:"Logon" /success:enable /failure:enable

# Optional but recommended: Sysmon with a community config
#   https://learn.microsoft.com/sysinternals/downloads/sysmon
#   https://github.com/SwiftOnSecurity/sysmon-config
.\Sysmon64a.exe -accepteula -i sysmonconfig-export.xml     # Sysmon64a.exe is the arm64 build
```

Then run the agent from an elevated prompt with [`configs/vigil-agent.windows.example.yaml`](../configs/vigil-agent.windows.example.yaml). To try it, enter a wrong password at the lock screen or run `runas /user:nobody cmd` to produce a 4625.

### Delivery (`internal/agent/ship`)
1. Events are grouped into batches of `batch_size`, or whatever has arrived after `flush_interval`.
2. Each batch is gzipped and written to `state_dir/spool/` with fsync and an atomic rename.
3. **Only then** are the read positions saved to `state_dir/positions.json`.
4. A sender delivers spooled batches oldest first, and deletes each one only after a 2xx response.

This means a crash or a network outage doesn't lose data. Events are either still in the spool, or they get re-read from the last saved position. The trade-off is that a crash between steps 2 and 3 can send a few events twice (at-least-once delivery). The ingest service will de-duplicate them by event `id`.

- **Retries:** network errors, 5xx, 408, 429, 401 and 403 are retried with exponential backoff (1s up to 60s, with ±20% jitter). Auth errors are retried so that fixing the API key doesn't lose data.
- **Rejected batches:** other 4xx responses mean retrying won't help, so the batch is moved to `spool/rejected/` for inspection.
- **Disk cap:** if the spool grows past `max_spool_bytes` (default 256 MiB), the oldest batches are dropped and a warning is logged.

## Configuration

See [`configs/vigil-agent.example.yaml`](../configs/vigil-agent.example.yaml). Unknown keys are rejected so typos don't go unnoticed, and `-check` validates a config without starting the agent.
