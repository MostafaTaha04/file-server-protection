# fsguard: architecture

fsguard protects a Linux file server that shares folders with Windows PCs through
Samba. It does two jobs that support each other:

1. **Malware scanning (topic 4):** every file that a client finishes writing is
   scanned with ClamAV. An infected file is moved to a locked quarantine.
2. **Abnormal change detection (topic 8):** every change is compared with a
   baseline (hash, size, entropy) and checked against a policy. A risk score per
   client finds ransomware, and fsguard stops the attacker automatically.

## 1. Threat model

| Threat | Example | What fsguard does |
|---|---|---|
| Infected upload | A user copies an infected file to the share | ClamAV scan, then quarantine and alert |
| Ransomware on a client | A PC encrypts every file it can reach on the share | Risk score, then the Samba account is disabled and the session ended |
| Mass delete | A compromised account deletes a folder | Risk score and cut-off. Samba's recycle bin keeps the files, and `recover` puts them back |
| Unauthorized change | An edit in a read-only folder, outside working hours, or by an unknown user | Policy alert that names the user and IP |
| Offline tampering | Files changed while fsguard was not running | Startup check against the baseline (like Tripwire) |

**Out of scope:** attacks on the server itself (root access), blocking a file
*before* it is written (see section 7), and network attacks.

## 2. The parts

```mermaid
flowchart LR
    subgraph Clients
        W1[Windows PC<br/>alice]
        W2[Windows PC<br/>mallory]
    end
    subgraph Server[Linux file server]
        S[smbd<br/>Samba] -->|writes files| FS[(share folder)]
        S -->|full_audit| RS[rsyslog] --> AL[/samba-audit.log/]
        FS -->|inotify| MON
        subgraph fsguard
            MON[monitor] --> MAL[malware]
            MAL --> INT[integrity]
            MON --> INT
            AL --> AUD[samba_audit] -->|who: user + IP| INT
            INT --> RAN[ransomware score]
            RAN --> RESP[responder]
            CTL[control socket]
        end
        MAL <-->|INSTREAM| CL[clamd]
        MAL --> Q[(quarantine)]
        INT --> DB[(SQLite baseline)]
        RESP -->|smbpasswd / smbstatus / smbcontrol| S
        CLI[fsguard CLI] <--> CTL
    end
    W1 & W2 -->|SMB| S
```

| Module | Job |
|---|---|
| `monitor.py` | Watches the folders with watchdog/inotify. A file is handled when it is **closed after writing** (`IN_CLOSE_WRITE`), so a half-written upload is never scanned. Events go into a queue. A dispatcher hands them to 4 worker threads, and the same file is never processed twice at once. |
| `scanner.py` | Our own small clamd client: `PING` and `INSTREAM` over TCP. fsguard sends the bytes itself, so clamd does not need permission to read the share. |
| `quarantine.py` | Moves an infected file to a root-only folder (`chmod 700`, files `600`), names it `<time>_<name>.infected`, writes a JSON record and leaves a notice file in its place. `release` puts it back and adds its hash to an allowlist. |
| `malware.py` | Ties scan and quarantine together. A scan **error** is never treated as clean. |
| `baseline.py` | SQLite table of every protected file: SHA-256, size, entropy of the first 64 KB, and mtime. |
| `policy.py` | Rules: read-only folders, working hours, allowed users. |
| `integrity.py` | Compares each change with the baseline, applies the policy and passes the change on to the ransomware score. Ignores fsguard's own actions (quarantine moves, notice files). |
| `samba_audit.py` | Follows Samba's audit log (handles rotation) and answers "who changed this path?" with the user and client IP. |
| `ransomware.py` | Risk score per (user, IP) over a 10-second sliding window. Canary files. |
| `responder.py` | Disables the attacker's Samba account, ends their sessions and writes an incident report. |
| `recycle.py` | Puts files back from Samba's recycle bin. |
| `control.py` / `__main__.py` | Unix socket and command line: `status`, `alerts`, `quarantine`, `release`, `enable-user`, `recover`, `add`, `list`. |
| `service.py` | Builds every part, connects them, and starts and stops them in the right order. |

## 3. What happens to one file

```mermaid
sequenceDiagram
    participant C as Client (SMB)
    participant M as monitor
    participant V as malware + clamd
    participant I as integrity
    participant A as audit log
    participant R as ransomware score
    participant X as responder
    C->>M: file closed after writing (inotify)
    M->>V: scan (INSTREAM)
    alt infected
        V->>V: quarantine + notice file + alert
    else clean
        V->>I: compare with baseline (hash, entropy)
        I->>A: who wrote it? (user, IP)
        I->>I: policy check: read-only, hours, user
        I->>R: change + points
        R-->>X: score >= 100
        X->>X: smbpasswd -d, smbcontrol shutdown, incident report
    end
```

### The risk score

One signal alone is weak, because people *do* rename and overwrite files. So each
change adds points to its client's score, and points older than 10 seconds expire.
At **100** the alarm fires.

| Signal | Points | Why |
|---|---|---|
| Existing file overwritten | 2 | Ransomware rewrites every file |
| Entropy jump (≥ 2.0 up, new ≥ 7.0) | +10 | Encrypted data looks random (close to 8 bits per byte) |
| New file that looks encrypted (not zip/jpg/...) | 3 | Some ransomware writes a new file and deletes the old one |
| Rename | 2 | |
| Extension changed (e.g. `.locked`) | +6 | Typical ransomware sign |
| Delete | 2 | |
| Canary file touched | 100 | Nobody has a reason to touch it |

The same signal on the same file counts **once** per window. Autosave writes one
file again and again, but ransomware touches each file once. The highest score a
normal busy user reached in our tests was 22.

**Why compare entropy with the baseline?** A zip or JPEG already has high entropy.
The *jump* from the old version (text, about 4.5) to the new one (about 8.0) is the
real signal.

### The response

1. `smbpasswd -d <user>` disables the account **first**. Otherwise Windows simply
   reconnects.
2. `smbstatus --json` finds the user's sessions. Samba runs one smbd process per
   client connection.
3. `smbcontrol <pid> shutdown` ends only those processes. Other users are not
   affected.
4. An incident report (`incident-<time>-<user>.json`) records the score, the signals,
   sample files and every action with its time.

## 4. Threads

| Thread | Does |
|---|---|
| watchdog observer | Turns inotify events into a queue entry (fast, no work) |
| dispatcher | Takes events from the queue, skips files already being processed |
| 4 workers | Scan, baseline and policy for one file each |
| audit tailer | Reads new lines of the Samba audit log |
| control server | Answers the CLI |

Shared state (baseline, scores, alerts file) is protected by locks.

## 5. Data that fsguard keeps

| Where (production) | What |
|---|---|
| `/var/lib/fsguard/baseline.db` | SQLite baseline |
| `/var/lib/fsguard/quarantine/` | infected files and their JSON records, plus `allowlist.json` |
| `/var/lib/fsguard/incidents/` | one JSON report per response |
| `/var/log/fsguard/alerts.jsonl` | every alert as one JSON line (easy to load into a SIEM) |
| `/var/log/fsguard/fsguard.log` | the service log |
| `/run/fsguard/fsguard.sock` | control socket, mode 0660 |

## 6. Design decisions

| Decision | Alternatives | Why we chose it |
|---|---|---|
| watchdog / inotify `IN_CLOSE_WRITE`, scan **after** writing | fanotify (block before open), polling | fanotify needs ctypes and root, and a slow scan blocks clients. The mentor advised against it. inotify is simple, and quarantine follows within milliseconds. |
| Our own INSTREAM client | `clamdscan` command, `pyclamd` | No extra process per file, no file-permission problems, and the protocol is small and easy to test with a fake clamd. |
| User and IP from Samba's `full_audit` log | `smbstatus` (who is connected) | `smbstatus` shows who is connected, not who wrote *this* file. The audit log has one line per operation. We use `%U` (login name), not `%u`, which is the forced user. |
| Score over a sliding window | one rule ("more than N writes") | Fewer false alarms, and several weak signals together are strong. |
| Disable the account, then end the session | only `smbcontrol shutdown` | Without disabling, Windows reconnects within a second. |
| Samba recycle bin for deletes | try to detect faster | 100 deletes took 0.2 s, so no detector can beat that. Making deletes undoable is the reliable answer. |
| SQLite | JSON file, PostgreSQL | One file, no server, safe for several threads with a lock. |
| Root under systemd with hardening | a non-root user | Root is needed to read every file and run `smbpasswd`/`smbcontrol`. systemd takes away everything else (`ProtectSystem=strict`, `NoNewPrivileges`, ...). In the WSL lab: a normal user with a `sudoers` line for exactly 3 commands. |

## 7. Limits (honest list)

- **The file exists for a few milliseconds before quarantine.** A client could open
  it in that time. Blocking before open needs fanotify (stretch goal).
- **Ransomware damage is small, not zero:** 6 to 8 of 100 files in our tests. The
  baseline knows the old hashes, but restoring them needs backups or snapshots.
- **Attribution depends on the audit log.** Changes made directly on the server
  (not through Samba) have no user, so the response cannot cut anyone off.
- **The detector is rule-based.** Slow ransomware (one file per minute) stays under
  the threshold. Canary files help there.
- **Only EICAR was used for testing.** We tested no real malware, so the detection
  rate on real malware is ClamAV's, not ours.

## 8. Measured results

From `results/scenarios.md`: 5 scenarios, 3 runs each, on the WSL lab.

| Scenario | Passed | Measured |
|---|---|---|
| Infected upload (EICAR) | 3/3 | quarantine 34 ms after the write (median) |
| Ransomware simulation | 3/3 | 6 to 8 of 100 files encrypted, cut off in 176 ms (median) |
| After-hours edit, protected folder | 3/3 | alert 41 ms after the save |
| Mass delete | 3/3 | 100/100 recoverable, cut off in 105 ms (median) |
| Normal office workload | 3/3 | 0 false alarms, highest score 22 of 100 |
