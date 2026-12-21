# File Server Protection: Malware Scanning and Abnormal Change Detection

Mini project (topics 4 + 8) by Mostafa Taha and Mohammed Jamal.

A Python service for a Linux Samba file server that:

1. **Scans** every new or changed file with ClamAV and quarantines infected files.
2. **Detects abnormal changes**: edits that break the policy (read-only folders,
   unknown users, outside working hours) and ransomware-like behaviour
   (many writes/renames + a jump in entropy), then cuts off the attacker.

## Project layout

```
fsguard/            the Python package (the service itself)
  __main__.py       command line: start, add, list, status, alerts, quarantine, release, enable-user
  service.py        wires all the parts together and starts/stops them
  config.py         loads and checks the JSON config
  log.py            console/file logging + JSON-lines alerts
  monitor.py        watches folders (watchdog/inotify), queue + worker threads
  scanner.py        our own clamd client (PING / INSTREAM over TCP)
  quarantine.py     moves infected files to a locked folder, notice file, release
  malware.py        glue: scan each finished file, quarantine, raise an alert
  eicar.py          builds the harmless EICAR test string
  entropy.py        Shannon entropy (randomness) of a file's first 64 KB
  baseline.py       SQLite baseline: SHA-256, size, entropy of every protected file
  policy.py         rules: read-only folders, working hours, allowed users
  integrity.py      compares each change with the baseline and applies the policy
  samba_audit.py    tails Samba's full_audit log: who (user + IP) changed each file
  ransomware.py     risk score per client over a sliding window, canary files
  responder.py      automated response: disable the Samba user, end its sessions, incident report
  control.py        Unix socket so the CLI can talk to the running service
  recycle.py        recover deleted files from Samba's recycle bin
deploy/
  fsguard.service   systemd unit (production, runs as root with hardening)
  sudoers-fsguard   lab only: lets fsguard run smbpasswd/smbstatus/smbcontrol via sudo -n
tools/
  make_eicar.py     writes an EICAR test file (use inside WSL/Linux)
  start_clamd.sh    starts ClamAV in WSL after a restart
  simulate_ransomware.py  lab-only ransomware simulator (prepare / attack / restore)
  run_scenarios.py  Step 6: the 5 scenarios x 3 runs, writes results/scenarios.md
  demo_reset.sh     puts the lab in a clean state before the demo
.github/workflows/tests.yml   pytest on every push
results/            measured results for the report
docs/
  architecture.md         how fsguard works: parts, data flow, decisions, limits
  user-guide.md           install, configure, daily use, handling incidents
  demo-script.md          the live demo, step by step
  samba-wsl-setup.md      Samba share + audit log in WSL (Step 4)
config/
  config.example.json   example for the real Linux server
  config.dev.json       paths for local development
tests/              pytest unit tests
```

## Development setup (WSL + VS Code)

The service uses Linux features (inotify), so run it in WSL (Ubuntu), not plain Windows.

```bash
# inside WSL, in the project folder
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

pytest -q                                   # run the tests
python -m fsguard --config config/config.dev.json   # run the service
```

## ClamAV setup (WSL / Ubuntu)

```bash
sudo apt update && sudo apt install -y clamav clamav-daemon
sudo systemctl stop clamav-freshclam && sudo freshclam && sudo systemctl start clamav-freshclam   # download signatures

# Let clamd listen on TCP 3310 and accept files up to 100 MB:
sudo tee -a /etc/clamav/clamd.conf <<'CONF'
TCPSocket 3310
TCPAddr 127.0.0.1
StreamMaxLength 100M
CONF
# Ubuntu starts clamd through systemd "socket activation": systemd opens the
# sockets, so it must also be told about the TCP port:
sudo mkdir -p /etc/systemd/system/clamav-daemon.socket.d
printf "[Socket]\nListenStream=127.0.0.1:3310\n" | sudo tee /etc/systemd/system/clamav-daemon.socket.d/tcp.conf
sudo systemctl daemon-reload
sudo systemctl stop clamav-daemon clamav-daemon.socket
sudo systemctl start clamav-daemon.socket clamav-daemon
sudo systemctl status clamav-daemon     # should be "active (running)"; first start takes ~30 s
```

**WSL note:** with WSL "mirrored" networking, Windows and WSL share ports. If
something on Windows already uses 3310 (for example ClamAV for Windows), the socket
fails with "Address already in use". Then use port 3311 in both clamd.conf and
tcp.conf (`config/config.wsl.json` already uses 3311).

Test it:

```bash
python -m fsguard --config config/config.dev.json      # terminal 1
python tools/make_eicar.py sandbox/share/invoice.txt  # terminal 2
# -> invoice.txt disappears, invoice.txt.QUARANTINED.txt appears, alert in logs/alerts.jsonl
```

Never test with real malware: EICAR is enough.

## Using fsguard (CLI)

All commands: `python -m fsguard --config <file> <command>` (in WSL add
`--config config/config.wsl.json`).

| Command | What it does |
|---|---|
| `start [--scan]` | run the service (systemd runs this in production) |
| `add <folder> [--read-only]` | add a folder to the config (restart to apply) |
| `list` | show watched and read-only folders |
| `status` | ask the running service: ClamAV, audit log, files, alerts, risk scores, disabled users |
| `alerts [-n 20] [--kind ransomware]` | latest alerts from alerts.jsonl |
| `quarantine` | list quarantined files |
| `release <id>` | false positive: put the file back and allow its hash |
| `enable-user <user>` | re-enable a Samba account after an incident |
| `recover <user>` | put back the files this user deleted (Samba recycle bin) |

`status`, `quarantine`, `release`, `enable-user` and `recover` talk to the running service
through a Unix socket (`control_socket` in the config, mode 0660).

## Automated response (Step 5)

When the ransomware score of a client reaches the threshold and
`ransomware.auto_response` is true, fsguard:

1. `smbpasswd -d <user>`: disables the Samba account, so the client cannot reconnect
2. `smbstatus --json`: finds that user's sessions (one smbd process per client)
3. `smbcontrol <pid> shutdown`: ends only those sessions; other users keep working
4. writes `incidents/incident-<time>-<user>.json` and a `response` alert

Measured in the lab: the attack is stopped after 6 to 7 of 100 files, 61 to 102 ms
from alarm to cut-off, while another user writing at the same time is not affected.
Set `auto_response` to false for alert-only mode.

fsguard needs root for this. In production it runs as root under systemd
(`deploy/fsguard.service`, with systemd hardening). In the WSL lab it runs as your
user and uses `sudo -n` for exactly these three commands (`deploy/sudoers-fsguard`).

## Testing (Step 6)

- **Unit tests** (`tests/`, 87 tests): `python -m pytest`. GitHub Actions runs them on
  every push (`.github/workflows/tests.yml`). They use a fake clamd and fake Samba
  commands, so they need no lab.
- **Scenario tests** on the real lab (Samba + ClamAV), the 5 scenarios from the work
  plan, 3 runs each: `python tools/run_scenarios.py --config config/config.wsl.json`.
  Each run starts a fresh fsguard, plays the client side over SMB as alice or mallory,
  and checks a pass criterion. Results: [`results/scenarios.md`](results/scenarios.md).

| Scenario | Pass criterion |
|---|---|
| Infected upload | EICAR quarantined, clean file kept |
| Ransomware simulation | stopped before 10% encrypted, attacker cut off < 2 s, incident report |
| After-hours edit, protected folder | `after_hours` + `read_only` alerts, attributed to alice |
| Mass delete | alarm, attacker cut off < 2 s, every deleted file in the recycle bin |
| Normal office workload | zero alerts (false alarms) |

## Linux tuning (real server)

inotify has kernel limits. With many folders or big bursts of files, raise them:

```bash
sudo sysctl fs.inotify.max_user_watches=524288
sudo sysctl fs.inotify.max_queued_events=65536
# make it permanent:
echo -e "fs.inotify.max_user_watches=524288\nfs.inotify.max_queued_events=65536" | sudo tee /etc/sysctl.d/90-fsguard.conf
```

If events are still lost, `FileMonitor.rescan()` re-queues every existing file.

## Progress

- [x] Step 0: skeleton, config, logging, alerts
- [x] Step 1: file event monitoring
- [x] Step 2: ClamAV scanning and quarantine
- [x] Step 3: integrity baseline and policy
- [x] Step 4: ransomware detection (Samba audit log)
- [x] Step 5: automated response, CLI, systemd
- [x] Step 6: tests, GitHub Actions, scenarios
- [x] Step 7: documentation and demo
