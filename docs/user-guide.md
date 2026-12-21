# fsguard: user guide

For the administrator of a Linux file server running Samba. To try it on a
Windows laptop with WSL, follow the README and `docs/samba-wsl-setup.md` instead.

## 1. Requirements

- Linux with Samba 4.15 or newer (`smbstatus --json` is needed)
- ClamAV daemon (`clamav-daemon`, `clamav-freshclam`)
- Python 3.12 or newer
- rsyslog (for the Samba audit log)

## 2. Install

```bash
sudo apt install samba clamav-daemon clamav-freshclam rsyslog python3-venv
sudo git clone https://github.com/MostafaTaha04/file-server-protection /opt/fsguard
cd /opt/fsguard
sudo python3 -m venv .venv
sudo .venv/bin/pip install -r requirements.txt
sudo mkdir -p /etc/fsguard
sudo cp config/config.example.json /etc/fsguard/config.json
```

### Samba

In each share that fsguard protects (`/etc/samba/smb.conf`):

```ini
   vfs objects = full_audit recycle
   full_audit:prefix = %U|%I|%m
   full_audit:success = openat pwrite pwrite_send renameat unlinkat
   full_audit:failure = none
   full_audit:facility = local5
   full_audit:priority = notice
   recycle:repository = .recycle/%U
   recycle:keeptree = yes
   recycle:versions = yes
   recycle:directory_mode = 0700
   veto files = /.recycle/
```

Send the audit lines to their own file:

```bash
printf '$RepeatedMsgReduction off\nlocal5.notice  /var/log/samba-audit.log\n& stop\n' \
  | sudo tee /etc/rsyslog.d/30-samba-audit.conf
sudo systemctl restart rsyslog smbd
```

### ClamAV

clamd must listen on TCP: set `TCPSocket 3310` and `TCPAddr 127.0.0.1` in
`/etc/clamav/clamd.conf`, then restart it with `sudo systemctl restart clamav-daemon`.

### Run fsguard as a service

```bash
sudo cp deploy/fsguard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fsguard
journalctl -u fsguard -f            # watch the log
```

## 3. Configure (`/etc/fsguard/config.json`)

| Key | Meaning | Default |
|---|---|---|
| `watched_folders` | Folders to protect (the Samba share paths) | required |
| `read_only_folders` | Any change in these folders is a **high** alert | none |
| `allowed_users` | Samba users allowed to change files. Others raise a high alert. Empty means everyone. | none |
| `working_hours.start` / `.end` | Changes outside this time raise a medium alert | 08:00 / 18:00 |
| `quarantine_dir` | Where infected files go (root only) | `/var/lib/fsguard/quarantine` |
| `database_path` | SQLite baseline | `/var/lib/fsguard/baseline.db` |
| `alerts_file` | Alerts, one JSON object per line | `/var/log/fsguard/alerts.jsonl` |
| `log_file` | Service log | none (console only) |
| `reports_dir` | Incident reports | `/var/lib/fsguard/incidents` |
| `control_socket` | Socket for the CLI | `/run/fsguard/fsguard.sock` |
| `clamd.host` / `.port` | clamd address | 127.0.0.1 / 3310 |
| `scan_workers` | Files handled at the same time | 4 |
| `samba_audit_log` | Samba audit log file | `/var/log/samba-audit.log` |
| `ransomware.window_seconds` | Length of the scoring window | 10 |
| `ransomware.score_threshold` | Score that triggers the alarm | 100 |
| `ransomware.canaries` | Place bait files in the share | true |
| `ransomware.auto_response` | Cut the attacker off automatically. `false` means alert only. | true |

Restart after a change: `sudo systemctl restart fsguard`.

**Tuning:** if normal users ever reach the alarm, look at `status` during busy
hours. The risk scores section shows how close they get. Raise
`score_threshold`, or turn `auto_response` off for a week, and read the alerts
before you turn it back on.

## 4. Daily use

Shortcut used below: `alias fsg='sudo /opt/fsguard/.venv/bin/python -m fsguard --config /etc/fsguard/config.json'`

| Command | Use it to |
|---|---|
| `fsg status` | check that ClamAV and the audit log are connected, see alert counts, risk scores and disabled users |
| `fsg alerts -n 50` | read the last 50 alerts |
| `fsg alerts --kind ransomware` | only one kind (`malware`, `policy`, `ransomware`, `response`, `integrity`, `scan_error`, `admin`) |
| `fsg quarantine` | list quarantined files |
| `fsg add /srv/samba/finance --read-only` | protect another folder (then restart) |
| `fsg list` | show the protected folders |

Alerts are JSON lines, so other tools can read them, for example
`jq 'select(.severity=="critical")' /var/log/fsguard/alerts.jsonl`.

## 5. When something happens

### "Malware quarantined"

1. `fsg quarantine` shows the file, its signature and where it came from.
2. The user sees `<name>.QUARANTINED.txt` in place of the file.
3. **False positive?** After checking the file, run `fsg release <id>`. The file goes
   back, and its hash is allowed from then on.

### "Ransomware-like activity" plus "Attacker cut off"

1. Read the incident report in `reports_dir`. It lists the user, IP, score, signals,
   sample files and each action fsguard took.
2. **Isolate the client PC** (unplug it or move it to a quarantine VLAN) and clean
   it. The account stays disabled until you act.
3. **Restore the damage.** Encrypted files (`*.locked` etc.) need your backups or
   snapshots. Deleted files are in the recycle bin: `fsg recover <user>`.
4. Only when the PC is clean: `fsg enable-user <user>`.

### Policy alerts

- `read_only`: someone changed a file in a protected folder. Check who (user and IP
  are in the alert) and whether it was allowed.
- `after_hours`: a change outside working hours.
- `unknown_user`: a user not in `allowed_users` changed a file.
- `integrity` with `offline: true`: the file changed while fsguard was not running.

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| `status` says ClamAV: no | `systemctl status clamav-daemon`. Check that the TCP port in clamd.conf matches the config. |
| Changes have no user/IP | Check that `samba_audit_log` exists and grows when a client writes (`tail -f`), and that the prefix is `%U\|%I\|%m`. |
| `fsguard is not running` from the CLI | `systemctl status fsguard`. Check that the socket path in the config is the same one the service uses. |
| Response failed in the incident report | Run `sudo -n smbstatus --json` as the service user. It needs root, or the sudoers line in `deploy/sudoers-fsguard`. |
| Too many events, or "inotify watch limit" | `echo fs.inotify.max_user_watches=524288 \| sudo tee /etc/sysctl.d/90-fsguard.conf && sudo sysctl --system` |

## 7. Safety rules for testing

- Test malware detection **only** with the EICAR test file (`tools/make_eicar.py`).
- Run `tools/simulate_ransomware.py` only in a lab. It refuses any folder that it did
  not prepare itself.
- The lab passwords in the docs are for the lab only.
