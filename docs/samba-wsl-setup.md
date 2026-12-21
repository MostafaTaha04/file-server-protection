# Samba share with audit logging in WSL (Step 4, development setup)

Goal: a Samba share at `~/fsguard-lab/share` where every write / rename / delete is
logged with the **user name and IP** to `/var/log/samba-audit.log`.

> Why port 4445? Windows itself already uses port 445 for its own file sharing, and
> WSL shares ports with Windows. In the real lab VM Samba uses the normal port 445.

## 1. Install

```bash
sudo apt install -y samba smbclient rsyslog
```

## 2. Lab users

`alice` = a normal employee, `mallory` = the attacker. They only exist for Samba
(no Linux login). Use the password `Passw0rd!` for both (lab only!).

```bash
sudo useradd -M -s /usr/sbin/nologin alice
sudo useradd -M -s /usr/sbin/nologin mallory
sudo smbpasswd -a alice
sudo smbpasswd -a mallory
```

## 3. The share + full_audit

Add this to the END of `/etc/samba/smb.conf` (`sudo nano /etc/samba/smb.conf`), and in
the `[global]` section add the line `smb ports = 4445`:

```ini
[share]
   path = /home/devcontainers/fsguard-lab/share
   read only = no
   valid users = alice mallory
   force user = devcontainers
   vfs objects = full_audit
   full_audit:prefix = %U|%I|%m
   full_audit:success = openat pwrite pwrite_send renameat unlinkat
   full_audit:failure = none
   full_audit:facility = local5
   full_audit:priority = notice
```

- `force user`: files on disk belong to you, so fsguard can read them.
- `%U|%I|%m`: the **login name**, client **IP** and machine name. (Not `%u`: with
  `force user` that would always say `devcontainers`.)
- `openat ... unlinkat`: only the operations we need, so the log stays small.

Check the file: `testparm -s` (should print no errors).

### 3b. Recycle bin (Step 6): deleted files can be recovered

A mass delete is too fast to stop: in our test 100 deletes took 0.2 s, and fsguard
cut the attacker off after 70 ms, when it was already over. So we make deletes
undoable. Change the `vfs objects` line and add these lines to `[share]`:

```ini
   vfs objects = full_audit recycle
   recycle:repository = .recycle/%U
   recycle:keeptree = yes
   recycle:versions = yes
   recycle:directory_mode = 0700
   veto files = /.recycle/
```

- A delete from a client now moves the file to `.recycle/<user>/<same folders>/`.
- `full_audit` comes **before** `recycle`, so the audit log still says `unlinkat`
  with the original path and fsguard still sees a delete by the right user.
- `veto files` hides the bin from clients, so ransomware cannot empty it.
- After an incident: `python -m fsguard --config config/config.wsl.json recover mallory`.

Then `testparm -s` and `sudo systemctl restart smbd`.

## 4. rsyslog: write the audit lines to their own file

```bash
printf '$RepeatedMsgReduction off\n$FileCreateMode 0640\n$FileGroup adm\nlocal5.notice  /var/log/samba-audit.log\n& stop\n' \
  | sudo tee /etc/rsyslog.d/30-samba-audit.conf
sudo usermod -aG adm $USER          # lets you read the log without sudo
sudo systemctl restart rsyslog
sudo systemctl restart smbd
```

- `$RepeatedMsgReduction off` - otherwise rsyslog collapses identical lines into
  "message repeated 5 times" and we would under-count writes.
- The log goes to `/var/log/samba-audit.log` and not into `/var/log/samba/`,
  because rsyslog runs as the `syslog` user and may not write into that folder.

Close the terminal and open a new WSL one (so the `adm` group applies).

## 5. Test it

```bash
echo hello > /tmp/hello.txt
smbclient //127.0.0.1/share -p 4445 -U 'alice%Passw0rd!' -c 'put /tmp/hello.txt hello.txt; rename hello.txt bye.txt'
tail -3 /var/log/samba-audit.log
```
You should see lines like
`... smbd_audit: alice|127.0.0.1|...|renameat|ok|/home/devcontainers/fsguard-lab/share/hello.txt|...bye.txt`

## 6. Run the attack simulation

```bash
# terminal 1
python -m fsguard --config config/config.wsl.json
# terminal 2
T='smb://mallory:Passw0rd!@127.0.0.1:4445/share/finance'
python tools/simulate_ransomware.py prepare "$T" --files 100
python tools/simulate_ransomware.py attack  "$T"
python tools/simulate_ransomware.py report  "$T"
python tools/simulate_ransomware.py restore "$T"
```

(Prepare the folder BEFORE starting fsguard, or restart fsguard after preparing, so
the 100 documents are in the baseline.)

## 7. Scenario tests (Step 6)

Stop fsguard first (the runner starts its own fresh copy for every run), then:

```bash
bash tools/start_clamd.sh
python tools/run_scenarios.py --config config/config.wsl.json --runs 3
```

It takes about 3 minutes and writes `results/scenarios.md` (the table for the
report) and `results/scenarios.json` (every run).

## Problems we hit (good for the report)

| Symptom | Cause | Fix |
|---|---|---|
| user is always the same name | `%u` with `force user` | use `%U` |
| no audit file appears | rsyslog (user `syslog`) cannot write in `/var/log/samba/` | log to `/var/log/samba-audit.log` |
| "message repeated N times" | rsyslog duplicate reduction | `$RepeatedMsgReduction off` |
| Python SMB client: ACCESS_DENIED | `require_signing=False` | keep signing on (default) |
