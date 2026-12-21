# Live demo script (about 10 minutes)

The work plan's demo shows 3 scenarios: **infected upload quarantined**,
**unauthorized edit flagged** and **ransomware stopped**. A short bonus shows
mass-delete recovery. Every command below was rehearsed. Rehearse it yourself
at least twice, the second time with a timer.

## Before the presentation (5 minutes)

1. Start WSL. In **every** terminal: `cd` to the project folder, then
   `source ~/venvs/fsguard/bin/activate`.
2. Make sure Samba runs: `sudo systemctl status smbd` (start it if needed).
3. ClamAV: `bash tools/start_clamd.sh`.
4. Reset the stage: `bash tools/demo_reset.sh`.
5. Arrange **3 terminals** side by side, with a big font (Ctrl + mouse wheel):
   - **T1 "server"**: fsguard's live log
   - **T2 "client"**: what alice and mallory do
   - **T3 "admin"**: the fsguard CLI
6. In T1: `python -m fsguard --config config/config.wsl.json start`
7. In T2 set a shortcut (it won't be shown to the audience):
   ```bash
   SMB='smbclient //127.0.0.1/share -p 4445'
   ```
   In T3: `alias fsg='python -m fsguard --config config/config.wsl.json'`

**Backup plan:** if something fails live, show `results/scenarios.md` (15/15) and
a screen recording of a rehearsal. Make that recording the day before.

## 0. Introduction (1 minute)

> "This Linux server shares a folder with Windows PCs through Samba. fsguard watches
> it. Every new file is scanned with ClamAV, every change is compared with a
> baseline, and each client gets a ransomware risk score. alice is a normal user,
> mallory's PC is infected."

T3: `fsg status`. Point at **ClamAV yes**, **Samba audit log yes** and **auto response yes**.

## 1. Infected upload is quarantined (2 minutes)

> "alice uploads an invoice. It's the EICAR test file, a harmless file that every
> antivirus treats as a virus. We never use real malware."

T2:
```bash
$SMB -U 'alice%Passw0rd!' -c 'put /tmp/invoice_2026.com invoice_2026.com'
```
Point at T1's red QUARANTINED line, then list the share (wait a second first:
a `ls` sent in the same instant can still show the file):
```bash
$SMB -U 'alice%Passw0rd!' -c 'ls'
```
- T1 shows `QUARANTINED` within milliseconds.
- The `ls` shows only `invoice_2026.com.QUARANTINED.txt`. Show what users see:
  `$SMB -U 'alice%Passw0rd!' -c 'get invoice_2026.com.QUARANTINED.txt -'`

T3:
```bash
fsg alerts --kind malware
fsg quarantine
```
> "The alert says which file, which signature, **who** uploaded it and from which
> IP. It took about 30 ms from the end of the upload to quarantine. The file is
> kept in a folder only root can open, and an admin can release it if it was a
> false positive."

## 2. Unauthorized edit is flagged (2 minutes)

> "`protected` is read-only by policy: salaries. mallory changes her own salary."

T2:
```bash
$SMB -U 'mallory%Passw0rd!' -c 'put /tmp/salaries_2026.txt protected/salaries_2026.txt'
```
T3:
```bash
fsg alerts --kind policy
```
> "High alert: a file was modified in a read-only folder **by mallory from her IP**.
> Linux alone would only tell us 'the Samba service changed it'. We get the real
> user from Samba's audit log. The baseline has the old SHA-256, so we can prove
> what changed."

## 3. Ransomware is stopped (3 minutes)

> "Now mallory's PC runs ransomware. Our simulator encrypts every document in
> `finance` with AES and renames it to `.locked`, like real ransomware."

T2:
```bash
python tools/simulate_ransomware.py attack 'smb://mallory:Passw0rd!@127.0.0.1:4445/share/finance'
```
- It stops by itself after about 6 files with an access error.

T3:
```bash
fsg alerts -n 3
fsg status
ls ~/fsguard-lab/incidents/
cat ~/fsguard-lab/incidents/$(ls -t ~/fsguard-lab/incidents | head -1)
```
> "The risk score passed 100 after about 6 files: overwrites, renames, the new
> `.locked` extension, and the entropy jump from about 4.5 to 8. fsguard disabled
> mallory's Samba account first, so her PC cannot reconnect, then ended only her
> session. That took about 100 ms. alice was not affected. The incident report
> lists every step with its time. In 15 test runs, at most 8 of 100 files were
> lost."

Show the account is locked. In T2, run the attack command again: it fails at once.

## 4. Bonus: mass delete and recovery (1 minute, skip if short on time)

T3: `fsg enable-user mallory`. Then in T2:
```bash
$SMB -U 'mallory%Passw0rd!' -c 'del finance\*'
$SMB -U 'alice%Passw0rd!' -c 'ls finance\*'
```
> "100 deletes take 0.2 seconds, faster than anyone can react. So Samba's recycle
> bin moves deleted files to a hidden folder, and fsguard can put them back."

T3:
```bash
fsg recover mallory
```
Then run the `ls` from T2 again: the files are back.

## 5. Wrap up (30 seconds)

> "Five scenarios, three runs each: 15 of 15 passed, with zero false alarms on a
> normal workload. 87 unit tests run on GitHub on every push."

Show `results/scenarios.md`.

## After the demo

In T1: Ctrl+C. Then `fsg enable-user mallory` (if fsguard still runs), or
`sudo smbpasswd -e mallory`, and `bash tools/demo_reset.sh`.

## Questions you may get

| Question | Short answer |
|---|---|
| Why not block the file before it is written? | That needs fanotify. A slow scan would freeze every client, and the mentor advised against it. Quarantine follows within milliseconds. Listed as a stretch goal. |
| What if ransomware goes slowly? | It stays under the score. Canary files catch it: one touch equals the threshold. |
| Can the attacker delete the recycle bin? | No. `veto files` hides it from every client. |
| Why does fsguard run as root? | To read every file and run `smbpasswd`/`smbcontrol`. systemd hardening removes everything else root could do. |
| What about real malware? | Detection is ClamAV's job. We tested the pipeline with EICAR only, as the course rules require. |
| False positives? | A normal busy user reached 22 of 100. Same-file autosaves count once. Zip and JPEG files are not treated as encrypted. |
