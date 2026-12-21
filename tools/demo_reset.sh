#!/usr/bin/env bash
# Puts the WSL lab in a clean state for the live demo (docs/demo-script.md).
# Run it in WSL from the project folder while fsguard is STOPPED:
#     bash tools/demo_reset.sh
set -euo pipefail
LAB="${LAB:-$HOME/fsguard-lab}"
SHARE="$LAB/share"
PY="${PY:-$HOME/venvs/fsguard/bin/python}"

echo "Resetting the demo in $SHARE"
sudo -n smbpasswd -e mallory >/dev/null 2>&1 || true        # in case a test left it disabled

# old run: keep the alerts, but start the demo with an empty list
mkdir -p "$LAB/logs/old"
[ -f "$LAB/logs/alerts.jsonl" ] && mv "$LAB/logs/alerts.jsonl" "$LAB/logs/old/alerts-$(date +%Y%m%d-%H%M%S).jsonl"
rm -f "$LAB/baseline.db"                                     # fresh baseline = no "offline change" noise

# the stage
rm -rf "$SHARE/finance" "$SHARE/.recycle/mallory/finance"
rm -f "$SHARE"/invoice_2026.com* "$SHARE"/*.QUARANTINED.txt
mkdir -p "$SHARE/protected"
printf 'Salaries 2026 - CONFIDENTIAL\nalice  12000\nmallory 9000\n' > "$SHARE/protected/salaries_2026.txt"
"$PY" tools/simulate_ransomware.py prepare "$SHARE/finance" --files 100

# the files the "clients" will upload
"$PY" tools/make_eicar.py /tmp/invoice_2026.com >/dev/null
printf 'Salaries 2026 - CONFIDENTIAL\nalice  12000\nmallory 19000\n' > /tmp/salaries_2026.txt

echo "Ready. Start fsguard in terminal 1:  python -m fsguard --config config/config.wsl.json start"
