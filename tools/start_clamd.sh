#!/usr/bin/env bash
# Start ClamAV's daemon in WSL for development:  bash tools/start_clamd.sh
# (/run is wiped on every WSL restart, so the socket folder must be re-created.)
set -e
sudo mkdir -p /run/clamav
sudo chown clamav /run/clamav
sudo freshclam --quiet || echo "freshclam: could not update signatures (continuing with old ones)"
pgrep -x clamd >/dev/null && echo "clamd is already running" || sudo clamd
echo "Waiting for clamd to load signatures..."
for i in $(seq 1 60); do
  if python3 -c "import socket; s=socket.create_connection(('127.0.0.1',3311),1); s.sendall(b'zPING\0'); exit(0 if s.recv(10).startswith(b'PONG') else 1)" 2>/dev/null; then
    echo "clamd is ready on 127.0.0.1:3311"; exit 0
  fi
  sleep 2
done
echo "clamd did not answer after 2 minutes - check: sudo tail /var/log/clamav/clamav.log"; exit 1
