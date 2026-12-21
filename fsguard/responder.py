"""Step 5a - Automated response: stop the attacker within seconds.

When the ransomware detector raises the alarm for (user, ip):

  1. `smbpasswd -d <user>`  - DISABLE the Samba account first. Otherwise Windows
                               simply reconnects a second later and continues.
  2. `smbstatus --json`      - list the open sessions. Samba runs ONE smbd process
                               per client connection, so every session has its own PID.
  3. `smbcontrol <pid> shutdown` for each of that user's sessions - ends ONLY the
                               attacker's connections; other users keep working.
  4. write an incident report (JSON) with what happened and how long each step took.

Commands need root. The real server runs fsguard as root (systemd). For
development we run as a normal user and call the three commands through
`sudo -n` (allowed without password by deploy/sudoers-fsguard): the service
gets exactly the power it needs and nothing more ("least privilege").
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from fsguard.log import AlertWriter

log = logging.getLogger("fsguard")


@dataclass(frozen=True)
class SmbSession:
    pid: int
    user: str
    ip: str


def parse_sessions(smbstatus_json: str) -> list[SmbSession]:
    """Read `smbstatus --json` output (Samba 4.15+)."""
    data = json.loads(smbstatus_json)
    out = []
    for s in data.get("sessions", {}).values():
        host = s.get("hostname", "")              # e.g. "ipv4:192.168.56.20:50211"
        if host.startswith(("ipv4:", "ipv6:")):
            host = host[5:].rsplit(":", 1)[0].strip("[]")
        else:
            host = s.get("remote_machine", "")
        out.append(SmbSession(int(s["server_id"]["pid"]), s.get("username", ""), host))
    return out


class SambaResponder:
    def __init__(
        self,
        alerts: AlertWriter,
        reports_dir: str | Path,
        enabled: bool = True,
        protected_users: tuple[str, ...] = ("root",),
        run: Callable = subprocess.run,
    ):
        self.alerts = alerts
        self.reports_dir = Path(reports_dir)
        self.enabled = enabled
        self.protected_users = set(protected_users)
        self.run = run
        self.disabled_users: set[str] = set()

    # ------------------------------------------------------------- helpers
    def _cmd(self, *args: str) -> list[str]:
        prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
        return prefix + list(args)

    def _exec(self, *args: str):
        r = self.run(self._cmd(*args), capture_output=True, text=True, timeout=10)
        return r.returncode == 0, (r.stdout or "") + (r.stderr or "")

    def sessions(self) -> list[SmbSession]:
        ok, out = self._exec("smbstatus", "--json")
        if not ok:
            raise RuntimeError(f"smbstatus failed: {out.strip()}")
        return parse_sessions(out[out.index("{"):])

    # ---------------------------------------------------------------- main
    def respond(self, user: str | None, ip: str | None, score: int, details: dict | None = None) -> dict:
        t0 = time.monotonic()
        actions = []

        def step(name, ok, info=""):
            actions.append({"action": name, "ok": ok, "info": info.strip()[:300],
                            "at_ms": round((time.monotonic() - t0) * 1000)})
            (log.critical if ok else log.error)("RESPONSE %-16s %s %s", name, "OK" if ok else "FAILED", info.strip()[:120])

        if not self.enabled:
            step("none", True, "automatic response is disabled in the config (alert only)")
        else:
            # 1. disable the account so the client cannot reconnect
            if user and user not in self.protected_users:
                ok, out = self._exec("smbpasswd", "-d", user)
                step(f"disable {user}", ok, out)
                if ok:
                    self.disabled_users.add(user)
            elif user:
                step("disable", False, f"user '{user}' is protected, not disabled")

            # 2+3. end that client's sessions
            try:
                sessions = self.sessions()
                targets = [s for s in sessions if s.user == user] if user else \
                          [s for s in sessions if s.ip == ip]
                if not targets:
                    step("end sessions", True, "no open session found")
                for s in targets:
                    ok, out = self._exec("smbcontrol", str(s.pid), "shutdown")
                    step(f"end session pid {s.pid}", ok, f"{s.user}@{s.ip} {out}")
            except Exception as e:  # noqa: BLE001
                step("end sessions", False, str(e))

        took_ms = round((time.monotonic() - t0) * 1000)
        report = {
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "type": "ransomware",
            "user": user, "ip": ip, "score": score,
            "detection": details or {},
            "actions": actions,
            "response_ms": took_ms,
            "how_to_undo": f"python -m fsguard enable-user {user}" if user else None,
        }
        path = self._write_report(report)
        self.alerts.alert("response", "high",
                          f"Attacker {user or '?'}@{ip or '?'} cut off in {took_ms} ms",
                          user=user, ip=ip, response_ms=took_ms, report=str(path),
                          ok=all(a["ok"] for a in actions))
        return report

    def _write_report(self, report: dict) -> Path:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = self.reports_dir / f"incident-{stamp}-{report['user'] or 'unknown'}.json"
        path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        return path

    def enable_user(self, user: str) -> tuple[bool, str]:
        ok, out = self._exec("smbpasswd", "-e", user)
        if ok:
            self.disabled_users.discard(user)
        return ok, out.strip()
