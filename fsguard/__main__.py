"""Command line interface:  python -m fsguard [--config FILE] <command>

    start [--scan]          run the service (in the foreground; systemd runs this)
    add <folder> [--read-only]   add a folder to the config
    list                    show the watched and read-only folders
    status                  ask the running service how it is doing
    alerts [-n 20] [--kind ransomware]   show the latest alerts
    quarantine              list quarantined files
    release <id>            restore a quarantined file (false positive)
    enable-user <user>      re-enable a Samba account after an incident
    recover <user>          put back the files this user deleted (Samba recycle bin)

`status`, `quarantine`, `release`, `enable-user` and `recover` talk to the running service
through its control socket; the others work on the files directly.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from fsguard import control
from fsguard.config import ConfigError, load_config
from fsguard.log import setup_logging

# colors for the terminal
C = {"critical": "\033[1;41m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m",
     "ok": "\033[32m", "bold": "\033[1m", "dim": "\033[90m", "end": "\033[0m"}
if not sys.stdout.isatty():
    C = {k: "" for k in C}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fsguard", description="File server protection service")
    p.add_argument("--config", default="config/config.json", help="path to the JSON config")
    sub = p.add_subparsers(dest="command")
    s = sub.add_parser("start", help="run the service")
    s.add_argument("--scan", action="store_true", help="also scan all existing files")
    a = sub.add_parser("add", help="add a folder to watch")
    a.add_argument("folder")
    a.add_argument("--read-only", action="store_true", help="also mark it read-only")
    sub.add_parser("list", help="list watched folders")
    sub.add_parser("status", help="status of the running service")
    al = sub.add_parser("alerts", help="show recent alerts")
    al.add_argument("-n", type=int, default=20)
    al.add_argument("--kind")
    sub.add_parser("quarantine", help="list quarantined files")
    r = sub.add_parser("release", help="restore a quarantined file")
    r.add_argument("id")
    e = sub.add_parser("enable-user", help="re-enable a Samba account")
    e.add_argument("user")
    rc = sub.add_parser("recover", help="restore a user's deleted files from the recycle bin")
    rc.add_argument("user")
    return p


# ------------------------------------------------------------------ commands
def cmd_start(cfg, args) -> int:
    from fsguard.service import Service    # imported here: only `start` needs it
    log = setup_logging(cfg.log_file)
    svc = Service(cfg)
    svc.start(initial_scan=getattr(args, "scan", False))
    log.info("fsguard running. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log.info("Stopping...")
    finally:
        svc.stop()
        log.info("Stopped. Stats: %s", svc.monitor.stats)
    return 0


def cmd_add(cfg, args) -> int:
    path = Path(args.config)
    raw = json.loads(path.read_text(encoding="utf-8"))
    folder = str(Path(args.folder).expanduser().resolve())
    key = "read_only_folders" if args.read_only else "watched_folders"
    if folder in raw.setdefault(key, []):
        print(f"{folder} is already in {key}")
        return 0
    raw[key].append(folder)
    path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    print(f"{C['ok']}Added{C['end']} {folder} to {key}. Restart fsguard to apply.")
    return 0


def cmd_list(cfg, args) -> int:
    print(f"{C['bold']}Watched folders{C['end']}")
    for f in cfg.watched_folders:
        print(f"  {f}  {'(missing!)' if not f.exists() else ''}")
    print(f"{C['bold']}Read-only folders{C['end']}")
    for f in cfg.read_only_folders:
        print(f"  {f}")
    return 0


def cmd_status(cfg, args) -> int:
    st = control.call(cfg.control_socket, "status")
    yes = lambda b: f"{C['ok']}yes{C['end']}" if b else f"{C['high']}NO{C['end']}"
    print(f"{C['bold']}fsguard is running{C['end']} (up {st['uptime_s']} s)")
    print(f"  watching        {', '.join(st['watching'])}")
    print(f"  ClamAV          {yes(st['clamd'])}")
    print(f"  Samba audit log {yes(st['samba_audit'])}")
    print(f"  auto response   {yes(st['auto_response'])}")
    f = st["files"]
    print(f"  files           {f['processed']} processed, {f['errors']} errors, "
          f"{st['baseline_files']} in baseline, {st['quarantined']} quarantined")
    print(f"  alerts          " + (", ".join(f"{k}: {v}" for k, v in st["alerts"].items()) or "none"))
    if st["active_clients"]:
        print(f"  risk scores     (alarm at {st['threshold']})")
        for c in st["active_clients"]:
            print(f"    {c['user'] or '?'}@{c['ip'] or '?'}: {c['score']}")
    if st["disabled_users"]:
        print(f"  {C['high']}disabled users  {', '.join(st['disabled_users'])}{C['end']}"
              f"  (fsguard enable-user <name>)")
    return 0


def cmd_alerts(cfg, args) -> int:
    try:
        lines = cfg.alerts_file.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        print("No alerts yet.")
        return 0
    rows = [json.loads(l) for l in lines]
    if args.kind:
        rows = [r for r in rows if r.get("kind") == args.kind]
    for r in rows[-args.n:]:
        color = C.get(r.get("severity"), "")
        who = "@".join(x for x in (r.get("user"), r.get("ip")) if x)
        where = " by ".join(x for x in (r.get("path"), who) if x)
        print(f"{C['dim']}{r['time']}{C['end']} {color}{r['severity']:>8}{C['end']} "
              f"{r['kind']:<10} {r['message']}  {C['dim']}{where}{C['end']}")
    return 0


def cmd_quarantine(cfg, args) -> int:
    items = control.call(cfg.control_socket, "quarantine")
    if not items:
        print("Quarantine is empty.")
    for it in items:
        print(f"{it['id']}\n    {it['signature']}  from {it['original_path']}  at {it['quarantined_at']}")
    return 0


def cmd_release(cfg, args) -> int:
    path = control.call(cfg.control_socket, "release", item_id=args.id)
    print(f"{C['ok']}Released{C['end']} -> {path} (its hash is now on the allowlist)")
    return 0


def cmd_enable_user(cfg, args) -> int:
    control.call(cfg.control_socket, "enable_user", user=args.user)
    print(f"{C['ok']}Samba account '{args.user}' is enabled again.{C['end']}")
    return 0


def cmd_recover(cfg, args) -> int:
    out = control.call(cfg.control_socket, "recover", user=args.user)
    print(f"{C['ok']}Recovered {out['restored']} files{C['end']} deleted by {args.user}.")
    if out["skipped"]:
        print(f"  {len(out['skipped'])} left in the bin (a new file has the same name), e.g. {out['skipped'][0]}")
    return 0


COMMANDS = {"start": cmd_start, "add": cmd_add, "list": cmd_list, "status": cmd_status,
            "alerts": cmd_alerts, "quarantine": cmd_quarantine, "release": cmd_release,
            "enable-user": cmd_enable_user, "recover": cmd_recover}


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        print(f"Config error: {e}", file=sys.stderr)
        return 2
    try:
        return COMMANDS[args.command or "start"](cfg, args)
    except (ConnectionError, RuntimeError) as e:
        print(f"{C['high']}Error:{C['end']} {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
