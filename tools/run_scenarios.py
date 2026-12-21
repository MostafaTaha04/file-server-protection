"""Scenario tests (Step 6): run the 5 attack/normal scenarios from the work plan
N times each against the REAL lab (Samba + ClamAV + fsguard) and write a
results table with detection rate and false alarms.

    python tools/run_scenarios.py --config config/config.wsl.json [--runs 3]
                                  [--only ransomware,mass_delete]

Needs: clamd running (tools/start_clamd.sh), Samba on --smb-port with the
alice/mallory lab users, the Samba audit log, and the sudoers line from
deploy/sudoers-fsguard. Do NOT run fsguard yourself: this script starts its own
fresh copy for every run (own baseline, alerts, quarantine) so runs don't
influence each other, and stops it again.

Every scenario plays the client side over SMB, like a Windows PC would:
  infected_upload   alice uploads the EICAR test file (+ a clean file)
  ransomware        mallory runs the simulator on 100 documents
  after_hours       alice edits a file in the read-only folder outside working hours
  mass_delete       mallory deletes 100 files as fast as possible
  normal_workload   alice works normally for ~15 s: edits with autosave, new files,
                    a zip and a photo (high entropy!), renames, deletes
Results: results/scenarios.json (every run) and results/scenarios.md (table).
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fsguard import control                         # noqa: E402
from fsguard.config import load_config               # noqa: E402
from fsguard.eicar import eicar_bytes                # noqa: E402
from fsguard.scanner import ClamdClient              # noqa: E402

WORK = "_scenarios"          # folder inside the share used by the tests
# own simulator key, so your tools/.simulator_key (for your manual tests) is kept
os.environ["FSGUARD_SIM_KEY"] = os.path.join(tempfile.gettempdir(), "fsguard-scenarios.key")
BAD_KINDS = {"malware", "policy", "ransomware", "response", "scan_error"}


# ----------------------------------------------------------------- SMB client
class Client:
    """One Samba user. Each user gets its own connection cache, so alice and
    mallory really are two separate SMB sessions (like two PCs)."""

    def __init__(self, host, port, share, user, password):
        import smbclient
        self.smb, self.cache = smbclient, {}
        self.kw = dict(username=user, password=password, port=port, connection_cache=self.cache)
        self.unc = f"\\\\{host}\\{share}"
        smbclient.register_session(host, **self.kw)

    def p(self, rel): return self.unc + "\\" + rel.replace("/", "\\")

    def write(self, rel, data: bytes):
        with self.smb.open_file(self.p(rel), mode="wb", **self.kw) as f:
            f.write(data)

    def read(self, rel) -> bytes:
        with self.smb.open_file(self.p(rel), mode="rb", **self.kw) as f:
            return f.read()

    def rename(self, a, b): self.smb.rename(self.p(a), self.p(b), **self.kw)
    def remove(self, rel): self.smb.remove(self.p(rel), **self.kw)

    def close(self):
        from smbclient import reset_connection_cache
        try:
            reset_connection_cache(connection_cache=self.cache)
        except Exception:
            pass


# ----------------------------------------------------------- fsguard per run
class Guard:
    """Starts a fresh fsguard with its own temporary state and stops it."""

    def __init__(self, base_cfg: dict, tmp: Path, hours=("00:00", "23:59")):
        cfg = json.loads(json.dumps(base_cfg))
        cfg.update(quarantine_dir=str(tmp / "quarantine"), database_path=str(tmp / "baseline.db"),
                   alerts_file=str(tmp / "alerts.jsonl"), log_file=str(tmp / "fsguard.log"),
                   reports_dir=str(tmp / "incidents"), control_socket=str(tmp / "fsguard.sock"),
                   working_hours={"start": hours[0], "end": hours[1]})
        cfg.setdefault("ransomware", {}).update(canaries=False, auto_response=True)
        self.cfg_path = tmp / "config.json"
        self.cfg_path.write_text(json.dumps(cfg, indent=1))
        self.tmp, self.sock = tmp, tmp / "fsguard.sock"
        self.alerts_file = tmp / "alerts.jsonl"

    def __enter__(self):
        self.out = open(self.tmp / "stdout.txt", "w")
        self.proc = subprocess.Popen([sys.executable, "-m", "fsguard", "--config", str(self.cfg_path), "start"],
                                     cwd=ROOT, stdout=self.out, stderr=subprocess.STDOUT)
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("fsguard exited:\n" + (self.tmp / "stdout.txt").read_text()[-2000:])
            try:
                control.call(self.sock, "status")
                return self
            except (ConnectionError, OSError):
                time.sleep(0.2)
        raise RuntimeError("fsguard did not start in 30 s")

    def __exit__(self, *exc):
        self.proc.send_signal(signal.SIGINT)
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.out.close()

    def status(self): return control.call(self.sock, "status")

    def alerts(self) -> list[dict]:
        if not self.alerts_file.exists():
            return []
        return [json.loads(l) for l in self.alerts_file.read_text().splitlines() if l.strip()]

    def wait_for(self, pred, timeout=5.0):
        """Poll the alerts until pred(alert) matches. Returns (alert, seconds) or (None, None)."""
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < timeout:
            for a in self.alerts():
                if pred(a):
                    return a, time.perf_counter() - t0
            time.sleep(0.02)
        return None, None

    def settle(self, quiet=1.5, timeout=15):
        """Wait until no new alerts and no new processed files for `quiet` seconds."""
        last, since, t0 = None, time.time(), time.time()
        while time.time() - t0 < timeout:
            s = self.status()
            now = (len(self.alerts()), s["files"]["processed"])
            if now != last:
                last, since = now, time.time()
            elif time.time() - since >= quiet:
                return
            time.sleep(0.2)


# ------------------------------------------------------------------ helpers
def doc(i: int) -> bytes:
    words = "invoice report meeting budget client contract summary plan salary review".split()
    rnd = random.Random(i)
    return (" ".join(rnd.choice(words) for _ in range(400)) + "\n").encode()


def unexpected(alerts, allowed_kinds) -> list[dict]:
    """Alerts that should not have happened in this scenario (= false alarms)."""
    return [a for a in alerts if a["kind"] in BAD_KINDS and a["kind"] not in allowed_kinds]


def enable(g: Guard, user: str):
    try:
        control.call(g.sock, "enable_user", user=user)
    except Exception:
        subprocess.run(["sudo", "-n", "smbpasswd", "-e", user], capture_output=True)


# ---------------------------------------------------------------- scenarios
# Each one: setup(share_dir) runs while fsguard is OFF (files become baseline),
# play(ctx) runs while fsguard watches, and returns a result dict.

def s_infected_upload(ctx):
    alice = ctx.client("alice")
    ctx.guard.settle(quiet=0.5)
    alice.write(f"{WORK}/clean_report.txt", doc(1))
    alice.write(f"{WORK}/invoice_2026.com", eicar_bytes())   # what a user would upload
    t_end = time.perf_counter()
    a, waited = ctx.guard.wait_for(lambda a: a["kind"] == "malware")
    ctx.guard.settle()
    gone = not (ctx.share / WORK / "invoice_2026.com").exists()
    clean_kept = (ctx.share / WORK / "clean_report.txt").exists()
    ok = bool(a) and gone and clean_kept
    return dict(passed=ok, detected=bool(a), quarantined=gone, clean_file_kept=clean_kept,
                write_to_quarantine_ms=a.get("write_to_quarantine_ms") if a else None,
                seen_by_client_ms=round((time.perf_counter() - t_end) * 1000) if a else None,
                signature=a.get("signature") if a else None,
                false_alarms=unexpected(ctx.guard.alerts(), {"malware"}))


def s_ransomware_setup(share):
    d = share / WORK / "docs"
    d.mkdir(parents=True)
    subprocess.run([sys.executable, str(ROOT / "tools/simulate_ransomware.py"), "prepare", str(d), "--files", "100"],
                   check=True, capture_output=True)


def s_ransomware(ctx):
    url = f"smb://mallory:{ctx.args.password}@{ctx.args.smb_host}:{ctx.args.smb_port}/{ctx.args.share}/{WORK}/docs"
    r = subprocess.run([sys.executable, str(ROOT / "tools/simulate_ransomware.py"), "attack", url],
                       capture_output=True, text=True, timeout=120)
    m = re.search(r"Encrypted (\d+)/(\d+)", r.stdout)
    enc, total = (int(m.group(1)), int(m.group(2))) if m else (None, None)
    alarm, _ = ctx.guard.wait_for(lambda a: a["kind"] == "ransomware", 2)
    resp, _ = ctx.guard.wait_for(lambda a: a["kind"] == "response", 3)
    ctx.guard.settle()
    reports = list((ctx.guard.tmp / "incidents").glob("incident-*.json"))
    pct = 100 * enc / total if total else 100
    ok = bool(alarm and resp and resp.get("ok") and resp.get("response_ms", 1e9) < 2000
              and reports and pct < 10)
    enable(ctx.guard, "mallory")
    return dict(passed=ok, detected=bool(alarm), files_encrypted=enc, files_total=total,
                percent_encrypted=round(pct, 1), cut_off=bool(resp and resp.get("ok")),
                response_ms=resp.get("response_ms") if resp else None,
                incident_report=bool(reports), attacker_output=r.stdout.strip().splitlines()[-1:],
                false_alarms=unexpected(ctx.guard.alerts(), {"ransomware", "response"}))


def s_after_hours_setup(share, protected_rel):
    p = share / protected_rel
    p.mkdir(parents=True, exist_ok=True)
    (p / "salaries_2026.txt").write_bytes(doc(7))


def s_after_hours(ctx):
    rel = f"{ctx.protected_rel}/salaries_2026.txt"
    alice = ctx.client("alice")
    alice.write(rel, alice.read(rel) + b"\nalice: +20% for me\n")
    path = str(ctx.share / rel)
    a, waited = ctx.guard.wait_for(lambda a: a["kind"] == "policy" and a.get("path") == path)
    ctx.guard.settle()
    rules = {x.get("rule") for x in ctx.guard.alerts() if x["kind"] == "policy" and x.get("path") == path}
    who = next((x.get("user") for x in ctx.guard.alerts() if x["kind"] == "policy" and x.get("user")), None)
    ok = {"after_hours", "read_only"} <= rules and who == "alice"
    return dict(passed=ok, detected=bool(a), rules=sorted(rules), user=who,
                detect_ms=round(waited * 1000) if waited else None,
                false_alarms=unexpected(ctx.guard.alerts(), {"policy"}))


def s_mass_delete_setup(share):
    d = share / WORK / "old_projects"
    d.mkdir(parents=True)
    for i in range(100):
        (d / f"project_{i:03}.txt").write_bytes(doc(i))


def s_mass_delete(ctx):
    mallory = ctx.client("mallory")
    deleted, err = 0, None
    for i in range(100):
        try:
            mallory.remove(f"{WORK}/old_projects/project_{i:03}.txt")
            deleted += 1
        except Exception as e:                       # cut off by fsguard
            err = type(e).__name__
            break
    alarm, _ = ctx.guard.wait_for(lambda a: a["kind"] == "ransomware", 2)
    resp, _ = ctx.guard.wait_for(lambda a: a["kind"] == "response", 3)
    ctx.guard.settle()
    # With Samba's recycle module (docs/samba-wsl-setup.md) a delete is a move
    # into .recycle/<user>/..., so the files can be put back.
    bin_dir = ctx.share / ".recycle" / "mallory" / WORK / "old_projects"
    recoverable = len(list(bin_dir.glob("*.txt"))) if bin_dir.exists() else 0
    ok = bool(alarm and resp and resp.get("ok") and resp.get("response_ms", 1e9) < 2000
              and recoverable == deleted)
    enable(ctx.guard, "mallory")
    return dict(passed=ok, detected=bool(alarm), files_deleted=deleted, recoverable=recoverable,
                stopped_by=err,
                response_ms=resp.get("response_ms") if resp else None,
                false_alarms=unexpected(ctx.guard.alerts(), {"ransomware", "response"}))


def s_normal_setup(share):
    d = share / WORK / "office"
    d.mkdir(parents=True)
    for i in range(20):
        (d / f"document_{i:02}.docx").write_bytes(doc(100 + i))


def s_normal(ctx):
    """A busy but normal user: ~45 actions in ~15 s."""
    alice, rnd, peak = ctx.client("alice"), random.Random(ctx.run), 0
    o = f"{WORK}/office"

    def act(fn, *a):
        nonlocal peak
        fn(*a)
        time.sleep(rnd.uniform(0.15, 0.5))
        for c in ctx.guard.status()["active_clients"]:
            peak = max(peak, c["score"])

    for i in range(8):                               # edit 8 docs, autosave each 3 times
        for v in range(3):
            act(alice.write, f"{o}/document_{i:02}.docx", doc(100 + i) + f"edit {v}\n".encode())
    for i in range(5):                               # new documents
        act(alice.write, f"{o}/new_note_{i}.docx", doc(200 + i))
    act(alice.write, f"{o}/photos.zip", os.urandom(200_000))      # compressed: high entropy, normal
    act(alice.write, f"{o}/IMG_2041.jpg", os.urandom(150_000))
    act(alice.rename, f"{o}/new_note_0.docx", f"{o}/meeting_notes.docx")
    act(alice.rename, f"{o}/new_note_1.docx", f"{o}/plan_2027.docx")
    act(alice.remove, f"{o}/new_note_2.docx")
    act(alice.remove, f"{o}/document_19.docx")
    ctx.guard.settle()
    fa = unexpected(ctx.guard.alerts(), set())
    return dict(passed=not fa, actions=29 + 6, peak_score=peak,
                threshold=ctx.base_cfg.get("ransomware", {}).get("score_threshold", 100),
                false_alarms=fa)


SCENARIOS = {
    "infected_upload": ("Infected upload (EICAR)", None, s_infected_upload, "quarantined, clean file kept"),
    "ransomware": ("Ransomware simulation", s_ransomware_setup, s_ransomware,
                   "stopped before 10% encrypted, cut off < 2 s, incident report"),
    "after_hours": ("After-hours edit, protected folder", "after_hours", s_after_hours,
                    "after_hours + read_only alerts, attributed to alice"),
    "mass_delete": ("Mass delete", s_mass_delete_setup, s_mass_delete,
                    "alarm + attacker cut off < 2 s, every deleted file in the recycle bin"),
    "normal_workload": ("Normal office workload", s_normal_setup, s_normal, "zero alerts"),
}


class Ctx:
    def __init__(self, **kw): self.__dict__.update(kw); self._clients = []

    def client(self, user):
        c = Client(self.args.smb_host, self.args.smb_port, self.args.share, user, self.args.password)
        self._clients.append(c)
        return c

    def close(self):
        for c in self._clients:
            c.close()


def hours_excluding_now():
    """A working-hours window that does NOT contain the current time."""
    return ("13:00", "14:00") if datetime.now().hour < 12 else ("01:00", "02:00")


# ---------------------------------------------------------------------- main
def run_one(name, run, args, base_cfg, share, protected_rel):
    title, setup, play, _ = SCENARIOS[name]
    shutil.rmtree(share / WORK, ignore_errors=True)
    shutil.rmtree(share / ".recycle" / "mallory" / WORK, ignore_errors=True)
    (share / protected_rel / "salaries_2026.txt").unlink(missing_ok=True)
    (share / WORK).mkdir(parents=True, exist_ok=True)
    if setup == "after_hours":
        s_after_hours_setup(share, protected_rel)
    elif setup:
        setup(share)
    tmp = Path(tempfile.mkdtemp(prefix=f"fsg-{name}-{run}-"))
    hours = hours_excluding_now() if name == "after_hours" else ("00:00", "23:59")
    t0 = time.time()
    try:
        with Guard(base_cfg, tmp, hours) as g:
            ctx = Ctx(guard=g, args=args, run=run, share=share, base_cfg=base_cfg,
                      protected_rel=protected_rel)
            try:
                res = play(ctx)
            finally:
                ctx.close()
    except Exception as e:                           # a crash is a FAILED run, not a skipped one
        res = dict(passed=False, error=f"{type(e).__name__}: {e}", false_alarms=[])
    res.update(scenario=name, run=run, seconds=round(time.time() - t0, 1), state_dir=str(tmp))
    res["false_alarms"] = [f"{a['kind']}: {a['message']}" for a in res["false_alarms"]]
    return res


def summarize(results, runs):
    rows = []
    for name, (title, _, _, criterion) in SCENARIOS.items():
        rs = [r for r in results if r["scenario"] == name]
        if not rs:
            continue
        passed = sum(r["passed"] for r in rs)
        fa = sum(len(r["false_alarms"]) for r in rs)

        def med(key):
            v = [r[key] for r in rs if r.get(key) is not None]
            return statistics.median(v) if v else None

        if name == "infected_upload":
            m = f"write→quarantine median {med('write_to_quarantine_ms')} ms"
        elif name == "ransomware":
            m = (f"encrypted {', '.join(str(r.get('files_encrypted')) for r in rs)} of 100; "
                 f"cut off median {med('response_ms')} ms")
        elif name == "after_hours":
            m = f"detected median {med('detect_ms')} ms after the save"
        elif name == "mass_delete":
            m = (f"deleted {', '.join(str(r.get('files_deleted')) for r in rs)} of 100, "
                 f"recoverable {', '.join(str(r.get('recoverable')) for r in rs)}; "
                 f"cut off median {med('response_ms')} ms")
        else:
            m = f"peak risk score {max(r.get('peak_score', 0) for r in rs)} (alarm at 100)"
        rows.append((title, criterion, f"{passed}/{len(rs)}", f"{100 * passed / len(rs):.0f}%", fa, m))
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default="config/config.wsl.json")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--only", help="comma separated scenario names")
    ap.add_argument("--smb-host", default="127.0.0.1")
    ap.add_argument("--smb-port", type=int, default=4445)
    ap.add_argument("--share", default="share")
    ap.add_argument("--password", default="Passw0rd!", help="lab password of alice and mallory")
    ap.add_argument("--out", default=str(ROOT / "results"))
    args = ap.parse_args()

    base_cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    cfg = load_config(args.config)
    share = Path(cfg.watched_folders[0])
    protected_rel = os.path.relpath(cfg.read_only_folders[0], share) if cfg.read_only_folders else "protected"

    if not ClamdClient(cfg.clamd_host, cfg.clamd_port).ping():
        sys.exit(f"clamd is not answering on {cfg.clamd_host}:{cfg.clamd_port}: run tools/start_clamd.sh")
    try:
        control.call(cfg.control_socket, "status")
        sys.exit("fsguard is already running: stop it first (this script starts its own)")
    except ConnectionError:
        pass

    names = args.only.split(",") if args.only else list(SCENARIOS)
    results = []
    for run in range(1, args.runs + 1):              # round-robin: scenario A1 B1 C1 ... A2 B2 ...
        for name in names:
            print(f"[{name} #{run}] ...", end=" ", flush=True)
            r = run_one(name, run, args, base_cfg, share, protected_rel)
            results.append(r)
            extra = r.get("error") or ", ".join(f"{k}={r[k]}" for k in
                    ("files_encrypted", "files_deleted", "recoverable", "response_ms", "write_to_quarantine_ms",
                     "detect_ms", "peak_score") if r.get(k) is not None)
            print(("PASS" if r["passed"] else "FAIL"), extra,
                  f"false alarms: {len(r['false_alarms'])}" if r["false_alarms"] else "")
    shutil.rmtree(share / WORK, ignore_errors=True)

    out = Path(args.out)
    out.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    (out / "scenarios.json").write_text(json.dumps({"run_at": stamp, "results": results}, indent=1))
    rows = summarize(results, args.runs)
    md = [f"# Scenario results ({stamp}, {args.runs} runs each)", "",
          "| Scenario | Pass criterion | Passed | Detection rate | False alarms | Measured |",
          "|---|---|---|---|---|---|"]
    md += [f"| {a} | {b} | {c} | {d} | {e} | {f} |" for a, b, c, d, e, f in rows]
    fails = [r for r in results if not r["passed"]]
    md += ["", f"Failed runs: {len(fails)}" + ("" if not fails else "")]
    for r in fails:
        md.append(f"- {r['scenario']} #{r['run']}: " + (r.get("error") or json.dumps(
            {k: v for k, v in r.items() if k not in ("state_dir",)})))
    md += ["", "Raw data for every run: `scenarios.json`. Generated by `tools/run_scenarios.py`."]
    (out / "scenarios.md").write_text("\n".join(md) + "\n")
    print("\n" + "\n".join(md))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
