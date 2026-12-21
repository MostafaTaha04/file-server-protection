"""Ransomware SIMULATOR for testing fsguard in the lab. Never use outside the lab.

It only works on a folder that it prepared itself (it checks for a marker file),
and it saves the key so everything can be restored.

    python tools/simulate_ransomware.py prepare <folder> [--files 100]
        create <folder> with realistic dummy documents + the marker file
    python tools/simulate_ransomware.py attack <folder> [--delay 0.05] [--no-rename]
        encrypt every document (Fernet/AES) and rename it to *.locked,
        like real ransomware; stops early if the files disappear / access is denied
    python tools/simulate_ransomware.py restore <folder>
        decrypt everything back with the saved key
    python tools/simulate_ransomware.py report <folder>
        how many files were encrypted before fsguard stopped us

<folder> can be a local path, a mapped drive on the Windows client (Z:\\test),
or a Samba share via the network: smb://user:password@host:port/share/test
(the smb:// form needs `pip install smbprotocol`).
"""

from __future__ import annotations

import argparse
import os
import random
import sys
import time

import base64

from cryptography.fernet import Fernet

MARKER = "FSGUARD_TEST_FOLDER.txt"
KEYFILE = os.environ.get("FSGUARD_SIM_KEY") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), ".simulator_key")   # run_scenarios.py uses its own key
WORDS = ("invoice report meeting budget project client contract summary plan "
         "salary schedule review notes proposal order customer quarterly").split()


# ---------------------------------------------------------------- file access
class LocalFS:
    def __init__(self, root): self.root = root
    def join(self, *p): return os.path.join(self.root, *p)
    def makedirs(self): os.makedirs(self.root, exist_ok=True)
    def listdir(self): return sorted(os.listdir(self.root))
    def exists(self, p): return os.path.exists(p)
    def read(self, p):
        with open(p, "rb") as f: return f.read()
    def write(self, p, data):
        with open(p, "wb") as f: f.write(data)
    def rename(self, a, b): os.rename(a, b)


class SmbFS(LocalFS):
    """Same interface, but over SMB using the smbprotocol package."""
    def __init__(self, url):
        import smbclient                                         # pip install smbprotocol
        from urllib.parse import unquote, urlparse
        u = urlparse(url)
        self.smb = smbclient
        # every call must carry the same login + port, or smbclient opens a new session on 445
        self.kw = dict(username=unquote(u.username or ""), password=unquote(u.password or ""),
                       port=u.port or 445)
        smbclient.register_session(u.hostname, **self.kw)
        self.root = "\\\\" + u.hostname + u.path.replace("/", "\\")
    def join(self, *p): return "\\".join([self.root, *p])
    def makedirs(self): self.smb.makedirs(self.root, exist_ok=True, **self.kw)
    def listdir(self): return sorted(self.smb.listdir(self.root, **self.kw))
    def exists(self, p):
        try: self.smb.stat(p, **self.kw); return True
        except OSError: return False
    def read(self, p):
        with self.smb.open_file(p, mode="rb", **self.kw) as f: return f.read()
    def write(self, p, data):
        with self.smb.open_file(p, mode="wb", **self.kw) as f: f.write(data)
    def rename(self, a, b): self.smb.rename(a, b, **self.kw)


def open_fs(target: str):
    return SmbFS(target) if target.startswith("smb://") else LocalFS(target)


def dummy_document(i: int) -> bytes:
    rnd = random.Random(i)
    lines = [" ".join(rnd.choice(WORDS) for _ in range(12)).capitalize() + "." for _ in range(200)]
    return ("\n".join(lines)).encode()


def documents(fs):
    # like real ransomware: every file in the folder, whatever its type
    return [n for n in fs.listdir() if n != MARKER and not n.endswith(".locked")]


# ------------------------------------------------------------------- commands
def prepare(fs, n):
    fs.makedirs()
    fs.write(fs.join(MARKER), b"Test folder for the fsguard ransomware simulator.\n")
    for i in range(n):
        fs.write(fs.join(f"{random.Random(i).choice(WORDS)}_{i:03}.txt"), dummy_document(i))
    print(f"Prepared {n} documents.")


def attack(fs, delay, rename):
    if not fs.exists(fs.join(MARKER)):
        sys.exit("Refusing: this folder was not created with 'prepare' (no marker file).")
    if not os.path.exists(KEYFILE):
        with open(KEYFILE, "wb") as f: f.write(Fernet.generate_key())
    fernet = Fernet(open(KEYFILE, "rb").read())
    docs = documents(fs)
    done, start = 0, time.monotonic()
    for name in docs:
        p = fs.join(name)
        try:
            data = fs.read(p)
            # Fernet returns base64 TEXT; real ransomware writes raw bytes, so decode it
            fs.write(p, base64.urlsafe_b64decode(fernet.encrypt(data)))
            if rename:
                fs.rename(p, p + ".locked")
            done += 1
            print(f"  encrypted {name}")
        except OSError as e:
            print(f"\n*** Stopped after {done} files: {e}")
            break
        time.sleep(delay)
    took = time.monotonic() - start
    print(f"\nEncrypted {done}/{len(docs)} files ({100 * done / max(len(docs), 1):.0f}%) in {took:.1f}s")


def restore(fs):
    fernet = Fernet(open(KEYFILE, "rb").read())
    n = 0
    for name in fs.listdir():
        if name == MARKER:
            continue
        p = fs.join(name)
        try:
            data = fernet.decrypt(base64.urlsafe_b64encode(fs.read(p)))
        except Exception:
            continue                                  # not encrypted
        fs.write(p, data)
        if name.endswith(".locked"):
            fs.rename(p, p[: -len(".locked")])
        n += 1
    print(f"Restored {n} files.")


def report(fs):
    names = [n for n in fs.listdir() if n != MARKER]
    locked = [n for n in names if n.endswith(".locked")]
    print(f"{len(locked)} of {len(names)} files are encrypted ({100 * len(locked) / max(len(names), 1):.0f}%)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["prepare", "attack", "restore", "report"])
    ap.add_argument("folder")
    ap.add_argument("--files", type=int, default=100)
    ap.add_argument("--delay", type=float, default=0.05, help="seconds between files")
    ap.add_argument("--no-rename", action="store_true", help="encrypt in place, keep the names")
    a = ap.parse_args()
    fs = open_fs(a.folder)
    {"prepare": lambda: prepare(fs, a.files),
     "attack": lambda: attack(fs, a.delay, not a.no_rename),
     "restore": lambda: restore(fs),
     "report": lambda: report(fs)}[a.command]()


if __name__ == "__main__":
    main()
