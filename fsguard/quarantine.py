"""Step 2b - Quarantine: move infected files somewhere nobody can reach them.

What happens to an infected file:
  1. It is MOVED (not copied) to the quarantine folder, renamed to
     "<timestamp>_<original name>.infected" so it can never be run by
     double-clicking, and its permissions are set to 0o600 (owner only).
  2. A small JSON "sidecar" file next to it remembers where it came from, so an
     admin can `release` it later if it was a false positive.
  3. A notice text file is left where the file was, so the user who uploaded it
     understands what happened instead of thinking the file just vanished.

The quarantine folder itself is chmod 0o700: only its owner (root, when the
service runs under systemd) can even list it. Samba users can't reach it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("fsguard")

NOTICE_SUFFIX = ".QUARANTINED.txt"


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class Quarantine:
    def __init__(self, directory: str | Path, retries: int = 5, retry_delay: float = 0.5):
        self.dir = Path(directory)
        self.retries = retries
        self.retry_delay = retry_delay
        self.dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.dir, 0o700)   # rwx for owner, nothing for group/others

    def isolate(self, path: str | Path, signature: str) -> Path | None:
        """Move an infected file into quarantine. Returns its new path, or None."""
        src = Path(path)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        dest = self.dir / f"{stamp}_{src.name}.infected"
        try:
            digest = sha256_file(src)
        except OSError:
            digest = None

        # Retry: on Windows (and sometimes on Samba) a file can still be locked by
        # the program that wrote it. Wait a bit and try again instead of giving up.
        for attempt in range(1, self.retries + 1):
            try:
                shutil.move(str(src), str(dest))
                break
            except FileNotFoundError:
                log.warning("File disappeared before quarantine: %s", src)
                return None
            except (PermissionError, BlockingIOError) as e:
                log.warning("Quarantine attempt %d/%d failed for %s: %s",
                            attempt, self.retries, src, e)
                time.sleep(self.retry_delay)
        else:  # the for-loop never hit "break"
            log.error("Could not quarantine %s after %d attempts", src, self.retries)
            return None

        if os.name == "posix":
            os.chmod(dest, 0o600)  # no execute bit, owner-only read/write

        meta = {
            "original_path": str(src),
            "signature": signature,
            "sha256": digest,
            "quarantined_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        Path(str(dest) + ".json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        self._leave_notice(src, signature)
        return dest

    @staticmethod
    def _leave_notice(src: Path, signature: str) -> None:
        notice = src.with_name(src.name + NOTICE_SUFFIX)
        try:
            notice.write_text(
                f"The file '{src.name}' was removed by the file server protection system.\n"
                f"Reason: malware detected ({signature}).\n"
                f"Time: {datetime.now():%Y-%m-%d %H:%M:%S}\n"
                "If you think this is a mistake, contact the administrator.\n",
                encoding="utf-8",
            )
        except OSError as e:
            log.warning("Could not write notice file %s: %s", notice, e)

    def list(self) -> list[dict]:
        """All quarantined files with their metadata (used by the CLI later)."""
        items = []
        for meta_file in sorted(self.dir.glob("*.infected.json")):
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            meta["id"] = meta_file.name[: -len(".json")]
            items.append(meta)
        return items

    # ---- allowlist: files an admin released as false positives ------------
    @property
    def _allow_file(self) -> Path:
        return self.dir / "allowlist.json"

    def allowlist(self) -> set[str]:
        try:
            return set(json.loads(self._allow_file.read_text(encoding="utf-8")))
        except (FileNotFoundError, ValueError):
            return set()

    def _allow(self, sha256: str | None) -> None:
        if sha256:
            allowed = self.allowlist() | {sha256}
            self._allow_file.write_text(json.dumps(sorted(allowed), indent=2), encoding="utf-8")

    def release(self, item_id: str) -> Path:
        """Put a quarantined file back where it came from (false positive).
        Its SHA-256 goes on the allowlist, so it is not quarantined again."""
        if "/" in item_id or "\\" in item_id or not item_id.endswith(".infected"):
            raise ValueError(f"invalid quarantine id {item_id!r}")
        stored = self.dir / item_id
        meta_file = Path(str(stored) + ".json")
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        self._allow(meta.get("sha256"))
        original = Path(meta["original_path"])
        shutil.move(str(stored), str(original))
        meta_file.unlink()
        notice = original.with_name(original.name + NOTICE_SUFFIX)
        notice.unlink(missing_ok=True)
        return original
