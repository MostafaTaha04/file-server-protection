"""Recover files from Samba's recycle bin (vfs_recycle) after an incident.

With `recycle:repository = .recycle/%U` and `recycle:keeptree = yes` a file that
alice deletes from <share>/docs/a.txt is moved to <share>/.recycle/alice/docs/a.txt.
`recover(user)` moves everything of that user back to where it was. A file whose
original place is taken again (someone made a new one) is left in the bin.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from fsguard.baseline import RECYCLE_DIR

_SAFE_USER = re.compile(r"^[A-Za-z0-9._-]+$")


def recover(folders, user: str) -> dict:
    if not _SAFE_USER.match(user) or user in (".", ".."):
        raise ValueError(f"invalid user name: {user!r}")
    restored, skipped = [], []
    for share in folders:
        bin_root = Path(share) / RECYCLE_DIR / user
        if not bin_root.is_dir():
            continue
        for root, _dirs, files in os.walk(bin_root):
            for name in files:
                src = Path(root) / name
                dest = Path(share) / src.relative_to(bin_root)
                if dest.exists():
                    skipped.append(str(dest))
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                os.replace(src, dest)
                restored.append(str(dest))
    return {"restored": len(restored), "skipped": skipped, "files": restored[:20]}
