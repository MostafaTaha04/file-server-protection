"""Create an EICAR test file:  python tools/make_eicar.py sandbox/share/test_virus.txt

Run it INSIDE WSL / Linux. On Windows, Defender will delete the file instantly
(which is actually a nice proof that EICAR works).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fsguard.eicar import eicar_bytes  # noqa: E402

target = Path(sys.argv[1] if len(sys.argv) > 1 else "sandbox/share/eicar_test.txt")
target.parent.mkdir(parents=True, exist_ok=True)
target.write_bytes(eicar_bytes())
print(f"EICAR test file written to {target}")
