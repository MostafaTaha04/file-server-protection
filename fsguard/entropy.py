"""Shannon entropy: how "random" a file's bytes look, from 0.0 to 8.0 bits per byte.

    entropy = - sum over every byte value b of  p(b) * log2(p(b))

where p(b) is how often byte value b appears. Examples:
    a file of only "AAAA..."        -> 0.0   (completely predictable)
    English text                    -> ~4.5
    program files                   -> ~5-6
    zip / jpeg / mp4 (compressed)   -> ~7.9
    ENCRYPTED data                  -> ~8.0  (looks perfectly random)

Ransomware encrypts files, so a document whose entropy jumps from ~4.5 to ~8.0 is
a strong warning sign. A .zip that was ALREADY ~7.9 tells us nothing - that is
why we compare against the baseline instead of using a fixed threshold.
"""

from __future__ import annotations

import math
from collections import Counter

SAMPLE_SIZE = 64 * 1024  # only read the first 64 KB: fast, and enough to tell


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return -sum((n / total) * math.log2(n / total) for n in Counter(data).values())


def file_entropy(path: str, sample_size: int = SAMPLE_SIZE) -> float:
    with open(path, "rb") as f:
        return shannon_entropy(f.read(sample_size))
