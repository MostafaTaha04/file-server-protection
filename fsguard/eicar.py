"""The EICAR test "virus".

EICAR is a harmless 68-byte text that every antivirus agrees to detect, so you
can test detection without real malware. We build it from pieces at runtime,
because if the whole string sat in this source file, Windows Defender would
quarantine our own code file!
"""

_PARTS = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS", "-TEST-FILE!$H+H*"]


def eicar_bytes() -> bytes:
    return "".join(_PARTS).encode("ascii")
