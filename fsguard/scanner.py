"""Step 2a - Talk to the ClamAV daemon (clamd).

We write the tiny clamd protocol ourselves instead of using the old `clamd`
pip package (unmaintained since 2017). It is only ~40 lines and you learn
exactly what goes over the wire.

The protocol (TCP, port 3310):

    PING:      client sends  b"zPING\\0"        clamd answers b"PONG\\0"

    INSTREAM:  client sends  b"zINSTREAM\\0"
               then the file in chunks, each chunk prefixed by its length
               as a 4-byte big-endian number:   [len][bytes][len][bytes]...
               then a zero length to say "end": [0x00000000]
               clamd answers one of:
                   b"stream: OK\\0"                          -> clean
                   b"stream: Eicar-Test-Signature FOUND\\0"  -> infected
                   b"INSTREAM size limit exceeded. ERROR\\0" -> file too big

Why INSTREAM and not "SCAN /path"?  With SCAN, clamd opens the file itself,
so clamd's user needs read permission on every file in the share. With
INSTREAM *we* read the file and send the bytes, so permissions don't matter.
The leading "z" means "replies end with a NUL byte instead of a newline".
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

CHUNK_SIZE = 64 * 1024  # 64 KB per chunk


@dataclass(frozen=True)
class ScanResult:
    status: str                    # "clean" | "infected" | "error"
    signature: str | None = None   # virus name, e.g. "Eicar-Test-Signature"
    detail: str | None = None      # error text

    @property
    def infected(self) -> bool:
        return self.status == "infected"


class ClamdClient:
    def __init__(self, host: str = "127.0.0.1", port: int = 3310, timeout: float = 30.0):
        self.host, self.port, self.timeout = host, port, timeout

    def _connect(self) -> socket.socket:
        return socket.create_connection((self.host, self.port), timeout=self.timeout)

    @staticmethod
    def _recv_reply(sock: socket.socket) -> str:
        data = b""
        while not data.endswith(b"\0"):
            part = sock.recv(4096)
            if not part:          # clamd closed the connection
                break
            data += part
        return data.rstrip(b"\0").decode("utf-8", errors="replace").strip()

    def ping(self) -> bool:
        """True if clamd is up and answering."""
        try:
            with self._connect() as s:
                s.sendall(b"zPING\0")
                return self._recv_reply(s) == "PONG"
        except OSError:
            return False

    def scan_bytes(self, chunks) -> ScanResult:
        """Scan data given as an iterable of bytes chunks."""
        try:
            with self._connect() as s:
                s.sendall(b"zINSTREAM\0")
                try:
                    for chunk in chunks:
                        if chunk:
                            # "!I" = network byte order (big-endian), unsigned 4-byte int
                            s.sendall(struct.pack("!I", len(chunk)) + chunk)
                    s.sendall(struct.pack("!I", 0))
                except (BrokenPipeError, ConnectionResetError):
                    # clamd hangs up early when the stream is over StreamMaxLength;
                    # it has usually already sent its reason, so read it below.
                    pass
                reply = self._recv_reply(s)
        except OSError as e:
            return ScanResult("error", detail=f"cannot reach clamd at {self.host}:{self.port}: {e}")
        return self._parse(reply)

    def scan_file(self, path: str) -> ScanResult:
        """Read a file in 64 KB chunks and stream it to clamd."""
        try:
            f = open(path, "rb")
        except OSError as e:
            return ScanResult("error", detail=f"cannot read file: {e}")
        with f:
            return self.scan_bytes(iter(lambda: f.read(CHUNK_SIZE), b""))

    @staticmethod
    def _parse(reply: str) -> ScanResult:
        # reply looks like "stream: OK" or "stream: <Signature> FOUND"
        body = reply.split(":", 1)[1].strip() if reply.startswith("stream:") else reply
        if body == "OK":
            return ScanResult("clean")
        if body.endswith(" FOUND"):
            return ScanResult("infected", signature=body[: -len(" FOUND")])
        return ScanResult("error", detail=reply or "empty reply from clamd")
