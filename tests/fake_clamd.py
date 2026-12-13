"""A tiny fake clamd server for tests: speaks PING and INSTREAM, flags EICAR.

This lets the tests run anywhere, even without ClamAV installed.
"""

import socket
import struct
import threading

from fsguard.eicar import eicar_bytes


class FakeClamd:
    def __init__(self, max_stream: int = 10 * 1024 * 1024):
        self.max_stream = max_stream
        self.scans = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))   # port 0 = let the OS pick a free port
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self):
        self._stop = True
        self.sock.close()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _read_exact(conn, n):
        buf = b""
        while len(buf) < n:
            part = conn.recv(n - len(buf))
            if not part:
                raise ConnectionError
            buf += part
        return buf

    def _handle(self, conn):
        with conn:
            cmd = b""
            while not cmd.endswith(b"\0"):
                cmd += conn.recv(1)
            if cmd == b"zPING\0":
                conn.sendall(b"PONG\0")
                return
            if cmd != b"zINSTREAM\0":
                conn.sendall(b"UNKNOWN COMMAND\0")
                return
            data = b""
            while True:
                (size,) = struct.unpack("!I", self._read_exact(conn, 4))
                if size == 0:
                    break
                data += self._read_exact(conn, size)
                if len(data) > self.max_stream:
                    conn.sendall(b"INSTREAM size limit exceeded. ERROR\0")
                    return
            self.scans += 1
            if eicar_bytes() in data:
                conn.sendall(b"stream: Eicar-Test-Signature FOUND\0")
            else:
                conn.sendall(b"stream: OK\0")
