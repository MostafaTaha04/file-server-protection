"""Step 5b - Control socket: how the CLI talks to the running service.

The service listens on a UNIX domain socket (a special file, e.g.
/run/fsguard/fsguard.sock). It works like a TCP socket but only inside this
machine, and normal file permissions decide who may connect - so no network
port is opened and no password is needed.

Protocol: the client sends ONE line of JSON, the server answers ONE line of JSON.
    -> {"cmd": "status"}
    <- {"ok": true, "result": {...}}
"""

from __future__ import annotations

import json
import logging
import os
import socket
import threading
from pathlib import Path
from typing import Callable

log = logging.getLogger("fsguard")


class ControlServer:
    def __init__(self, path: str | Path, handlers: dict[str, Callable[..., object]]):
        self.path = str(path)
        self.handlers = handlers
        self._sock: socket.socket | None = None
        self._thread = threading.Thread(target=self._serve, name="control", daemon=True)

    def start(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        if os.path.exists(self.path):
            os.unlink(self.path)               # leftover from a crash
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(self.path)
        os.chmod(self.path, 0o660)             # owner + group only
        self._sock.listen(8)
        self._thread.start()
        log.info("Control socket: %s", self.path)

    def stop(self) -> None:
        if self._sock:
            self._sock.close()
        if os.path.exists(self.path):
            os.unlink(self.path)

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return                          # socket closed: we are stopping
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            try:
                line = conn.makefile("r", encoding="utf-8").readline()
                req = json.loads(line)
                fn = self.handlers.get(req.get("cmd"))
                if fn is None:
                    reply = {"ok": False, "error": f"unknown command {req.get('cmd')!r}"}
                else:
                    reply = {"ok": True, "result": fn(**req.get("args", {}))}
            except Exception as e:  # noqa: BLE001
                reply = {"ok": False, "error": str(e)}
            conn.sendall((json.dumps(reply, default=str) + "\n").encode())


def call(path: str | Path, cmd: str, timeout: float = 10, **args) -> object:
    """Send one command to the running service and return its result."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect(str(path))
        except (FileNotFoundError, ConnectionRefusedError):
            raise ConnectionError(f"fsguard is not running (no socket at {path})") from None
        s.sendall((json.dumps({"cmd": cmd, "args": args}) + "\n").encode())
        reply = json.loads(s.makefile("r", encoding="utf-8").readline())
    if not reply.get("ok"):
        raise RuntimeError(reply.get("error"))
    return reply["result"]
