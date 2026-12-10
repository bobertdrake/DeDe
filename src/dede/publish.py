"""Unix-socket event publisher: broadcasts JSON-lines events to local clients.

Single-threaded and non-blocking so it can sit inside the sensor's capture
loop. New clients first receive a backlog of recent events so a tray app
started mid-incident still sees it.
"""

from __future__ import annotations

import os
import socket
from collections import deque

from . import events as ev

DEFAULT_SOCKET = "/run/dede/events.sock"
DEFAULT_PORT = 47110
_MAX_PENDING = 8 << 20  # bytes a client may fall behind before it is dropped


def parse_endpoint(text: str) -> tuple[str, int]:
    """"host:port", "host" or ":port" -> (host, port)."""
    host, _, port = text.rpartition(":") if ":" in text else (text, "", "")
    return host or "0.0.0.0", int(port) if port else DEFAULT_PORT


def socket_path() -> str:
    return os.environ.get("DEDE_SOCKET", DEFAULT_SOCKET)


class EventPublisher:
    def __init__(self, path: str, backlog: int = 200, mode: int = 0o660,
                 listen: tuple[str, int] | None = None) -> None:
        """``listen`` adds a TCP listener for clients on other machines. The
        feed is unauthenticated and unencrypted: bind it to an address on a
        network you trust, or to localhost behind an SSH tunnel."""
        self.path = path
        self._tcp = None
        self._clients: list[socket.socket] = []
        self._pending: dict[socket.socket, bytearray] = {}  # bytes each client has yet to take
        self._backlog: deque[bytes] = deque(maxlen=backlog)
        if os.path.exists(path):
            os.unlink(path)
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(path)
        os.chmod(path, mode)
        self._server.listen(8)
        self._server.setblocking(False)
        if listen is not None:
            self._tcp = socket.create_server(listen, reuse_port=False)
            self._tcp.setblocking(False)
        self._servers = [srv for srv in (self._server, self._tcp) if srv is not None]

    @property
    def client_count(self) -> int:
        return len(self._clients)

    def poll(self) -> None:
        """Accept pending connections and send clients what they are still
        owed. Call regularly from the owner's loop."""
        for conn in list(self._clients):
            if self._pending.get(conn):
                self._flush(conn)
        for server in self._servers:
            while True:
                try:
                    conn, _ = server.accept()
                except BlockingIOError:
                    break
                conn.setblocking(False)
                self._clients.append(conn)
                # Say how many of the lines that follow are history, so a client
                # can show them without announcing each as if it had just happened.
                self._send(conn, ev.encode({"kind": "backlog", "count": len(self._backlog)}).encode() + b"\n")
                for line in list(self._backlog):
                    self._send(conn, line)

    def publish(self, event: dict) -> None:
        line = ev.encode(event).encode() + b"\n"
        self.poll()
        self._backlog.append(line)
        for conn in list(self._clients):
            self._send(conn, line)

    def _send(self, conn: socket.socket, line: bytes) -> None:
        """Queue a line for a client and send what its socket will take.

        A client that is momentarily busy (the tray writing a report, say) has
        a full socket buffer, most easily while the backlog is being sent.
        Dropping it then makes it reconnect and receive the backlog again, in
        a loop. So unsent bytes wait here, and a client is only dropped when
        it has fallen ``_MAX_PENDING`` bytes behind.
        """
        pending = self._pending.setdefault(conn, bytearray())
        pending += line
        self._flush(conn)

    def _flush(self, conn: socket.socket) -> None:
        pending = self._pending.get(conn)
        try:
            while pending:
                sent = conn.send(pending)
                del pending[:sent]
        except BlockingIOError:
            if len(pending) > _MAX_PENDING:
                self._drop(conn)
        except OSError:  # client gone
            self._drop(conn)

    def _drop(self, conn: socket.socket) -> None:
        conn.close()
        self._pending.pop(conn, None)
        if conn in self._clients:
            self._clients.remove(conn)

    def close(self) -> None:
        for conn in self._clients:
            conn.close()
        self._clients.clear()
        self._pending.clear()
        for server in self._servers:
            server.close()
        if os.path.exists(self.path):
            os.unlink(self.path)
