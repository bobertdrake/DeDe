"""Qt client for the sensor's event socket, with automatic reconnect."""

from __future__ import annotations

import json

from PyQt6.QtCore import QObject, QTimer, pyqtSignal
from PyQt6.QtNetwork import QAbstractSocket, QLocalSocket, QTcpSocket

_RETRY_MS = 2000


class EventClient(QObject):
    """Follows one sensor: a Unix socket path, or ``tcp://host:port`` for a
    sensor on another machine."""

    received = pyqtSignal(dict)
    connection_changed = pyqtSignal(bool)

    def __init__(self, source: str, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._path = source
        self._tcp = None
        if source.startswith("tcp://"):
            host, _, port = source[6:].rpartition(":")
            self._tcp = (host or "127.0.0.1", int(port))
            self._sock = QTcpSocket(self)
        else:
            self._sock = QLocalSocket(self)
        self._sock.connected.connect(lambda: self.connection_changed.emit(True))
        self._sock.disconnected.connect(self._on_disconnected)
        self._sock.errorOccurred.connect(lambda _err: self._retry.start())
        self._sock.readyRead.connect(self._on_ready_read)
        self._retry = QTimer(self)
        self._retry.setSingleShot(True)
        self._retry.setInterval(_RETRY_MS)
        self._retry.timeout.connect(self.start)

    def start(self) -> None:
        if self._tcp is not None:
            if self._sock.state() == QAbstractSocket.SocketState.UnconnectedState:
                self._sock.connectToHost(*self._tcp)
        elif self._sock.state() == QLocalSocket.LocalSocketState.UnconnectedState:
            self._sock.connectToServer(self._path)

    def _on_disconnected(self) -> None:
        self.connection_changed.emit(False)
        self._retry.start()

    def _on_ready_read(self) -> None:
        while self._sock.canReadLine():
            line = bytes(self._sock.readLine()).strip()
            if not line:
                continue
            try:
                self.received.emit(json.loads(line))
            except ValueError:
                continue  # ignore a malformed line rather than drop the connection
