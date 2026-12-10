"""Live capture from a monitor-mode interface via a raw AF_PACKET socket.

Receive-only: this module never sends on the socket.
"""

from __future__ import annotations

import ctypes
import select
import socket
import struct
import time
from collections.abc import Iterator

from ..frames import FrameRecord, record_from_radiotap

ETH_P_ALL = 0x0003
SO_ATTACH_FILTER = 26
_RCVBUF = 4 * 1024 * 1024
_MAX_BATCH = 256

# Classic BPF: accept only 802.11 management frames (type bits == 0).
# The radiotap length is little-endian at offset 2 and BPF loads big-endian,
# so it is assembled from two byte loads. Each row is (code, jt, jf, k).
MGMT_ONLY_FILTER = (
    (0x30, 0, 0, 3),       # ldb [3]        radiotap length, high byte
    (0x64, 0, 0, 8),       # lsh #8
    (0x07, 0, 0, 0),       # tax
    (0x30, 0, 0, 2),       # ldb [2]        radiotap length, low byte
    (0x4C, 0, 0, 0),       # or x
    (0x07, 0, 0, 0),       # tax            X = radiotap length
    (0x50, 0, 0, 0),       # ldb [x + 0]    first frame-control byte
    (0x54, 0, 0, 0x0C),    # and #0x0c      frame type bits
    (0x15, 0, 1, 0),       # jeq #0         management?
    (0x06, 0, 0, 0x40000), # ret #262144    accept
    (0x06, 0, 0, 0),       # ret #0         drop
)


def _attach_filter(sock: socket.socket, program: tuple) -> None:
    raw = b"".join(struct.pack("HBBI", *insn) for insn in program)
    buf = ctypes.create_string_buffer(raw)
    fprog = struct.pack("HL", len(program), ctypes.addressof(buf))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)


class LiveSource:
    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._sock.setblocking(False)
        self.packets = 0
        self.malformed = 0

    @classmethod
    def open(cls, iface: str, mgmt_only: bool = True) -> LiveSource:
        """Open a monitor-mode interface. Needs CAP_NET_RAW."""
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, _RCVBUF)
        if mgmt_only:
            _attach_filter(sock, MGMT_ONLY_FILTER)
        sock.bind((iface, 0))
        return cls(sock)

    def read(self, timeout: float) -> Iterator[FrameRecord]:
        """Yield frames that arrive within ``timeout`` seconds, at most one batch."""
        ready, _, _ = select.select([self._sock], [], [], timeout)
        if not ready:
            return
        for _ in range(_MAX_BATCH):
            try:
                pkt = self._sock.recv(65535)
            except BlockingIOError:
                return
            self.packets += 1
            rec = record_from_radiotap(time.time(), pkt)
            if rec is None:
                self.malformed += 1
            else:
                yield rec

    def close(self) -> None:
        self._sock.close()
