"""Classic pcap file reader (radiotap or raw 802.11 link types)."""

from __future__ import annotations

import struct
from collections.abc import Iterator
from pathlib import Path

from ..frames import FrameRecord, record_from_radiotap

LINKTYPE_IEEE802_11 = 105
LINKTYPE_RADIOTAP = 127

_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}


class PcapError(ValueError):
    pass


def read_pcap(path: str | Path) -> Iterator[FrameRecord]:
    with open(path, "rb") as fh:
        header = fh.read(24)
        if len(header) < 24:
            raise PcapError("file too short to be a pcap")
        magic = header[:4]
        if magic == b"\x0a\x0d\x0d\x0a":
            raise PcapError("pcapng is not supported; convert with: editcap -F pcap in.pcapng out.pcap")
        if magic not in _MAGICS:
            raise PcapError("not a pcap file")
        endian, frac_unit = _MAGICS[magic]
        (linktype,) = struct.unpack_from(endian + "I", header, 20)
        linktype &= 0x0FFFFFFF
        if linktype not in (LINKTYPE_RADIOTAP, LINKTYPE_IEEE802_11):
            raise PcapError(f"unsupported link type {linktype}; need 802.11 monitor-mode capture")
        rec_hdr = struct.Struct(endian + "IIII")
        while True:
            raw = fh.read(16)
            if len(raw) < 16:
                return
            sec, frac, incl_len, _orig_len = rec_hdr.unpack(raw)
            pkt = fh.read(incl_len)
            if len(pkt) < incl_len:
                return
            ts = sec + frac * frac_unit
            if linktype == LINKTYPE_RADIOTAP:
                rec = record_from_radiotap(ts, pkt)
                if rec is not None:
                    yield rec
            else:
                yield FrameRecord(ts, None, None, None, pkt)
