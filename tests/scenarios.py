"""Synthetic capture builder for scenario tests.

scapy builds the 802.11 frames; the radiotap header and pcap container are
written by hand so the tests control every radio field exactly.
"""

from __future__ import annotations

import struct
from pathlib import Path

from scapy.layers.dot11 import (
    Dot11,
    Dot11Beacon,
    Dot11Deauth,
    Dot11Disas,
    Dot11Elt,
    Dot11ProbeReq,
)

from dede.engine import Engine
from dede.sources.pcap import read_pcap

AP = "aa:bb:cc:00:00:01"
AP2 = "aa:bb:cc:00:00:02"
STA = "02:11:22:33:44:55"
BROADCAST = "ff:ff:ff:ff:ff:ff"
BEACON_INTERVAL = 0.1024


def radiotap(rssi: int = -50, freq: int = 2437, rate_mbps: float = 1.0) -> bytes:
    present = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5)  # flags, rate, channel, signal
    body = struct.pack("<BBHHb", 0, int(rate_mbps * 2), freq, 0x00A0, rssi)
    return struct.pack("<BBHI", 0, 0, 8 + len(body), present) + body


class Scenario:
    def __init__(self) -> None:
        self.packets: list[tuple[float, bytes]] = []
        self._seq: dict[str, int] = {}

    def _next_seq(self, mac: str) -> int:
        seq = self._seq.get(mac, 100)
        self._seq[mac] = (seq + 1) & 0xFFF
        return seq

    def add(self, ts: float, dot11: bytes, rssi: int = -50, freq: int = 2437, rate: float = 1.0) -> None:
        self.packets.append((ts, radiotap(rssi, freq, rate) + dot11))

    def beacons(self, bssid: str, ssid: str, start: float, end: float, rssi: int = -45,
                rsn: bytes | None = None) -> None:
        ts = start
        while ts < end:
            pkt = (
                Dot11(type=0, subtype=8, addr1=BROADCAST, addr2=bssid, addr3=bssid,
                      SC=self._next_seq(bssid) << 4)
                / Dot11Beacon(cap="ESS+privacy")
                / Dot11Elt(ID=0, info=ssid.encode())
                / Dot11Elt(ID=3, info=bytes([6]))
            )
            if rsn is not None:
                pkt = pkt / Dot11Elt(ID=48, info=rsn)
            self.add(ts, bytes(pkt), rssi=rssi)
            ts += BEACON_INTERVAL

    def probe_req(self, ts: float, sta: str, rssi: int = -60) -> None:
        pkt = (
            Dot11(type=0, subtype=4, addr1=BROADCAST, addr2=sta, addr3=BROADCAST,
                  SC=self._next_seq(sta) << 4)
            / Dot11ProbeReq()
            / Dot11Elt(ID=0, info=b"")
        )
        self.add(ts, bytes(pkt), rssi=rssi)

    def deauth(self, ts: float, dst: str, src: str, bssid: str, reason: int = 7, rssi: int = -50,
               seq: int | None = None, disassoc: bool = False, rate: float = 1.0) -> None:
        if seq is None:
            seq = self._next_seq(src)
        body = Dot11Disas(reason=reason) if disassoc else Dot11Deauth(reason=reason)
        pkt = Dot11(type=0, subtype=10 if disassoc else 12, addr1=dst, addr2=src, addr3=bssid,
                    SC=seq << 4) / body
        self.add(ts, bytes(pkt), rssi=rssi, rate=rate)

    def write(self, path: Path) -> Path:
        with open(path, "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
            for ts, pkt in sorted(self.packets, key=lambda p: p[0]):
                sec = int(ts)
                usec = int(round((ts - sec) * 1e6))
                fh.write(struct.pack("<IIII", sec, usec, len(pkt), len(pkt)))
                fh.write(pkt)
        return path

    def run(self, path: Path, engine: Engine | None = None) -> list[dict]:
        """Write the capture, replay it through a fresh engine, return all events."""
        self.write(path)
        engine = engine or Engine()
        events: list[dict] = []
        for rec in read_pcap(path):
            events += engine.process(rec)
        events += engine.flush()
        return events


def peak_severity(events: list[dict]) -> str | None:
    order = ("info", "suspicious", "attack")
    return max((e["severity"] for e in events), key=order.index, default=None)
