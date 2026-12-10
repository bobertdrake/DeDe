"""Tables of observed access points and stations with rolling baselines.

Baselines describe how a device normally looks from the sensor's position.
They are never updated from deauth/disassoc frames, since those are the
frames whose claimed sender is in question.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass

from .frames import Rsn

_ALPHA = 0.1  # EWMA weight for new RSSI samples
MIN_BASELINE = 5  # samples needed before a device's usual strength is trusted
MATCH_DB = 8.0  # within this of a device's usual strength: the device itself
FORGED_DB = 15.0  # further than this: some other transmitter

MATCH, BETWEEN, MISMATCH = "match", "between", "mismatch"


@dataclass(slots=True)
class Device:
    mac: bytes
    is_ap: bool = False
    ssid: str | None = None
    channel: int | None = None
    rsn: Rsn | None = None
    first_seen: float = 0.0
    last_seen: float = 0.0
    frames: int = 0
    rssi_n: int = 0
    rssi_avg: float = 0.0
    rssi_dev: float = 0.0  # how far a sample usually falls from the average, in dB
    last_seq: int | None = None
    last_rate: float | None = None

    def observe(self, ts: float, rssi: int | None, seq: int, rate: float | None) -> None:
        if not self.frames:
            self.first_seen = ts
        self.last_seen = ts
        self.frames += 1
        self.last_seq = seq
        if rate is not None:
            self.last_rate = rate
        if rssi is not None:
            if self.rssi_n:
                self.rssi_dev += _ALPHA * (abs(rssi - self.rssi_avg) - self.rssi_dev)
                self.rssi_avg += _ALPHA * (rssi - self.rssi_avg)
            else:
                self.rssi_avg = rssi
            self.rssi_n += 1

    @property
    def known(self) -> bool:
        return self.rssi_n >= MIN_BASELINE


def compare(rssi: float, devices: list[Device], match_db: float = MATCH_DB,
            forged_db: float = FORGED_DB) -> tuple[str, float] | None:
    """Is ``rssi`` the strength one of these devices is normally heard at?

    Returns the verdict against the closest device and the signed difference
    from it, or None when none has a usable baseline. Signal strength moves
    by several dB from moment to moment, more for some devices than others,
    so each device's tolerance is the larger of ``match_db`` and three times
    its own measured wobble, and there is a band between "the same" and
    "different" in which nothing is concluded.
    """
    best = None
    for dev in devices:
        if dev is None or not dev.known:
            continue
        diff = rssi - dev.rssi_avg
        tolerance = max(match_db, 3.0 * dev.rssi_dev)
        limit = max(forged_db, tolerance + (forged_db - match_db))
        verdict = MATCH if abs(diff) <= tolerance else MISMATCH if abs(diff) > limit else BETWEEN
        if best is None or abs(diff) < abs(best[1]):
            best = (verdict, diff)
    return best


class DeviceTable:
    """Bounded table of devices; least recently seen entries are evicted."""

    def __init__(self, max_size: int = 4096) -> None:
        self._devices: OrderedDict[bytes, Device] = OrderedDict()
        self._max = max_size

    def get(self, mac: bytes) -> Device | None:
        return self._devices.get(mac)

    def touch(self, mac: bytes) -> Device:
        dev = self._devices.get(mac)
        if dev is None:
            dev = self._devices[mac] = Device(mac)
            if len(self._devices) > self._max:
                self._devices.popitem(last=False)
        else:
            self._devices.move_to_end(mac)
        return dev

    def __len__(self) -> int:
        return len(self._devices)
