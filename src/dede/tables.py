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
            self.rssi_avg = rssi if not self.rssi_n else self.rssi_avg + _ALPHA * (rssi - self.rssi_avg)
            self.rssi_n += 1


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
