"""Pwnagotchi detection from the advertisement beacons each unit broadcasts.

Unlike deauth frames, whose sender address is forged, these beacons are sent
by the attacking device itself and describe it: name, identity, version,
handshake counts and attack settings. One sighting per unit is tracked, with
periodic updates while it stays in range.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..frames import Dot11, FrameRecord, mac_str, parse_pwngrid

_UPDATE_INTERVAL = 30.0
_GONE_AFTER = 120.0


@dataclass(slots=True)
class Sighting:
    id: int
    key: str
    first_ts: float
    last_ts: float = 0.0
    last_emit: float = 0.0
    beacons: int = 0
    rssi_n: int = 0
    rssi_sum: int = 0
    rssi_min: int | None = None
    rssi_max: int | None = None
    rssi_last: int | None = None
    channels: set = field(default_factory=set)
    addr: str = ""
    info: dict = field(default_factory=dict)


def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _text(value, limit: int = 128) -> str | None:
    return value[:limit] if isinstance(value, str) else None


class PwnagotchiDetector:
    def __init__(self) -> None:
        self._sightings: dict[str, Sighting] = {}
        self._next_id = 1

    def observe(self, rec: FrameRecord, frame: Dot11) -> list[dict]:
        info = parse_pwngrid(frame.body)
        if info is None:
            return []
        key = _text(info.get("identity")) or _text(info.get("name")) or mac_str(frame.addr3)
        s = self._sightings.get(key)
        opened = s is None
        if s is None:
            s = self._sightings[key] = Sighting(self._next_id, key, rec.ts)
            self._next_id += 1
        s.last_ts = rec.ts
        s.beacons += 1
        s.info = info
        s.addr = mac_str(frame.addr3)
        if rec.channel is not None:
            s.channels.add(rec.channel)
        if rec.rssi is not None:
            s.rssi_last = rec.rssi
            s.rssi_n += 1
            s.rssi_sum += rec.rssi
            s.rssi_min = rec.rssi if s.rssi_min is None else min(s.rssi_min, rec.rssi)
            s.rssi_max = rec.rssi if s.rssi_max is None else max(s.rssi_max, rec.rssi)
        if opened or rec.ts - s.last_emit >= _UPDATE_INTERVAL:
            s.last_emit = rec.ts
            return [self._event(s, "open" if opened else "update", rec.ts)]
        return []

    def expire(self, now: float) -> list[dict]:
        events = []
        for key, s in list(self._sightings.items()):
            if now - s.last_ts > _GONE_AFTER:
                events.append(self._event(s, "close", s.last_ts))
                del self._sightings[key]
        return events

    def flush(self) -> list[dict]:
        events = [self._event(s, "close", s.last_ts) for s in self._sightings.values()]
        self._sightings.clear()
        return events

    def _event(self, s: Sighting, phase: str, ts: float) -> dict:
        info = s.info
        policy = info.get("policy") if isinstance(info.get("policy"), dict) else {}
        rssi = None
        if s.rssi_n:
            rssi = {"min": s.rssi_min, "avg": round(s.rssi_sum / s.rssi_n, 1), "max": s.rssi_max,
                    "last": s.rssi_last}
        return {
            "ts": round(ts, 6),
            "kind": "pwnagotchi",
            "phase": phase,
            "incident": s.id,
            # Its presence means handshake-harvesting is under way nearby.
            "severity": "suspicious",
            "name": _text(info.get("name")),
            "identity": _text(info.get("identity")),
            "version": _text(info.get("version"), 32),
            "face": _text(info.get("face"), 32),
            "pwnd_run": _int(info.get("pwnd_run")),
            "pwnd_tot": _int(info.get("pwnd_tot")),
            "uptime": _int(info.get("uptime")),
            "epoch": _int(info.get("epoch")),
            "deauth_enabled": policy.get("deauth") if isinstance(policy.get("deauth"), bool) else None,
            "associate_enabled": policy.get("associate") if isinstance(policy.get("associate"), bool) else None,
            "addr": s.addr,
            "channels": sorted(s.channels),
            "rssi": rssi,
            "beacons": s.beacons,
            "first_ts": round(s.first_ts, 6),
            "last_ts": round(s.last_ts, 6),
            "duration": round(s.last_ts - s.first_ts, 3),
        }
