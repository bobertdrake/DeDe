"""Detection engine: feed it FrameRecords, get events back.

Source-agnostic by design, so the same engine runs over a live interface,
a pcap file, or frames forwarded by a remote sensor.
"""

from __future__ import annotations

from .detectors.campaign import CampaignDetector
from .detectors.flood import FloodConfig, FloodDetector
from .detectors.pwnagotchi import PwnagotchiDetector
from .frames import (
    ST_BEACON,
    ST_DEAUTH,
    ST_DISASSOC,
    ST_PROBE_RESP,
    T_MGMT,
    PWNGRID_ADDR,
    FrameRecord,
    is_group,
    parse_beacon,
    parse_dot11,
)
from .tables import DeviceTable

_EXPIRE_INTERVAL = 1.0



class Engine:
    def __init__(self, flood_config: FloodConfig | None = None) -> None:
        self.devices = DeviceTable()
        self.flood = FloodDetector(flood_config)
        self.pwnagotchi = PwnagotchiDetector()
        self.campaign = CampaignDetector((flood_config or FloodConfig()).trusted)
        self.frames_seen = 0
        self.frames_parsed = 0
        self.deauth_frames = 0  # deauth + disassoc frames seen, whatever their verdict
        self.pwnagotchi_beacons = 0
        self.unicast_frames = 0  # frames addressed to one device: proof the radio is not filtering
        self._last_expire = 0.0

    def process(self, rec: FrameRecord) -> list[dict]:
        self.frames_seen += 1
        events: list[dict] = []
        if rec.ts - self._last_expire >= _EXPIRE_INTERVAL:
            self._last_expire = rec.ts
            events = self._expire(rec.ts)

        frame = parse_dot11(rec.data)
        if frame is None:
            return events
        self.frames_parsed += 1
        if not is_group(frame.addr1):
            self.unicast_frames += 1

        if frame.addr2 == PWNGRID_ADDR:
            self.pwnagotchi_beacons += 1
            if frame.type == T_MGMT and frame.subtype == ST_BEACON:
                events += self.pwnagotchi.observe(rec, frame)
            return events  # every unit shares this address: not a device to baseline
        if frame.type == T_MGMT and frame.subtype in (ST_DEAUTH, ST_DISASSOC):
            self.deauth_frames += 1
            events += self.flood.observe(rec, frame, self.devices)
            events += self.campaign.observe(rec, frame, self.devices)
            return events

        if is_group(frame.addr2):
            return events
        dev = self.devices.touch(frame.addr2)
        dev.observe(rec.ts, rec.rssi, frame.seq, rec.rate)
        if frame.type == T_MGMT and frame.subtype in (ST_BEACON, ST_PROBE_RESP):
            info = parse_beacon(frame.body)
            dev.is_ap = True
            if info.ssid:
                dev.ssid = info.ssid
            dev.channel = info.channel or rec.channel
            dev.rsn = info.rsn
        return events

    def tick(self, now: float) -> list[dict]:
        """Close incidents that have gone quiet. For live use, where frames
        may stop arriving (or the radio may hop away) mid-incident."""
        if now - self._last_expire < _EXPIRE_INTERVAL:
            return []
        self._last_expire = now
        return self._expire(now)

    def _expire(self, now: float) -> list[dict]:
        return (self.flood.expire(now, self.devices) + self.pwnagotchi.expire(now)
                + self.campaign.expire(now, self.devices))

    def flush(self) -> list[dict]:
        """Close all open incidents (end of a replay, or sensor shutdown)."""
        return self.flood.flush(self.devices) + self.pwnagotchi.flush() + self.campaign.flush(self.devices)
