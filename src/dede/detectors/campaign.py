"""One transmitter deauthing several networks: the signature of a roaming
attacker such as a pwnagotchi.

A pwnagotchi does not flood. Seen from a hopping sensor, or from across a
building, each of its attacks is a handful of frames, which on its own looks
like ordinary housekeeping. What gives it away is the pattern across networks:
forged deauths against one network after another within minutes.

So this detector first decides, pair by pair, whether deauth frames look
forged, and then counts how many different networks that has happened to.
Two independent signs of forgery are used:

* "wrong strength": a frame claims to come from an access point, but arrives
  at a strength unlike that access point's own beacons.
* "one source for both sides": frames claiming to come from the access point
  and from its client arrive at the same strength. Two devices in different
  places do not sound alike; one transmitter imitating both does.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from ..frames import Dot11, FrameRecord, is_group, mac_str, reason_code
from ..tables import MATCH, MISMATCH, DeviceTable, compare

WINDOW = 600.0  # seconds a campaign stays open after its last forged frame
RSSI_MISMATCH = 8  # dB off an access point's baseline that counts as "wrong strength"
MIN_BASELINE = 5  # beacons needed before an access point's baseline is trusted
MIRROR_WINDOW = 5.0  # seconds within which both directions must be seen
MIRROR_RSSI = 6  # dB within which both directions count as "the same strength"
SUSPICIOUS_NETWORKS = 2
ATTACK_NETWORKS = 3

WRONG_STRENGTH = "frames arrive at a different strength than the real access point"
ONE_SOURCE = "frames from 'both sides' arrive at the same strength: one transmitter"


@dataclass(slots=True)
class Network:
    bssid: bytes
    first_ts: float
    last_ts: float = 0.0
    frames: int = 0
    clients: set = field(default_factory=set)
    channel: int | None = None


@dataclass(slots=True)
class Campaign:
    id: int
    first_ts: float
    last_ts: float = 0.0
    severity: str = "info"
    announced: bool = False
    networks: dict = field(default_factory=dict)  # bssid -> Network
    reasons: Counter = field(default_factory=Counter)
    rates: Counter = field(default_factory=Counter)
    channels: set = field(default_factory=set)
    rssi: list = field(default_factory=list)
    evidence: list = field(default_factory=list)


class CampaignDetector:
    def __init__(self, trusted: frozenset = frozenset()) -> None:
        self.trusted = trusted
        self._campaign: Campaign | None = None
        self._next_id = 1
        # (bssid, client) -> {from_ap: (ts, rssi)}: last frame seen each way
        self._sides: dict[tuple[bytes, bytes], dict[bool, tuple[float, int]]] = {}

    def observe(self, rec: FrameRecord, frame: Dot11, devices: DeviceTable) -> list[dict]:
        bssid = frame.addr3
        if frame.addr2 == bssid:
            client, from_ap = frame.addr1, True
        elif frame.addr1 == bssid:
            client, from_ap = frame.addr2, False
        else:
            return []  # neither side is the network's access point: not this pattern
        if frame.protected or rec.rssi is None:
            return []  # protected frames cannot be forged without the key

        why = self._forged(rec, bssid, client, from_ap, devices)
        camp = self._campaign
        if why is None and (camp is None or bssid not in camp.networks):
            return []
        if camp is None:
            camp = self._campaign = Campaign(self._next_id, rec.ts)
            self._next_id += 1

        net = camp.networks.get(bssid)
        joined = net is None
        if net is None:
            net = camp.networks[bssid] = Network(bssid, rec.ts)
        net.last_ts = camp.last_ts = rec.ts
        net.frames += 1
        if not is_group(client):
            net.clients.add(client)
        if rec.channel is not None:
            net.channel = rec.channel
            camp.channels.add(rec.channel)
        reason = reason_code(frame)
        if reason is not None:
            camp.reasons[reason] += 1
        if rec.rate is not None:
            camp.rates[rec.rate] += 1
        if len(camp.rssi) < 512:
            camp.rssi.append(rec.rssi)
        if why and why not in camp.evidence:
            camp.evidence.append(why)

        count = len(camp.networks)
        severity = "attack" if count >= ATTACK_NETWORKS else "suspicious" if count >= SUSPICIOUS_NETWORKS else "info"
        if severity == "info":
            return []
        if not camp.announced:
            camp.announced, camp.severity = True, severity
            return [self._event(camp, "open", rec.ts, devices)]
        if severity != camp.severity:
            camp.severity = severity
            return [self._event(camp, "escalate", rec.ts, devices)]
        if joined:
            return [self._event(camp, "update", rec.ts, devices)]
        return []

    def _is_trusted(self, bssid: bytes, ap) -> bool:
        return bool(self.trusted) and bool(
            ({mac_str(bssid).lower()} | ({ap.ssid.lower()} if ap and ap.ssid else set())) & self.trusted)

    def _forged(self, rec: FrameRecord, bssid: bytes, client: bytes, from_ap: bool,
                devices: DeviceTable) -> str | None:
        why = None
        ap = devices.get(bssid)
        heard = compare(rec.rssi, [ap])  # against where the access point is
        if from_ap and heard and heard[0] == MISMATCH:
            why = WRONG_STRENGTH
        if not is_group(client):
            sides = self._sides.setdefault((bssid, client), {})
            other = sides.get(not from_ap)
            # Both sides at one strength is one transmitter. If that strength
            # is the access point's own, the transmitter is the network's
            # equipment disconnecting its own device, not an attacker.
            if (other and rec.ts - other[0] <= MIRROR_WINDOW and abs(rec.rssi - other[1]) <= MIRROR_RSSI
                    and not (heard and heard[0] == MATCH) and not self._is_trusted(bssid, ap)):
                why = why or ONE_SOURCE
            sides[from_ap] = (rec.ts, rec.rssi)
        return why

    def expire(self, now: float, devices: DeviceTable) -> list[dict]:
        for key, sides in list(self._sides.items()):
            if all(now - ts > MIRROR_WINDOW for ts, _ in sides.values()):
                del self._sides[key]
        camp = self._campaign
        if camp is None or now - camp.last_ts <= WINDOW:
            return []
        self._campaign = None
        return [self._event(camp, "close", camp.last_ts, devices)] if camp.announced else []

    def flush(self, devices: DeviceTable) -> list[dict]:
        camp, self._campaign = self._campaign, None
        self._sides.clear()
        return [self._event(camp, "close", camp.last_ts, devices)] if camp and camp.announced else []

    def _event(self, camp: Campaign, phase: str, ts: float, devices: DeviceTable) -> dict:
        networks = []
        for net in sorted(camp.networks.values(), key=lambda n: n.first_ts):
            ap = devices.get(net.bssid)
            networks.append({
                "bssid": mac_str(net.bssid),
                "ssid": ap.ssid if ap else None,
                "channel": net.channel,
                "ap_rssi": round(ap.rssi_avg, 1) if ap and ap.rssi_n >= MIN_BASELINE else None,
                "clients": len(net.clients),
                "frames": net.frames,
                "first_ts": net.first_ts,
                "last_ts": net.last_ts,
            })
        rssi = camp.rssi
        return {
            "ts": ts,
            "kind": "campaign",
            "phase": phase,
            "incident": camp.id,
            "severity": camp.severity,
            "networks": networks,
            "frames": sum(n.frames for n in camp.networks.values()),
            "clients": sum(len(n.clients) for n in camp.networks.values()),
            "reasons": {str(k): v for k, v in camp.reasons.items()},
            "rates": {f"{k:g}": v for k, v in camp.rates.items()},
            "channels": sorted(camp.channels),
            "rssi": {"min": min(rssi), "avg": round(sum(rssi) / len(rssi), 1), "max": max(rssi)} if rssi else None,
            "first_ts": camp.first_ts,
            "last_ts": camp.last_ts,
            "duration": round(camp.last_ts - camp.first_ts, 3),
            "evidence": list(camp.evidence),
        }
