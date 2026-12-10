"""Deauth/disassoc flood detection.

Frames are grouped into incidents keyed by (BSSID, client). An incident opens
on the first frame, escalates as rules trip, and closes after a quiet period.
Severity never drops within an incident.

Access points send deauth frames themselves, all day: to drop an idle device,
to refuse one that is not connected, to move one to another band. Two things
tell that from an attack.

* Messages are counted, not frames. A frame nobody acknowledges is sent again
  with the same sequence number, so twenty copies of one message are one
  message.
* Where the frames come from. Frames arriving at the strength the access
  point is always heard at were sent from where it is, by the network's own
  equipment, whichever side they claim to speak for (mesh and band-steering
  systems disconnect on a device's behalf). Frames claiming to be from the
  access point but arriving at a clearly different strength are forged.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field

from ..frames import ST_DEAUTH, Dot11, FrameRecord, is_group, mac_str, reason_code
from ..tables import BETWEEN, FORGED_DB, MATCH, MATCH_DB, MISMATCH, DeviceTable, compare

INFO, SUSPICIOUS, ATTACK = "info", "suspicious", "attack"
_RANK = {INFO: 0, SUSPICIOUS: 1, ATTACK: 2}

# A claimed sender needs this many baseline samples before its RSSI is compared.
_MIN_BASELINE_SAMPLES = 5
_RSSI_DELTA_NOTABLE_DB = 10
_MAX_SEEN = 4096  # sequence numbers remembered per incident

# Where an incident's frames came from, judged by signal strength.
NETWORK, UNCLEAR, FORGED = "network", "unclear", "forged"


@dataclass(slots=True)
class FloodConfig:
    window: float = 10.0
    suspicious_count: int = 3
    attack_count: int = 10
    broadcast_attack_count: int = 3
    long_window: float = 60.0
    long_attack_count: int = 20
    quiet_close: float = 15.0
    match_db: float = MATCH_DB  # within this of the access point's usual strength: its own doing
    forged_db: float = FORGED_DB  # further off than this: forged
    network_flood_count: int = 50  # messages in a window that are worth a look even from the network itself
    trusted: frozenset = frozenset()  # network names and addresses (lower case) whose own disconnects are never raised


@dataclass(slots=True)
class Incident:
    id: int
    bssid: bytes
    client: bytes
    broadcast: bool
    first_ts: float
    last_ts: float = 0.0
    severity: str = INFO
    frames: int = 0
    deauth: int = 0
    disassoc: int = 0
    from_ap: int = 0
    from_client: int = 0
    retries: int = 0
    rssi_n: int = 0
    rssi_sum: int = 0
    rssi_min: int | None = None
    rssi_max: int | None = None
    messages: int = 0  # frames not counting retransmissions
    ap_n: int = 0  # frames claiming to be from the access point, and their summed strength
    ap_sum: int = 0
    client_n: int = 0  # the same for frames claiming to be from the device
    client_sum: int = 0
    origin: str | None = None
    origin_diff: float | None = None
    seen: set = field(default_factory=set)
    times: deque = field(default_factory=deque)
    reasons: Counter = field(default_factory=Counter)
    rates: Counter = field(default_factory=Counter)
    channels: Counter = field(default_factory=Counter)
    evidence: list = field(default_factory=list)


class FloodDetector:
    def __init__(self, config: FloodConfig | None = None) -> None:
        self.cfg = config or FloodConfig()
        self._incidents: dict[tuple[bytes, bytes], Incident] = {}
        self._next_id = 1

    def observe(self, rec: FrameRecord, frame: Dot11, devices: DeviceTable) -> list[dict]:
        bssid = frame.addr3
        if frame.addr2 == bssid:
            client, from_ap = frame.addr1, True
        elif frame.addr1 == bssid:
            client, from_ap = frame.addr2, False
        else:
            client, from_ap = frame.addr1, None
        key = (bssid, client)
        inc = self._incidents.get(key)
        opened = inc is None
        if inc is None:
            inc = Incident(self._next_id, bssid, client, is_group(frame.addr1), rec.ts)
            self._next_id += 1
            self._incidents[key] = inc

        inc.last_ts = rec.ts
        inc.frames += 1
        if frame.subtype == ST_DEAUTH:
            inc.deauth += 1
        else:
            inc.disassoc += 1
        if from_ap is True:
            inc.from_ap += 1
        elif from_ap is False:
            inc.from_client += 1
        if frame.retry:
            inc.retries += 1
        reason = reason_code(frame)
        inc.reasons["protected" if reason is None else reason] += 1
        if rec.rate is not None:
            inc.rates[rec.rate] += 1
        if rec.channel is not None:
            inc.channels[rec.channel] += 1
        if rec.rssi is not None:
            inc.rssi_n += 1
            inc.rssi_sum += rec.rssi
            inc.rssi_min = rec.rssi if inc.rssi_min is None else min(inc.rssi_min, rec.rssi)
            inc.rssi_max = rec.rssi if inc.rssi_max is None else max(inc.rssi_max, rec.rssi)
            if from_ap is True:
                inc.ap_n, inc.ap_sum = inc.ap_n + 1, inc.ap_sum + rec.rssi
            elif from_ap is False:
                inc.client_n, inc.client_sum = inc.client_n + 1, inc.client_sum + rec.rssi

        # A retransmission repeats its sequence number: the same message again.
        message = (frame.addr2, frame.seq)
        if message not in inc.seen:
            if len(inc.seen) < _MAX_SEEN:
                inc.seen.add(message)
            inc.messages += 1
            inc.times.append(rec.ts)
        while inc.times and rec.ts - inc.times[0] > self.cfg.long_window:
            inc.times.popleft()

        inc.origin, inc.origin_diff = self._origin(inc, devices)
        severity, why = self._assess(inc, rec.ts, self._trusted(inc, devices))
        escalated = _RANK[severity] > _RANK[inc.severity]
        if escalated:
            inc.severity = severity
            inc.evidence.append(why)
        if opened or escalated:
            return [self._event(inc, "open" if opened else "escalate", rec.ts, devices)]
        return []

    def expire(self, now: float, devices: DeviceTable) -> list[dict]:
        """Close incidents that have been quiet for ``quiet_close`` seconds."""
        events = []
        for key, inc in list(self._incidents.items()):
            if now - inc.last_ts > self.cfg.quiet_close:
                events.append(self._event(inc, "close", inc.last_ts, devices))
                del self._incidents[key]
        return events

    def flush(self, devices: DeviceTable) -> list[dict]:
        events = [self._event(inc, "close", inc.last_ts, devices) for inc in self._incidents.values()]
        self._incidents.clear()
        return events

    def _trusted(self, inc: Incident, devices: DeviceTable) -> bool:
        if not self.cfg.trusted:
            return False
        ap = devices.get(inc.bssid)
        names = {mac_str(inc.bssid).lower()} | ({ap.ssid.lower()} if ap and ap.ssid else set())
        return bool(names & self.cfg.trusted)

    def _origin(self, inc: Incident, devices: DeviceTable) -> tuple[str | None, float | None]:
        """Where the frames came from, by their average strength per claimed side."""
        ap = devices.get(inc.bssid)
        verdicts = []
        if inc.ap_n:
            verdicts.append(compare(inc.ap_sum / inc.ap_n, [ap], self.cfg.match_db, self.cfg.forged_db))
        if inc.client_n:
            # Frames in a device's name are its own if they sound like it, and
            # the network's if they sound like the access point.
            device = None if inc.broadcast else devices.get(inc.client)
            verdicts.append(compare(inc.client_sum / inc.client_n, [ap, device],
                                    self.cfg.match_db, self.cfg.forged_db))
        verdicts = [v for v in verdicts if v is not None]
        if not verdicts:
            return None, None
        worst = max(verdicts, key=lambda v: abs(v[1]))
        kinds = {v[0] for v in verdicts}
        origin = FORGED if MISMATCH in kinds else UNCLEAR if BETWEEN in kinds else NETWORK
        return origin, round(worst[1], 1)

    def _assess(self, inc: Incident, now: float, trusted: bool = False) -> tuple[str, str]:
        cfg = self.cfg
        recent = sum(1 for t in inc.times if now - t <= cfg.window)
        if inc.origin == NETWORK:
            if not trusted and recent >= cfg.network_flood_count:
                return SUSPICIOUS, (f"{recent} disconnect messages in {cfg.window:g}s at the access point's own "
                                    "signal strength: sent from where it is, but far more than usual")
            return INFO, ""
        severity, why = self._count(inc, recent)
        if inc.origin == UNCLEAR and severity != INFO:
            if trusted:
                return INFO, ""
            return SUSPICIOUS, (f"{why}; signal {inc.origin_diff:+g} dB from the access point's usual, "
                                "too close to say they are forged")
        return severity, why

    def _count(self, inc: Incident, recent: int) -> tuple[str, str]:
        cfg = self.cfg
        if inc.broadcast and recent >= cfg.broadcast_attack_count:
            return ATTACK, f"{recent} broadcast messages in {cfg.window:g}s"
        if recent >= cfg.attack_count:
            return ATTACK, f"{recent} messages in {cfg.window:g}s"
        if len(inc.times) >= cfg.long_attack_count:
            return ATTACK, f"{len(inc.times)} messages in {cfg.long_window:g}s (slow flood)"
        if recent >= cfg.suspicious_count:
            return SUSPICIOUS, f"{recent} messages in {cfg.window:g}s"
        return INFO, ""

    def _event(self, inc: Incident, phase: str, ts: float, devices: DeviceTable) -> dict:
        ap = devices.get(inc.bssid)
        rssi = None
        if inc.rssi_n:
            rssi = {"min": inc.rssi_min, "avg": round(inc.rssi_sum / inc.rssi_n, 1), "max": inc.rssi_max}

        # Compare against whichever device the frames mostly claim to be from.
        claimed = inc.bssid if inc.from_ap >= inc.from_client else inc.client
        baseline = devices.get(claimed)
        baseline_rssi = rssi_delta = None
        evidence = list(inc.evidence)
        if rssi and baseline and baseline.rssi_n >= _MIN_BASELINE_SAMPLES:
            baseline_rssi = round(baseline.rssi_avg, 1)
            rssi_delta = round(rssi["avg"] - baseline.rssi_avg, 1)
            if abs(rssi_delta) >= _RSSI_DELTA_NOTABLE_DB:
                evidence.append(
                    f"signal {rssi_delta:+g} dB vs. normal for claimed sender {mac_str(claimed)}"
                )

        return {
            "ts": round(ts, 6),
            "kind": "deauth",
            "phase": phase,
            "incident": inc.id,
            "severity": inc.severity,
            "bssid": mac_str(inc.bssid),
            "ssid": ap.ssid if ap else None,
            "client": mac_str(inc.client),
            "broadcast": inc.broadcast,
            "channel": inc.channels.most_common(1)[0][0] if inc.channels else None,
            "frames": inc.frames,
            "messages": inc.messages,
            "origin": inc.origin,
            "origin_delta": inc.origin_diff,
            "trusted": self._trusted(inc, devices),
            "deauth": inc.deauth,
            "disassoc": inc.disassoc,
            "from_ap": inc.from_ap,
            "from_client": inc.from_client,
            "retries": inc.retries,
            "reasons": {str(k): v for k, v in inc.reasons.items()},
            "rates": {f"{k:g}": v for k, v in inc.rates.items()},
            "rssi": rssi,
            "ap_rssi": round(ap.rssi_avg, 1) if ap and ap.rssi_n >= _MIN_BASELINE_SAMPLES else None,
            "claimed_sender": mac_str(claimed),
            "claimed_sender_rssi": baseline_rssi,
            "rssi_delta": rssi_delta,
            "first_ts": round(inc.first_ts, 6),
            "last_ts": round(inc.last_ts, 6),
            "duration": round(inc.last_ts - inc.first_ts, 3),
            "evidence": evidence,
        }
