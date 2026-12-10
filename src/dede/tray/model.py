"""Incident store behind the tray UI. No Qt here, so it is unit-testable."""

from __future__ import annotations

from dataclasses import dataclass

DOWN, WATCHING, SUSPICIOUS, ATTACK = "down", "watching", "suspicious", "attack"
_RANK = {"info": 0, "suspicious": 1, "attack": 2}
_MAX_HISTORY = 500


@dataclass(slots=True)
class Entry:
    key: tuple
    event: dict  # latest event for this incident
    open: bool = True
    notified: int = 0  # highest severity rank already notified


class IncidentStore:
    def __init__(self) -> None:
        self.entries: dict[tuple, Entry] = {}
        self.connected = False

    def set_connected(self, connected: bool) -> None:
        self.connected = connected
        if not connected:  # sensor gone: nothing can be considered ongoing
            for entry in self.entries.values():
                entry.open = False

    def apply(self, event: dict) -> tuple[Entry, str | None]:
        """Record an event. Returns the entry and what to notify, if anything:
        "suspicious", "attack" (severity first reached) or "ended" (attack over).
        """
        # Incident ids restart with the sensor, so first_ts is part of the key.
        key = (event["kind"], event["incident"], event["first_ts"])
        entry = self.entries.get(key)
        if entry is None:
            entry = self.entries[key] = Entry(key, event)
            while len(self.entries) > _MAX_HISTORY:
                del self.entries[next(iter(self.entries))]
        entry.event = event
        entry.open = event["phase"] != "close"

        rank = _RANK[event["severity"]]
        if rank > entry.notified:
            entry.notified = rank
            return entry, event["severity"]
        if not entry.open and rank == _RANK["attack"]:
            return entry, "ended"
        return entry, None

    def state(self) -> str:
        if not self.connected:
            return DOWN
        worst = max((_RANK[e.event["severity"]] for e in self.entries.values() if e.open), default=0)
        return (WATCHING, SUSPICIOUS, ATTACK)[worst]


class NotifyPolicy:
    """Decides which of the store's notification triggers reach the user.

    One attack is many incidents: a roaming attacker hits each device of each
    network, and every device is an incident that becomes suspicious, becomes
    an attack and ends. Announcing each is a stream of popups that says less
    than one would. So:

    * a network is announced once, and again only if it gets worse or after
      ``QUIET`` seconds of silence about it;
    * a device incident inside an announced roaming attack is not announced;
    * "ended" is said once, when the last attack in progress is over.
    """

    QUIET = 120.0

    def __init__(self) -> None:
        self._said: dict[str, tuple[int, float]] = {}  # bssid -> (severity rank, when)
        self._alerted = False  # an attack was announced and not yet called over
        self.devices: set = set()  # attacked since the last "ended"
        self.networks: set = set()

    def filter(self, store: IncidentStore, entry: Entry, trigger: str | None, now: float) -> str | None:
        if trigger is None:
            return None
        event = entry.event
        if trigger == "ended":
            if not self._alerted or self._attack_open(store):
                return None
            self._alerted = False
            return "ended"
        rank = _RANK[trigger]
        if event["kind"] == "deauth":
            bssid = event["bssid"]
            if trigger == "attack":
                self.networks.add(bssid)
                if not event.get("broadcast"):
                    self.devices.add(event["client"])
            if self._in_announced_campaign(store, bssid, rank):
                return None
            said = self._said.get(bssid)
            if said and said[0] >= rank and now - said[1] < self.QUIET:
                return None
            self._said[bssid] = (rank, now)
        elif event["kind"] == "campaign":
            for net in event.get("networks", []):
                self._said[net["bssid"]] = (rank, now)
        if trigger == "attack":
            self._alerted = True
        return trigger

    def summary(self) -> tuple[int, int]:
        """(devices, networks) attacked since the last "ended"; resets the count."""
        counts = (len(self.devices), len(self.networks))
        self.devices, self.networks = set(), set()
        return counts

    def mark_alerted(self) -> None:
        self._alerted = True

    @staticmethod
    def _attack_open(store: IncidentStore) -> bool:
        return any(e.open and e.event["severity"] == "attack" for e in store.entries.values())

    @staticmethod
    def _in_announced_campaign(store: IncidentStore, bssid: str, rank: int) -> bool:
        for e in store.entries.values():
            if (e.open and e.event["kind"] == "campaign" and e.notified >= rank
                    and any(n["bssid"] == bssid for n in e.event.get("networks", []))):
                return True
        return False
