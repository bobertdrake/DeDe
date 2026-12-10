"""Who is behind the incidents: grouping them by attacker and profiling each.

Deauth frames carry forged addresses, so an attack does not say who sent it.
Three things can still tie incidents to one attacker, and each is weaker than
it looks, so every link made here records what it rests on:

* a pwnagotchi's own advertisement, which carries a stable identity; an attack
  is attributed to a unit that advertised around the same time, more firmly if
  it was heard at a matching strength;
* the shape of the attack (reason code, both directions forged), which is the
  same for every device running the same software, so it groups, not identifies;
* signal strength, which depends on where both attacker and sensor are.
"""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from statistics import median

from . import locate

LIKELY_GAP = 300.0  # an advert within this many seconds of an attack: "likely"
POSSIBLE_GAP = 1800.0  # ... within this many: "possible"
RSSI_MATCH = 10  # dB within which advert and attack strengths count as matching
_JOIN_SLACK = 10.0  # seconds a deauth incident may fall outside its campaign
_SAME_SWEEP = 120.0  # seconds between attack-level incidents that are still one attack
_SAME_ATTACK = 30.0  # seconds apart at which two sensors' views are still one attack
ONE_SOURCE_HINT = "one transmitter"


@dataclass
class Case:
    """One attack: a campaign with the per-device incidents inside it, or a
    single attack-severity incident that belongs to no campaign."""
    campaign: dict | None
    deauths: list = field(default_factory=list)
    actor: str | None = None
    confidence: str = "none"  # "likely", "possible", "none"
    basis: list = field(default_factory=list)
    others: list = field(default_factory=list)  # the same attack as other sensors heard it

    @property
    def sensor(self) -> str:
        return self.head.get("_sensor") or self.head.get("sensor") or "local"

    def bssids(self) -> set:
        return {n["bssid"] for n in (self.campaign or {}).get("networks", [])} | {d["bssid"] for d in self.deauths}

    def strength(self) -> float | None:
        """How strongly this sensor heard the attacker, in dBm."""
        pairs = [(d["rssi"]["avg"], d["frames"]) for d in self.deauths if d.get("rssi") and d["severity"] != "info"]
        if not pairs and (self.campaign or {}).get("rssi"):
            return self.campaign["rssi"]["avg"]
        total = sum(n for _, n in pairs)
        return round(sum(r * n for r, n in pairs) / total, 1) if total else None

    def views(self) -> dict[str, dict]:
        """Per sensor that heard this attack: its strength and frame count."""
        out = {}
        for case in [self] + self.others:
            rssi = case.strength()
            if rssi is not None:
                out[case.sensor] = {"rssi": rssi, "frames": case.frames}
        return out

    @property
    def head(self) -> dict:
        return self.campaign or self.deauths[0]

    @property
    def first_ts(self) -> float:
        return min([self.head["first_ts"]] + [d["first_ts"] for d in self.deauths])

    @property
    def last_ts(self) -> float:
        return max([self.head["last_ts"]] + [d["last_ts"] for d in self.deauths])

    @property
    def frames(self) -> int:
        return sum(n["frames"] for n in self.networks())

    def networks(self) -> list[dict]:
        """Per attacked network: name, channel, frames, clients, attacker and
        access-point strength. Built from the campaign and filled in from the
        per-device incidents, which carry the strength figures."""
        nets: dict[str, dict] = {}
        for net in (self.campaign or {}).get("networks", []):
            nets[net["bssid"]] = {"bssid": net["bssid"], "ssid": net.get("ssid"), "channel": net.get("channel"),
                                  "frames": net.get("frames", 0), "clients": net.get("clients", 0),
                                  "ap_rssi": net.get("ap_rssi"), "rssi": None}
        heard: dict[str, list] = {}
        seen: dict[str, list] = {}  # bssid -> [frames, devices] from the per-device incidents
        for d in self.deauths:
            if d["severity"] != "info":
                tally = seen.setdefault(d["bssid"], [0, 0])
                tally[0] += d["frames"]
                tally[1] += 0 if d.get("broadcast") else 1
            net = nets.setdefault(d["bssid"], {"bssid": d["bssid"], "ssid": d.get("ssid"), "channel": d.get("channel"),
                                               "frames": 0, "clients": 0, "ap_rssi": None, "rssi": None})
            net["ssid"] = net["ssid"] or d.get("ssid")
            if net["ap_rssi"] is None:
                net["ap_rssi"] = d.get("ap_rssi")
            if net["ap_rssi"] is None and d.get("claimed_sender") == d["bssid"]:
                net["ap_rssi"] = d.get("claimed_sender_rssi")  # events from before "ap_rssi" existed
            if d.get("rssi") and d["severity"] != "info":
                heard.setdefault(d["bssid"], []).append((d["rssi"]["avg"], d["frames"]))
        # A campaign's own totals are only as fresh as its last event, which can
        # be minutes old while the attack runs; the per-device incidents are current.
        for bssid, (frames, devices) in seen.items():
            nets[bssid]["frames"] = max(nets[bssid]["frames"], frames)
            nets[bssid]["clients"] = max(nets[bssid]["clients"], devices)
        for bssid, pairs in heard.items():
            total = sum(n for _, n in pairs)
            nets[bssid]["rssi"] = round(sum(r * n for r, n in pairs) / total, 1) if total else None
        return list(nets.values())

    def signature(self) -> str:
        """The attack's shape, as a short phrase. Shared by every device that
        runs the same attack software."""
        reasons: Counter = Counter()
        if self.campaign:
            reasons.update({k: v for k, v in self.campaign.get("reasons", {}).items()})
            mirrored = any(ONE_SOURCE_HINT in e for e in self.campaign.get("evidence", []))
        else:
            mirrored = False
        for d in self.deauths:
            if not self.campaign:
                reasons.update(d.get("reasons", {}))
            if d["severity"] != "info" and min(d.get("from_ap", 0), d.get("from_client", 0)) > 0:
                mirrored = True
        top = reasons.most_common(1)[0][0] if reasons else "?"
        return f"reason code {top}, {'both directions forged' if mirrored else 'one direction'}"


@dataclass
class Actor:
    key: str
    label: str
    named: bool
    sightings: list = field(default_factory=list)
    cases: list = field(default_factory=list)
    similar_to: list = field(default_factory=list)  # named actors with the same attack shape


@dataclass
class Intel:
    actors: dict
    cases: list
    sensors: dict = field(default_factory=dict)  # name -> {"x", "y", ...}, positions in metres
    site: object = None  # intel.site.Site: the map in use, for turning metres back into places

    def case_for(self, row_id: int) -> Case | None:
        for case in self.cases:
            for view in [case] + case.others:
                if view.head.get("_id") == row_id or any(d.get("_id") == row_id for d in view.deauths):
                    return case
        return None

    def locate(self, case: Case) -> dict | None:
        """Where the attacker was, from every sensor that heard this attack."""
        readings = {}
        for name, view in case.views().items():
            place = self.sensors.get(name) or {}
            readings[name] = {"rssi": view["rssi"], "x": place.get("x"), "y": place.get("y")}
        found = locate.estimate(readings)
        site = self.site
        if found is None or site is None:
            return found
        pos = found["position"]
        if pos is None:
            if site.why_not:
                found["why_not"] = site.why_not
            return found
        if site.on_map:
            pos["map"] = site.to_map(pos["x"], pos["y"])
            pos["where"] = site.describe(pos["x"], pos["y"])
            pos["link"] = site.link(pos["x"], pos["y"])
            if pos.get("alternative"):
                alt = pos["alternative"]
                alt["map"] = site.to_map(alt["x"], alt["y"])
                alt["where"] = site.describe(alt["x"], alt["y"])
        return found


def _sighting_key(s: dict) -> str:
    return "pwnagotchi:" + str(s.get("identity") or s.get("name") or s.get("addr") or "unknown")


def _gap(a0: float, a1: float, b0: float, b1: float) -> float:
    """Seconds between two time spans; 0 when they overlap."""
    return max(0.0, b0 - a1, a0 - b1)


def build(incidents: list[dict], sensors: dict | None = None) -> Intel:
    """Group stored incidents into cases and attribute each to an actor."""
    sightings = [i for i in incidents if i["kind"] == "pwnagotchi"]
    campaigns = [i for i in incidents if i["kind"] == "campaign"]
    deauths = [i for i in incidents if i["kind"] == "deauth"]

    actors: dict[str, Actor] = {}
    for s in sightings:
        key = _sighting_key(s)
        actor = actors.get(key)
        if actor is None:
            actor = actors[key] = Actor(key, s.get("name") or "unnamed pwnagotchi", True)
        actor.sightings.append(s)
        if s.get("name"):
            actor.label = s["name"]  # the latest name it used

    cases: list[Case] = []
    used: set[int] = set()
    for camp in campaigns:
        bssids = {n["bssid"] for n in camp.get("networks", [])}
        case = Case(camp)
        for d in deauths:
            if (id(d) not in used and d["bssid"] in bssids and d.get("_sensor") == camp.get("_sensor")
                    and d["first_ts"] >= camp["first_ts"] - _JOIN_SLACK
                    and (camp.get("_open") or d["last_ts"] <= camp["last_ts"] + _JOIN_SLACK)):
                case.deauths.append(d)
                used.add(id(d))
        cases.append(case)
    # Attacks that never became a campaign (one network, however many devices):
    # an attacker works through a network's devices one after another, so
    # attack-level incidents close together in time are one attack. Lesser
    # incidents on the same networks in the same stretch belong to it too.
    loose = sorted((d for d in deauths if id(d) not in used and d["severity"] == "attack"),
                   key=lambda d: d["first_ts"])
    latest: dict[str, Case] = {}  # per sensor: the attack its next incident may belong to
    for d in loose:
        last = latest.get(d.get("_sensor"))
        if last is not None and d["first_ts"] - max(x["last_ts"] for x in last.deauths) <= _SAME_SWEEP:
            last.deauths.append(d)
        else:
            last = latest[d.get("_sensor")] = Case(None, [d])
            cases.append(last)
        used.add(id(d))
    for case in cases:
        if case.campaign is not None:
            continue
        first, last_ts = case.deauths[0]["first_ts"], max(x["last_ts"] for x in case.deauths)
        nets = {x["bssid"] for x in case.deauths}
        for d in deauths:
            if (id(d) not in used and d["bssid"] in nets and d.get("_sensor") == case.deauths[0].get("_sensor")
                    and d["first_ts"] >= first - _JOIN_SLACK and d["last_ts"] <= last_ts + _JOIN_SLACK):
                case.deauths.append(d)
                used.add(id(d))
        case.deauths.sort(key=lambda x: (x["severity"] != "attack", x["first_ts"]))
    cases.sort(key=lambda c: c.first_ts)

    # Two sensors that hear the same attack each report it. Fold those into one
    # case, keeping each sensor's view: that is what locating is built on.
    merged: list[Case] = []
    for case in cases:
        for main in merged:
            heard_by = {main.sensor} | {o.sensor for o in main.others}
            if (case.sensor not in heard_by and case.bssids() & main.bssids()
                    and _gap(case.first_ts, case.last_ts, main.first_ts, main.last_ts) <= _SAME_ATTACK):
                main.others.append(case)
                break
        else:
            merged.append(case)
    cases = merged

    for case in cases:
        _attribute(case, sightings, actors)
    by_shape: dict[str, list[str]] = {}
    for actor in actors.values():
        if actor.named:
            for case in actor.cases:
                by_shape.setdefault(case.signature(), []).append(actor.label)
    for actor in actors.values():
        if not actor.named and actor.cases:
            actor.similar_to = sorted(set(by_shape.get(actor.cases[0].signature(), [])))
    return Intel(actors, cases, sensors or {})


def _attribute(case: Case, sightings: list[dict], actors: dict[str, Actor]) -> None:
    rssi = (case.campaign or {}).get("rssi") or case.head.get("rssi")
    best = None  # (gap, strength mismatch, sighting)
    for s in sightings:
        gap = _gap(case.first_ts, case.last_ts, s["first_ts"], s["last_ts"])
        if gap > POSSIBLE_GAP:
            continue
        off = None
        if rssi and s.get("rssi"):
            # Distance between the two strength ranges; 0 when they overlap.
            off = max(0, rssi["min"] - s["rssi"]["max"], s["rssi"]["min"] - rssi["max"])
        rank = (gap > LIKELY_GAP, off if off is not None else RSSI_MATCH, gap)
        if best is None or rank < best[0]:
            best = (rank, gap, off, s)
    if best is not None:
        _, gap, off, s = best
        actor = actors[_sighting_key(s)]
        when = "while it was attacking" if gap == 0 else f"{gap / 60:.0f} min from the attack"
        case.basis.append(f"{actor.label} was advertising {when}")
        matched = off is not None and off <= RSSI_MATCH
        if matched:
            case.basis.append("its advertisements and the attack frames arrived at a matching strength")
        elif off is not None:
            case.basis.append(f"but its advertisements were {off:.0f} dB off the attack frames' strength")
        case.confidence = "likely" if gap <= LIKELY_GAP and matched else "possible"
        case.actor = actor.key
        actor.cases.append(case)
        return
    shape = case.signature()
    key = "unnamed:" + shape
    actor = actors.get(key)
    if actor is None:
        actor = actors[key] = Actor(key, f"Unnamed attacker ({shape})", False)
    case.actor = key
    case.basis.append("no pwnagotchi advertisement was heard near the time of this attack; "
                      "grouped with other attacks of the same shape, which may be more than one device")
    actor.cases.append(case)


def profile(actor: Actor) -> dict:
    """Everything known about an actor, as plain data for display."""
    spans = [(s["first_ts"], s["last_ts"]) for s in actor.sightings] + [(c.first_ts, c.last_ts) for c in actor.cases]
    hours = [0] * 24
    days: Counter = Counter()
    for first, last in spans:
        seen = set()
        t = first
        while t <= last + 1 and len(seen) < 24:
            seen.add(time.localtime(t).tm_hour)
            t += 3600 - (t % 3600) if t % 3600 else 3600
        seen.add(time.localtime(last).tm_hour)
        for hour in seen:
            hours[hour] += 1
        days[time.strftime("%Y-%m-%d", time.localtime(first))] += 1

    reasons: Counter = Counter()
    rates: Counter = Counter()
    channels: set = set()
    from_ap = from_client = retries = frames = 0
    bursts: list[int] = []
    attack_rssi: list[tuple[float, int]] = []
    deltas: list[float] = []
    targets: dict[str, dict] = {}
    for case in actor.cases:
        frames += case.frames
        if case.campaign:
            reasons.update(case.campaign.get("reasons", {}))
            rates.update(case.campaign.get("rates", {}))
            channels.update(case.campaign.get("channels", []))
            if case.campaign.get("rssi"):
                attack_rssi.append((case.campaign["rssi"]["avg"], case.campaign["frames"]))
        for d in case.deauths:
            if d["severity"] == "info":
                continue  # the odd genuine frame swept into a campaign
            if not case.campaign:
                reasons.update(d.get("reasons", {}))
                rates.update(d.get("rates", {}))
                if d.get("rssi"):
                    attack_rssi.append((d["rssi"]["avg"], d["frames"]))
            if d.get("channel") is not None:
                channels.add(d["channel"])
            from_ap += d.get("from_ap", 0)
            from_client += d.get("from_client", 0)
            retries += d.get("retries", 0)
            bursts.append(d["frames"])
        for net in case.networks():
            t = targets.setdefault(net["bssid"], {"bssid": net["bssid"], "ssid": net["ssid"], "times": 0, "frames": 0,
                                                  "clients": 0, "last_ts": 0.0, "rssi": None, "ap_rssi": None})
            t["times"] += 1
            t["frames"] += net["frames"]
            t["clients"] = max(t["clients"], net["clients"])
            t["last_ts"] = max(t["last_ts"], case.last_ts)
            t["ssid"] = t["ssid"] or net["ssid"]
            t["rssi"] = net["rssi"] if net["rssi"] is not None else t["rssi"]
            t["ap_rssi"] = net["ap_rssi"] if net["ap_rssi"] is not None else t["ap_rssi"]
            if net["rssi"] is not None and net["ap_rssi"] is not None:
                deltas.append(net["rssi"] - net["ap_rssi"])

    total = sum(n for _, n in attack_rssi)
    advert = [s["rssi"] for s in actor.sightings if s.get("rssi")]
    latest = max(actor.sightings, key=lambda s: s["last_ts"]) if actor.sightings else None
    tots = [s["pwnd_tot"] for s in sorted(actor.sightings, key=lambda s: s["last_ts"]) if s.get("pwnd_tot") is not None]
    sent = from_ap + from_client
    return {
        "key": actor.key,
        "label": actor.label,
        "named": actor.named,
        "similar_to": actor.similar_to,
        "first_ts": min(s[0] for s in spans) if spans else None,
        "last_ts": max(s[1] for s in spans) if spans else None,
        "days": sorted(days),
        "hours": hours,
        "sightings": len(actor.sightings),
        "attacks": len(actor.cases),
        "attribution": dict(Counter(c.confidence for c in actor.cases)),
        "identity": latest.get("identity") if latest else None,
        "names": sorted({s["name"] for s in actor.sightings if s.get("name")}),
        "addrs": sorted({s["addr"] for s in actor.sightings if s.get("addr")}),
        "versions": sorted({s["version"] for s in actor.sightings if s.get("version")}),
        "deauth_enabled": latest.get("deauth_enabled") if latest else None,
        "associate_enabled": latest.get("associate_enabled") if latest else None,
        "handshakes": (tots[0], tots[-1]) if tots else None,
        "advert_channels": sorted({c for s in actor.sightings for c in s.get("channels", [])}),
        "advert_rssi": {"min": min(r["min"] for r in advert), "max": max(r["max"] for r in advert)} if advert else None,
        "frames": frames,
        "reasons": dict(reasons.most_common()),
        "rates": dict(rates.most_common()),
        "direction": {"from_ap": from_ap, "from_client": from_client,
                      "ap_share": round(from_ap / sent, 2) if sent else None},
        "retry_share": round(retries / sent, 2) if sent else None,
        "burst_median": median(bursts) if bursts else None,
        "attack_channels": sorted(channels),
        "attack_rssi": round(sum(r * n for r, n in attack_rssi) / total, 1) if total else None,
        "vs_ap_median": round(median(deltas), 1) if deltas else None,
        "targets": sorted(targets.values(), key=lambda t: (-t["times"], -t["frames"])),
    }
