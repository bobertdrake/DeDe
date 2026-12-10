"""Incident store, attacker profiles and incident reports."""

import os

from dede.intel import report
from dede.intel.profile import build, profile
from dede.intel.recorder import Recorder
from dede.intel.store import Store
from scenarios import Scenario
from test_campaign import NETS, _baseline, _hit

IDENTITY = "ab12cd34" + "0" * 56


def _sighting(first, last, rssi=(-80, -70), name="alpha", incident=1, **extra):
    event = {"ts": last, "kind": "pwnagotchi", "phase": "close", "incident": incident, "severity": "suspicious",
             "name": name, "identity": IDENTITY, "version": "2.9.5.8", "addr": "02:aa:00:00:00:33",
             "pwnd_tot": 73, "deauth_enabled": True, "associate_enabled": True, "channels": [6, 44],
             "rssi": {"min": rssi[0], "avg": sum(rssi) / 2, "max": rssi[1], "last": rssi[1]},
             "beacons": 6, "first_ts": first, "last_ts": last, "duration": last - first}
    event.update(extra)
    return event


def _attack(tmp_path, start=10.0, name="c.pcap"):
    """A roaming attack on three networks, as events from the real engine."""
    sc = Scenario()
    _baseline(sc)
    for i, (bssid, _, _, sta) in enumerate(NETS):
        _hit(sc, start + i * 80, bssid, sta)
    return sc.run(tmp_path / name)


def _recorder(tmp_path, clock=None):
    return Recorder(Store(str(tmp_path / "d.db")), str(tmp_path / "reports"), clock or (lambda: 1000.0))


def test_store_keeps_the_latest_state_and_the_worst_severity(tmp_path):
    store = Store(str(tmp_path / "d.db"))
    base = {"kind": "deauth", "incident": 4, "first_ts": 5.0, "bssid": "aa", "frames": 1}
    a = store.record({**base, "phase": "open", "severity": "info", "last_ts": 5.0})
    b = store.record({**base, "phase": "escalate", "severity": "attack", "last_ts": 9.0, "frames": 40})
    c = store.record({**base, "phase": "close", "severity": "suspicious", "last_ts": 12.0, "frames": 41})
    assert a == b == c
    assert store.record({"kind": "status", "ts": 1.0}) is None
    (row,) = store.incidents()
    assert (row["frames"], row["severity"], row["_open"], row["_sensor"]) == (41, "attack", False, "local")
    # The same incident number from another sensor, or a restarted one, is a different incident.
    assert store.record({**base, "phase": "open", "severity": "info", "last_ts": 5.0, "sensor": "lobby"}) != a
    assert store.record({**base, "phase": "open", "severity": "info", "first_ts": 99.0, "last_ts": 99.0}) != a
    assert len(store.incidents()) == 3 and len(store.incidents(since=50.0)) == 1
    Store(str(tmp_path / "d.db")).close_open()
    assert not any(i["_open"] for i in store.incidents())


def test_attack_is_grouped_and_left_unnamed_without_an_advert(tmp_path):
    rec = _recorder(tmp_path)
    for event in _attack(tmp_path):
        rec.handle(event)
    intel = build(rec.store.incidents())
    (case,) = intel.cases
    assert case.campaign and len(case.deauths) == 3 and case.confidence == "none"
    actor = intel.actors[case.actor]
    assert not actor.named and "reason code 7, both directions forged" in actor.label
    assert [n["ssid"] for n in case.networks()] == ["home", "cafe", "office"]


def test_advert_near_the_attack_names_the_attacker(tmp_path):
    events = _attack(tmp_path)
    first = min(e["first_ts"] for e in events if e["kind"] == "campaign")
    rec = _recorder(tmp_path)
    for event in events + [_sighting(first + 20, first + 90, rssi=(-80, -72))]:
        rec.handle(event)
    intel = build(rec.store.incidents())
    (case,) = intel.cases
    assert (case.confidence, intel.actors[case.actor].label) == ("likely", "alpha")
    assert any("matching strength" in b for b in case.basis)

    p = profile(intel.actors[case.actor])
    assert (p["attacks"], p["sightings"], p["identity"], p["frames"]) == (1, 1, IDENTITY, 6)
    assert p["reasons"] == {"7": 6} and p["attack_rssi"] == -77.0
    assert {t["ssid"] for t in p["targets"]} == {"home", "cafe", "office"}
    assert sum(1 for n in p["hours"] if n) >= 1 and p["handshakes"] == (73, 73)


def test_distant_or_mismatched_adverts_are_only_possible_or_ignored(tmp_path):
    events = _attack(tmp_path)
    first = min(e["first_ts"] for e in events if e["kind"] == "campaign")

    def confidence(sighting):
        store = Store(":memory:")
        for event in events + [sighting]:
            store.record(event)
        (case,) = build(store.incidents()).cases
        return case.confidence

    assert confidence(_sighting(first - 1200, first - 900)) == "possible"  # 15 minutes earlier
    assert confidence(_sighting(first + 20, first + 90, rssi=(-40, -30))) == "possible"  # wrong strength
    assert confidence(_sighting(first - 9000, first - 8000)) == "none"  # hours earlier


def test_unnamed_attack_points_at_a_named_one_of_the_same_shape(tmp_path):
    store = Store(":memory:")
    one = _attack(tmp_path, name="a.pcap")
    first = min(e["first_ts"] for e in one if e["kind"] == "campaign")
    for event in one + [_sighting(first + 20, first + 90)]:
        store.record(event)
    for event in _attack(tmp_path, start=20000.0, name="b.pcap"):
        store.record({**event, "incident": event["incident"] + 100})
    intel = build(store.incidents())
    unnamed = [a for a in intel.actors.values() if not a.named]
    assert len(intel.cases) == 2 and len(unnamed) == 1 and unnamed[0].similar_to == ["alpha"]


def test_report_is_written_for_an_attack_and_escapes_names_off_the_air(tmp_path):
    events = _attack(tmp_path)
    nasty = "<script>alert(1)</script>"
    for event in events:
        if event["kind"] == "campaign":
            event["networks"][0]["ssid"] = nasty
    now = [1000.0]
    rec = _recorder(tmp_path, clock=lambda: now[0])
    paths = []
    for event in events + [_sighting(100.0, 180.0, name="<b>pwn</b>")]:
        now[0] += 120
        paths.append(rec.handle(event))
    written = [p for p in paths if p]
    assert len(set(written)) == 1  # one attack, one report, rewritten as it grew
    page = open(written[0], encoding="utf-8").read()
    assert nasty not in page and "&lt;script&gt;" in page
    assert "Targets: the networks attacked" in page and "cafe" in page and "Attacker profile so far" in page
    assert rec.store.reports()[0][1] == written[0]

    profiles = open(rec.write_profiles(), encoding="utf-8").read()
    assert "<b>pwn</b>" not in profiles and "&lt;b&gt;pwn&lt;/b&gt;" in profiles


def test_single_network_attack_gets_its_own_report_when_it_ends(tmp_path, flood_events):
    rec = _recorder(tmp_path)
    paths = [rec.handle(event) for event in flood_events]
    assert [bool(p) for p in paths[:-1]] == [False] * (len(paths) - 1) and paths[-1]
    assert flood_events[-1]["phase"] == "close"
    assert "Deauth attack on" in open(paths[-1], encoding="utf-8").read()


def test_report_for_one_device_is_replaced_by_the_roaming_attack_it_was_part_of(tmp_path):
    rec = _recorder(tmp_path)
    store = rec.store
    d = {"kind": "deauth", "incident": 1, "first_ts": 100.0, "last_ts": 101.0, "phase": "close", "severity": "attack",
         "bssid": "aa:bb:cc:00:00:01", "ssid": "home", "client": "02:11:22:33:44:55", "broadcast": False,
         "channel": 6, "frames": 80, "from_ap": 40, "from_client": 40, "retries": 0, "reasons": {"7": 80},
         "rates": {"1": 80}, "rssi": {"min": -60, "avg": -58.0, "max": -56}, "ap_rssi": -80.0, "evidence": []}
    alone = rec.handle(d)
    assert alone and os.path.exists(alone)
    camp = {"kind": "campaign", "incident": 1, "first_ts": 100.0, "last_ts": 300.0, "phase": "close",
            "severity": "attack", "frames": 200, "clients": 3, "reasons": {"7": 200}, "rates": {"1": 200},
            "channels": [6], "rssi": {"min": -60, "avg": -58.0, "max": -56}, "evidence": [],
            "networks": [{"bssid": "aa:bb:cc:00:00:01", "ssid": "home", "channel": 6, "clients": 1, "frames": 80}]}
    whole = rec.handle(camp)
    assert whole and whole != alone and not os.path.exists(alone)
    assert [path for _, path, _ in store.reports()] == [whole]
    page = open(whole, encoding="utf-8").read()
    assert "+22 dB" in page  # attacker at -58 against an access point normally at -80
