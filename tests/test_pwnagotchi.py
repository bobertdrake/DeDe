"""Pwnagotchi advertisement decoding and detection."""

import gzip
import json
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt

from dede.frames import parse_dot11, parse_pwngrid
from dede.tray import text, view
from dede.tray.model import SUSPICIOUS, WATCHING, IncidentStore
from scenarios import AP, STA, Scenario

T0 = 1_700_000_000.0
UNIT = "b8:27:eb:12:34:56"
IDENTITY = "32e9f315e92d974342c93d0fd952a914bfb4e6838953536ea6f63d54db6b9610"
ADVERT = {
    "name": "alpha", "version": "1.5.5", "identity": IDENTITY, "face": "(◕‿‿◕)",
    "pwnd_run": 3, "pwnd_tot": 142, "uptime": 3725, "epoch": 12,
    "policy": {"deauth": True, "associate": True, "channels": [], "min_rssi": -200},
}


def advert_frame(advert=ADVERT, compress=False, unit=UNIT) -> bytes:
    payload = json.dumps(advert).encode()
    pkt = Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="de:ad:be:ef:de:ad", addr3=unit) / Dot11Beacon()
    pkt = pkt / Dot11Elt(ID=224, info=advert["identity"].encode())
    if compress:
        payload = gzip.compress(payload)
        pkt = pkt / Dot11Elt(ID=223, info=b"\x01")
    for i in range(0, len(payload), 255):  # pwngrid chunk size
        pkt = pkt / Dot11Elt(ID=222, info=payload[i:i + 255])
    return bytes(pkt)


def test_parse_advertisement_plain_and_gzip_multichunk():
    big = {**ADVERT, "policy": {**ADVERT["policy"], "pad": "x" * 600}}
    for frame_bytes, expected in ((advert_frame(), ADVERT), (advert_frame(big), big),
                                  (advert_frame(big, compress=True), big)):
        info = parse_pwngrid(parse_dot11(frame_bytes).body)
        assert info == expected


def test_parse_rejects_garbage_and_non_adverts():
    beacon = bytes(Dot11(type=0, subtype=8, addr2=AP, addr3=AP) / Dot11Beacon() / Dot11Elt(ID=0, info=b"home"))
    assert parse_pwngrid(parse_dot11(beacon).body) is None
    bad = bytes(Dot11(type=0, subtype=8, addr2="de:ad:be:ef:de:ad", addr3=UNIT) / Dot11Beacon()
                / Dot11Elt(ID=223, info=b"\x01") / Dot11Elt(ID=222, info=b"not gzip at all"))
    assert parse_pwngrid(parse_dot11(bad).body) is None
    not_obj = bytes(Dot11(type=0, subtype=8, addr2="de:ad:be:ef:de:ad", addr3=UNIT) / Dot11Beacon()
                    / Dot11Elt(ID=222, info=b"[1,2,3]"))
    assert parse_pwngrid(parse_dot11(not_obj).body) is None


def _run(tmp_path, build):
    s = Scenario()
    build(s)
    return s.run(tmp_path / "pwn.pcap")


def test_unit_in_range_opens_updates_and_closes(tmp_path):
    def build(s):
        s.beacons(AP, "home", T0, T0 + 5)
        for i in range(100):  # one advert a second, hopping channels as it goes
            s.add(T0 + i, advert_frame(compress=True), rssi=-40 - i % 5, freq=2412 + 5 * (i % 3))

    events = [e for e in _run(tmp_path, build) if e["kind"] == "pwnagotchi"]
    assert [e["phase"] for e in events] == ["open", "update", "update", "update", "close"]
    first, last = events[0], events[-1]
    assert first["severity"] == "suspicious"
    assert (first["name"], first["identity"], first["version"]) == ("alpha", IDENTITY, "1.5.5")
    assert (first["pwnd_run"], first["pwnd_tot"], first["uptime"]) == (3, 142, 3725)
    assert first["deauth_enabled"] is True and first["associate_enabled"] is True
    assert first["addr"] == UNIT
    assert last["beacons"] == 100
    assert last["channels"] == [1, 2, 3]
    assert last["rssi"] == {"min": -44, "avg": -42.0, "max": -40, "last": -44}
    assert len({e["incident"] for e in events}) == 1


def test_two_units_are_tracked_separately_and_not_baselined(tmp_path):
    other = {**ADVERT, "name": "bravo", "identity": "ff" * 32}

    def build(s):
        s.add(T0, advert_frame())
        s.add(T0 + 1, advert_frame(other, unit="b8:27:eb:aa:bb:cc"))

    events = _run(tmp_path, build)
    assert sorted(e["name"] for e in events if e["phase"] == "open") == ["alpha", "bravo"]


def test_hostile_field_types_do_not_break_the_event(tmp_path):
    weird = {"name": ["not", "a", "string"], "identity": IDENTITY, "pwnd_run": "many", "policy": "nope",
             "uptime": True}
    event = _run(tmp_path, lambda s: s.add(T0, advert_frame(weird)))[0]
    assert event["name"] is None and event["pwnd_run"] is None and event["uptime"] is None
    assert event["deauth_enabled"] is None
    assert "unnamed" in text.notification(event, "suspicious")[0]
    assert "Identity" in view.sighting_html(event)


def test_pwnagotchi_with_its_deauth_burst(tmp_path):
    def build(s):
        s.beacons(AP, "home", T0, T0 + 12)
        s.add(T0 + 1, advert_frame(), rssi=-25)
        for i in range(64):  # bettercap: 64 frames each way, reason 6; 20 dB louder than the real access point
            s.deauth(T0 + 5 + i * 0.004, dst=STA, src=AP, bssid=AP, reason=6, rssi=-25, seq=i)
            s.deauth(T0 + 5.001 + i * 0.004, dst=AP, src=STA, bssid=AP, reason=6, rssi=-25, seq=i)

    events = _run(tmp_path, build)
    kinds = {(e["kind"], e["severity"]) for e in events}
    assert ("pwnagotchi", "suspicious") in kinds and ("deauth", "attack") in kinds

    store = IncidentStore()
    store.set_connected(True)
    triggers = [store.apply(e)[1] for e in events]
    assert triggers.count("suspicious") == 2  # the unit, and the burst on its way up
    assert triggers.count("attack") == 1
    assert len(store.entries) == 2  # same incident number, different kinds: kept apart


def test_tray_text_and_state(tmp_path):
    events = _run(tmp_path, lambda s: s.add(T0, advert_frame(), rssi=-41, freq=2437))
    store = IncidentStore()
    store.set_connected(True)
    assert store.apply(events[0])[1] == "suspicious"
    assert store.state() == SUSPICIOUS
    assert store.apply(events[1])[1] is None  # leaving range is not worth a popup
    assert store.state() == WATCHING

    title, body = text.notification(events[0], "suspicious")
    assert title == "Pwnagotchi in range: alpha"
    assert "Signal -41 dBm, channel 6" in body
    assert "Handshakes captured: 3 this session, 142 total" in body
    assert "Deauth attacks: ON" in body

    detail = view.sighting_html(events[0])
    assert IDENTITY in detail and "1h 2m" in detail and UNIT in detail
    assert "describes the attacker" in detail
    assert view.sighting_card(events[0])["title"] == "Pwnagotchi in range: alpha"
