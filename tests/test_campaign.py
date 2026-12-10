"""One transmitter working through several networks."""

from dede.tray import text
from dede.tray.model import IncidentStore
from scenarios import AP, AP2, STA, Scenario

AP3 = "aa:bb:cc:00:00:03"
STA2 = "02:11:22:33:44:66"
STA3 = "02:11:22:33:44:77"
NETS = [(AP, "home", -45, STA), (AP2, "cafe", -60, STA2), (AP3, "office", -52, STA3)]


def _baseline(sc):
    for bssid, ssid, rssi, _ in NETS:
        sc.beacons(bssid, ssid, 0.0, 5.0, rssi=rssi)


def _hit(sc, ts, bssid, sta, rssi=-77):
    """What a pwnagotchi's attack looks like from a distance: a frame or two each way."""
    sc.deauth(ts, sta, bssid, bssid, rssi=rssi)
    sc.deauth(ts + 0.4, bssid, sta, bssid, rssi=rssi)


def _campaigns(events):
    return [e for e in events if e["kind"] == "campaign"]


def test_roaming_attacker_is_recognised_across_networks(tmp_path):
    sc = Scenario()
    _baseline(sc)
    for i, (bssid, _, _, sta) in enumerate(NETS):
        _hit(sc, 10.0 + i * 80, bssid, sta)
    events = sc.run(tmp_path / "c.pcap")

    # Each attack alone is too small for the flood detector to call an attack...
    assert {e["severity"] for e in events if e["kind"] == "deauth"} == {"info"}
    # ...together they are one.
    camp = _campaigns(events)
    assert [(e["phase"], e["severity"]) for e in camp] == [
        ("open", "suspicious"), ("escalate", "attack"), ("close", "attack")]
    final = camp[-1]
    assert [n["ssid"] for n in final["networks"]] == ["home", "cafe", "office"]
    assert (final["clients"], final["frames"]) == (3, 6)
    assert final["rssi"] == {"min": -77, "avg": -77.0, "max": -77}
    assert final["reasons"] == {"7": 6}
    assert any("same strength" in line for line in final["evidence"])
    assert any("different strength" in line for line in final["evidence"])


def test_ordinary_housekeeping_on_several_networks_is_not_a_campaign(tmp_path):
    # Real access points dropping idle clients: frames at each AP's own strength,
    # one direction only.
    sc = Scenario()
    _baseline(sc)
    for i, (bssid, _, rssi, sta) in enumerate(NETS):
        sc.deauth(10.0 + i * 60, sta, bssid, bssid, reason=4, rssi=rssi - 1)
        sc.deauth(10.1 + i * 60, sta, bssid, bssid, reason=4, rssi=rssi + 1)
    assert _campaigns(sc.run(tmp_path / "c.pcap")) == []


def test_a_genuine_two_way_goodbye_is_not_forgery(tmp_path):
    # Client and access point both say goodbye, from their own places.
    sc = Scenario()
    _baseline(sc)
    for i, (bssid, _, rssi, sta) in enumerate(NETS):
        sc.deauth(10.0 + i * 60, bssid, sta, bssid, reason=3, rssi=-70)
        sc.deauth(10.2 + i * 60, sta, bssid, bssid, reason=3, rssi=rssi)
    assert _campaigns(sc.run(tmp_path / "c.pcap")) == []


def test_one_network_alone_is_left_to_the_flood_detector(tmp_path):
    sc = Scenario()
    _baseline(sc)
    for i in range(4):
        _hit(sc, 10.0 + i, AP, STA)
    assert _campaigns(sc.run(tmp_path / "c.pcap")) == []


def test_hits_too_far_apart_are_separate(tmp_path):
    sc = Scenario()
    _baseline(sc)
    _hit(sc, 10.0, AP, STA)
    _hit(sc, 10.0 + 700, AP2, STA2)  # beyond the 10-minute window
    assert _campaigns(sc.run(tmp_path / "c.pcap")) == []


def test_campaign_in_the_tray(tmp_path):
    sc = Scenario()
    _baseline(sc)
    for i, (bssid, _, _, sta) in enumerate(NETS):
        _hit(sc, 10.0 + i * 80, bssid, sta)
    camp = _campaigns(sc.run(tmp_path / "c.pcap"))

    store = IncidentStore()
    triggers = [store.apply(e)[1] for e in camp]
    assert triggers == ["suspicious", "attack", "ended"]

    title, body = text.notification(camp[1], "attack")
    assert title == "One attacker is hitting 3 networks"
    # The networks are named as what is under attack; the attacker is a separate line.
    assert "Under attack: home, cafe, office" in body
    assert "Attacker: one unidentified device, heard at -77 dBm" in body
    assert text.notification(camp[2], "ended")[0] == "Roaming attacker has gone quiet"


def test_officer_faces():
    assert text.face({"kind": "pwnagotchi"}, "suspicious").endswith("(◕‿‿◕)")
    assert text.face({"kind": "pwnagotchi", "face": "(☉_☉ )"}, "suspicious") == "(⌐■_■)☞ (☉_☉ )"
    assert text.face({"kind": "pwnagotchi", "face": "x" * 40}, "suspicious").endswith("(◕‿‿◕)")
    assert text.face({"kind": "deauth"}, "attack") == text.STATE_FACES["attack"]
    assert text.face({"kind": "deauth"}, "suspicious") == text.STATE_FACES["suspicious"]
    assert text.face({"kind": "campaign"}, "attack").startswith("🚨")
    assert text.face({"kind": "campaign"}, "ended") == text.face({"kind": "deauth"}, "ended")
    assert set(text.STATE_FACES) == set(text.STATE_LABELS)
