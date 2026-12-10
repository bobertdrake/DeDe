"""A network disconnecting its own devices is not an attack.

Each case is modelled on one seen on a real sensor. The access point beacons
at its usual strength; the deauth frames then arrive at that strength (the
network's own) or at a clearly different one (forged).
"""

import random

from dede.detectors.flood import FloodConfig
from dede.engine import Engine
from dede.intel.store import Store
from scenarios import AP, STA, Scenario

T0 = 1_700_000_000.0

STA2 = "02:11:22:33:44:66"


def _worst(events):
    rank = {"info": 0, "suspicious": 1, "attack": 2}
    deauth = [e for e in events if e["kind"] == "deauth"]
    return max((e["severity"] for e in deauth), key=rank.get, default=None)


def _wobbly_beacons(s, rssi, spread=5, start=T0, end=T0 + 30):
    """Beacons whose strength moves by ``spread`` dB either way, as real ones do."""
    rng = random.Random(1)
    ts = start
    while ts < end:
        s.beacons(AP, "home", ts, ts + 0.1, rssi=rssi + rng.randint(-spread, spread))
        ts += 0.1024


def test_one_message_retransmitted_twenty_times_is_one_message(tmp_path):
    # 08:29: the router told one device it was not connected; the device never
    # acknowledged, so the same frame went out 21 times.
    s = Scenario()
    _wobbly_beacons(s, -16, spread=3)
    for i in range(21):
        s.deauth(T0 + 31 + i * 0.002, dst=STA, src=AP, bssid=AP, reason=7, rssi=-17, seq=900)
    events = s.run(tmp_path / "r.pcap")
    assert _worst(events) == "info"
    assert events[-1]["messages"] == 1 and events[-1]["frames"] == 21


def test_network_disconnects_at_its_own_strength_stay_quiet_despite_wobble(tmp_path):
    # 04:57: ten real messages, all from the access point, at its own strength
    # give or take the usual 5 dB.
    s = Scenario()
    _wobbly_beacons(s, -76)
    rng = random.Random(2)
    for i in range(10):
        s.deauth(T0 + 31 + i * 0.3, dst=STA, src=AP, bssid=AP, reason=2, rssi=-76 + rng.randint(-5, 5))
    events = s.run(tmp_path / "w.pcap")
    assert _worst(events) == "info" and events[-1]["origin"] == "network"


def test_both_directions_at_the_access_points_strength_is_the_network_itself(tmp_path):
    # 21:19 on a mesh/band-steering network: disconnects in both directions,
    # all from where the access point is.
    s = Scenario()
    _wobbly_beacons(s, -65)
    # As recorded: 82 frames, 64 of them retransmissions, about half each way.
    for i in range(10):
        for copy in range(4):
            t = T0 + 31 + i * 0.3 + copy * 0.003
            s.deauth(t, dst=STA, src=AP, bssid=AP, rssi=-67, seq=100 + i)
            s.deauth(t + 0.001, dst=AP, src=STA, bssid=AP, rssi=-67, seq=200 + i)
    events = s.run(tmp_path / "m.pcap")
    assert _worst(events) == "info" and events[-1]["frames"] == 80 and events[-1]["messages"] == 20
    assert not [e for e in events if e["kind"] == "campaign"]


def test_forged_frames_far_from_the_access_points_strength_are_still_an_attack(tmp_path):
    # 21:35: the attacker was 35 dB louder than the access point it imitated.
    s = Scenario()
    _wobbly_beacons(s, -65)
    for i in range(64):
        s.deauth(T0 + 31 + i * 0.004, dst=STA, src=AP, bssid=AP, rssi=-30, seq=i)
        s.deauth(T0 + 31.001 + i * 0.004, dst=AP, src=STA, bssid=AP, rssi=-30, seq=i)
    events = s.run(tmp_path / "a.pcap")
    assert _worst(events) == "attack"
    assert events[-1]["origin"] == "forged" and abs(events[-1]["origin_delta"] - 35) < 3


def test_in_between_is_listed_as_unclear_but_never_an_attack(tmp_path):
    s = Scenario()
    _wobbly_beacons(s, -65, spread=2)
    for i in range(30):
        s.deauth(T0 + 31 + i * 0.05, dst=STA, src=AP, bssid=AP, rssi=-54, seq=i)
    events = s.run(tmp_path / "u.pcap")
    assert _worst(events) == "suspicious" and events[-1]["origin"] == "unclear"


def test_a_device_with_a_wide_swing_gets_a_wider_tolerance(tmp_path):
    s = Scenario()
    _wobbly_beacons(s, -70, spread=9)  # an access point at the edge of range
    for i in range(20):
        s.deauth(T0 + 31 + i * 0.05, dst=STA, src=AP, bssid=AP, rssi=-80, seq=i)
    assert _worst(s.run(tmp_path / "s.pcap")) == "info"


def test_a_huge_flood_from_the_network_itself_is_worth_a_look_but_not_an_alarm(tmp_path):
    s = Scenario()
    _wobbly_beacons(s, -60)
    for i in range(80):
        s.deauth(T0 + 31 + i * 0.05, dst=STA, src=AP, bssid=AP, rssi=-60, seq=i)
    events = s.run(tmp_path / "f.pcap")
    assert _worst(events) == "suspicious" and "far more than usual" in events[-1]["evidence"][-1]


def test_trusted_network_is_never_raised_for_its_own_disconnects_but_still_for_forged_ones(tmp_path):
    def run(rssi, name):
        s = Scenario()
        _wobbly_beacons(s, -60)
        for i in range(80):
            s.deauth(T0 + 31 + i * 0.05, dst=STA, src=AP, bssid=AP, rssi=rssi, seq=i)
        engine = Engine(FloodConfig(trusted=frozenset({"home"})))
        return s.run(tmp_path / name, engine=engine)

    assert _worst(run(-60, "t1.pcap")) == "info"
    assert _worst(run(-25, "t2.pcap")) == "attack"


def test_unknown_access_point_falls_back_to_counting_messages(tmp_path):
    s = Scenario()  # no beacons: nothing to compare with
    for i in range(12):
        s.deauth(T0 + i * 0.05, dst=STA, src=AP, bssid=AP, rssi=-60, seq=i)
    events = s.run(tmp_path / "n.pcap")
    assert _worst(events) == "attack" and events[-1]["origin"] is None


def test_stored_false_alarms_are_reassessed_and_real_attacks_kept():
    store = Store(":memory:")

    def inc(n, sev, rssi, ap, frames, retries, ssid="home"):
        store.record({"kind": "deauth", "incident": n, "first_ts": T0 + n * 100, "last_ts": T0 + n * 100 + 1,
                      "phase": "close", "severity": sev, "bssid": AP, "ssid": ssid, "client": STA,
                      "frames": frames, "retries": retries, "rssi": {"avg": rssi}, "ap_rssi": ap, "evidence": []})

    inc(1, "attack", -16.9, -15.7, 21, 18)  # the router, retrying one message
    inc(2, "suspicious", -66.0, -65.2, 7, 6)
    inc(3, "attack", -67.1, None, 33, 30)  # no reading of its own: uses the network's usual
    inc(4, "attack", -30.0, -64.7, 867, 742)  # forged
    changed = store.reassess()
    assert sorted(r["incident"] for r, _ in changed) == [1, 2, 3]
    assert [r["severity"] for r in store.incidents()] == ["info", "info", "info", "attack"]
    assert store.reassess() == []  # once is enough
