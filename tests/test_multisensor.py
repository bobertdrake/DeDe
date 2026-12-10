"""Several sensors: naming, the network feed, merging their views, locating."""

import json
import math
import socket
import time

from dede.intel import locate
from dede.intel.profile import build
from dede.intel.recorder import Recorder
from dede.intel.store import Store
from dede.publish import EventPublisher, parse_endpoint
from dede.tray import view

SENSORS = {"lobby": (0.0, 0.0), "lab": (20.0, 0.0), "store": (0.0, 15.0), "dock": (20.0, 15.0)}


def _heard(tx, power=-40.0, n=3.0, noise=None):
    """What each sensor would read from a transmitter at ``tx``."""
    out = {}
    for i, (name, (x, y)) in enumerate(SENSORS.items()):
        d = max(1.0, math.hypot(tx[0] - x, tx[1] - y))
        out[name] = {"x": x, "y": y, "rssi": power - 10 * n * math.log10(d) + (noise[i] if noise else 0.0)}
    return out


def test_position_is_found_from_four_sensors():
    found = locate.estimate(_heard((14.0, 4.0)))
    pos = found["position"]
    assert math.hypot(pos["x"] - 14.0, pos["y"] - 4.0) < 1.5 and pos["misfit"] < 0.5
    assert found["nearest"] == "lab" and not pos["outside"]


def test_noisy_readings_still_land_within_the_stated_area():
    import random
    rng = random.Random(3)
    held = 0
    for _ in range(12):
        tx = (rng.uniform(2, 18), rng.uniform(2, 13))
        pos = locate.estimate(_heard(tx, noise=[rng.gauss(0, 4.0) for _ in SENSORS]))["position"]
        held += math.hypot(pos["x"] - tx[0], pos["y"] - tx[1]) <= pos["radius"]
    assert held >= 9  # the area is meant to hold the transmitter about four times in five


def test_same_readings_always_give_the_same_answer():
    assert locate.estimate(_heard((6.0, 10.0))) == locate.estimate(_heard((6.0, 10.0)))


def test_too_few_or_badly_placed_sensors_give_no_position_but_say_which_is_nearest():
    readings = _heard((14.0, 4.0))
    assert locate.estimate({"lab": readings["lab"]}) is None

    two = locate.estimate({k: readings[k] for k in ("lobby", "lab")})
    assert two["position"] is None and two["nearest"] == "lab" and "needs three" in two["why_not"]

    line = {"a": {"x": 0, "y": 0, "rssi": -60}, "b": {"x": 10, "y": 0, "rssi": -50}, "c": {"x": 20, "y": 0, "rssi": -70}}
    assert locate.estimate(line)["position"] is None and "in a line" in locate.estimate(line)["why_not"]

    unplaced = {k: {**v, "x": None, "y": None} for k, v in readings.items()}
    assert locate.estimate(unplaced)["position"] is None


def test_transmitter_outside_the_sensors_is_flagged_as_direction_only():
    found = locate.estimate(_heard((60.0, 7.0)))
    assert found["position"]["outside"] and found["position"]["x"] > 20.0


def test_mirror_image_position_is_reported_as_an_alternative():
    # Four sensors on a rectangle lie on one circle: a point inside it and its
    # mirror image outside produce the same strength ratios.
    pos = locate.estimate(_heard((14.0, 4.0)))["position"]
    assert pos["alternative"] and math.hypot(pos["alternative"]["x"] - 14.0, pos["alternative"]["y"] - 4.0) > 20


def _incident(sensor, incident, rssi, first=100.0, client="02:11:22:33:44:55", bssid="aa:bb:cc:00:00:01"):
    return {"sensor": sensor, "kind": "deauth", "incident": incident, "first_ts": first, "last_ts": first + 4,
            "phase": "close", "severity": "attack", "bssid": bssid, "ssid": "home", "client": client,
            "broadcast": False, "channel": 6, "frames": 60, "from_ap": 30, "from_client": 30, "retries": 0,
            "reasons": {"7": 60}, "rates": {"1": 60}, "rssi": {"min": rssi - 1, "avg": rssi, "max": rssi + 1},
            "ap_rssi": -70.0, "evidence": []}


def test_one_attack_heard_by_several_sensors_is_one_case_with_a_location(tmp_path):
    rec = Recorder(Store(str(tmp_path / "d.db")), str(tmp_path / "reports"), clock=lambda: 1000.0)
    readings = _heard((14.0, 4.0))
    for i, (name, (x, y)) in enumerate(SENSORS.items()):
        rec.handle({"kind": "status", "ts": 90.0, "sensor": name, "position": [x, y], "packets": 10})
        rec.handle(_incident(name, 1, round(readings[name]["rssi"], 1), first=100.0 + i * 2))
    intel = rec.intel()
    (case,) = intel.cases  # not four attacks
    assert set(case.views()) == set(SENSORS) and len(case.others) == 3
    found = intel.locate(case)
    assert math.hypot(found["position"]["x"] - 14.0, found["position"]["y"] - 4.0) < 2.0

    assert view.attack_card(case, intel)["sub"].endswith("4 sensors")
    assert "Estimated at" in view.attack_html(case, intel) and "Nearest to <b>lab</b>" in view.attack_html(case, intel)
    page = open(rec.write_report(case.head["_id"]), encoding="utf-8").read()
    assert "Where the attacker was" in page and "lab" in page and "<circle" in page


def test_a_sweep_heard_by_several_sensors_is_still_one_attack():
    store = Store(":memory:")
    for i, name in enumerate(SENSORS):
        for c in range(3):  # three devices, heard by every sensor, interleaved in time
            store.record(_incident(name, c + 1, -60.0 - i, first=100.0 + c * 5 + i, client=f"02:00:00:00:00:0{c}"))
    (case,) = build(store.incidents()).cases
    assert len(case.deauths) == 3 and len(case.views()) == 4


def test_attacks_at_the_same_time_on_different_networks_stay_separate(tmp_path):
    store = Store(":memory:")
    store.record(_incident("lobby", 1, -50.0))
    store.record(_incident("lab", 1, -60.0, bssid="aa:bb:cc:00:00:09"))
    assert len(build(store.incidents()).cases) == 2


def test_a_sweep_through_one_networks_devices_is_one_attack():
    store = Store(":memory:")
    for i in range(6):  # six devices, a few seconds apart
        store.record(_incident("lobby", i + 1, -67.0, first=100.0 + i * 6, client=f"02:00:00:00:00:{i:02x}"))
    store.record(_incident("lobby", 50, -67.0, first=2000.0))  # half an hour later: another attack
    intel = build(store.incidents())
    assert [len(c.deauths) for c in intel.cases] == [6, 1]
    assert intel.cases[0].frames == 360 and intel.cases[0].networks()[0]["clients"] == 6


def test_older_state_resent_by_a_sensor_does_not_replace_a_newer_one():
    store = Store(":memory:")
    base = _incident("lobby", 1, -60.0)
    store.record({**base, "phase": "escalate", "frames": 10, "last_ts": 101.0})
    store.record({**base, "phase": "close", "frames": 82, "last_ts": 104.0})
    store.record({**base, "phase": "escalate", "frames": 10, "last_ts": 101.0})  # the backlog, again
    store.record({**base, "phase": "escalate", "frames": 82, "last_ts": 104.0})  # same moment, but not closed
    (row,) = store.incidents()
    assert (row["frames"], row["_open"]) == (82, False)


_partial = {}


def _read_lines(sock, want, timeout=3.0):
    """Up to ``want`` whole lines; a line cut short is kept for the next call."""
    sock.settimeout(0.2)
    buf, deadline = _partial.pop(sock, b""), time.monotonic() + timeout
    while buf.count(b"\n") < want and time.monotonic() < deadline:
        try:
            buf += sock.recv(1 << 16)
        except TimeoutError:
            pass
    *lines, rest = buf.split(b"\n")
    _partial[sock] = b"\n".join(lines[want:] + [rest])
    return [json.loads(line) for line in lines[:want] if line]


def test_feed_is_served_over_tcp_and_marks_its_backlog(tmp_path):
    assert parse_endpoint("10.0.0.5:9000") == ("10.0.0.5", 9000)
    assert parse_endpoint(":9000") == ("0.0.0.0", 9000) and parse_endpoint("10.0.0.5")[0] == "10.0.0.5"

    pub = EventPublisher(str(tmp_path / "e.sock"), listen=("127.0.0.1", 0))
    port = pub._tcp.getsockname()[1]
    try:
        pub.publish({"kind": "status", "ts": 1.0})
        client = socket.create_connection(("127.0.0.1", port))
        pub.poll()
        pub.publish({"kind": "status", "ts": 2.0})
        lines = _read_lines(client, 3)
        assert lines == [{"kind": "backlog", "count": 1}, {"kind": "status", "ts": 1.0}, {"kind": "status", "ts": 2.0}]
        client.close()
    finally:
        pub.close()


def test_a_client_too_busy_to_read_is_kept_and_caught_up(tmp_path):
    pub = EventPublisher(str(tmp_path / "e.sock"))
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.connect(str(tmp_path / "e.sock"))
        pub.poll()
        big = "x" * 4000
        for i in range(400):  # far more than a socket buffer holds, with the client not reading
            pub.publish({"kind": "status", "ts": float(i), "pad": big})
        assert pub.client_count == 1  # still connected
        got = []
        deadline = time.monotonic() + 5
        while len(got) < 401 and time.monotonic() < deadline:
            pub.poll()
            got += _read_lines(client, 401 - len(got), timeout=0.2)
        assert [e["ts"] for e in got[1:]] == [float(i) for i in range(400)]  # nothing lost, in order
    finally:
        client.close()
        pub.close()


def test_sensor_tags_its_events_with_its_name_and_position():
    from test_sensor import FakePublisher, FakeSource

    from dede.channels import Scheduler
    from dede.engine import Engine
    from dede.sensor import Sensor

    pub = FakePublisher()
    sensor = Sensor(FakeSource(), Engine(), Scheduler([2412], dwell=0.25), pub, "wlan9",
                    set_frequency=lambda _i, _f: None, name="lobby", position=(3.0, 4.5))
    sensor.step(0.0)
    sensor.step(10.0)
    status = [e for e in pub.events if e["kind"] == "status"][-1]
    assert status["sensor"] == "lobby" and status["position"] == [3.0, 4.5]
