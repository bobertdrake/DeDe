"""Maps: the coordinate math, where sensors are stored, and locating on a map."""

import math

import pytest

from dede.intel import geo
from dede.intel.profile import build
from dede.intel.recorder import Recorder
from dede.intel.site import load, sensor_positions
from dede.intel.store import Store
from test_multisensor import _incident

LAT0, LON0 = 48.85837, 2.29448  # an arbitrary public place


def test_web_mercator_round_trip_and_known_values():
    assert geo.to_world(0.0, 0.0, 0) == pytest.approx((128.0, 128.0))
    assert geo.metres_per_pixel(0.0, 0) == pytest.approx(156543.03, rel=1e-6)
    for lat, lon, z in [(LAT0, LON0, 18), (-33.86, 151.21, 12), (64.1, -21.9, 5)]:
        x, y = geo.to_world(lat, lon, z)
        assert geo.from_world(x, y, z) == pytest.approx((lat, lon), abs=1e-9)


def test_local_metres_agree_with_great_circle_distance():
    frame = geo.StreetFrame(LAT0, LON0)
    for x, y in [(300.0, 0.0), (0.0, -450.0), (800.0, 600.0)]:
        lat, lon = frame.from_m(x, y)
        assert frame.to_m(lat, lon) == pytest.approx((x, y), abs=1e-6)
        assert geo.distance(LAT0, LON0, lat, lon) == pytest.approx(math.hypot(x, y), rel=5e-3)


def test_picture_scale_from_a_line():
    scale = geo.scale_from_line(20, 20, 1180, 20, 29.0)
    assert scale == pytest.approx(0.025)
    frame = geo.ImageFrame(scale)
    assert frame.to_m(400, 200) == pytest.approx((10.0, -5.0))
    assert frame.from_m(10.0, -5.0) == pytest.approx((400, 200))
    with pytest.raises(ValueError, match="too close"):
        geo.scale_from_line(10, 10, 12, 11, 5)
    with pytest.raises(ValueError, match="more than 0"):
        geo.scale_from_line(0, 0, 100, 0, 0)


def test_typed_coordinates():
    assert geo.parse_latlon("48.85837, 2.29448") == (48.85837, 2.29448)
    assert geo.parse_latlon("-33.86 151.21") == (-33.86, 151.21)
    assert geo.parse_latlon("10 Downing Street") is None
    assert geo.parse_latlon("95, 10") is None


def test_store_keeps_maps_placements_and_settings(tmp_path):
    store = Store(":memory:")
    street = store.street_map()
    assert store.street_map() == street and store.active_map() == street
    plan = store.add_image_map("ground floor", str(tmp_path / "plan.png"))
    assert [m["kind"] for m in store.maps()] == ["street", "image"]
    store.set_scale(plan, {"ax": 0, "ay": 0, "bx": 100, "by": 0, "metres": 5}, 0.05)
    assert store.map(plan)["scale"] == 0.05 and store.map(plan)["line"]["metres"] == 5
    store.set_setting("active_map", plan)
    store.place(plan, "lobby", 10, 20)
    store.place(plan, "lobby", 11, 21)
    store.place(street, "lobby", LAT0, LON0)
    assert store.placements(plan) == {"lobby": (11, 21)} and store.active_map() == plan
    assert store.remove_map(plan) == str(tmp_path / "plan.png")
    assert store.placements(plan) == {} and store.active_map() == street
    assert store.remove_map(street) is None  # the street map always stays
    store.set_setting("street_view", {"lat": 1.5, "lon": 2.5, "zoom": 17})
    assert store.setting("street_view") == {"lat": 1.5, "lon": 2.5, "zoom": 17}


def _heard(sensors_m: dict, tx: tuple, power=-35.0, n=3.0) -> dict:
    return {name: round(power - 10 * n * math.log10(max(1.0, math.hypot(tx[0] - x, tx[1] - y))), 1)
            for name, (x, y) in sensors_m.items()}


SPOTS = {"north": (0.0, 40.0), "east": (45.0, 0.0), "south": (0.0, -40.0), "west": (-45.0, 0.0)}


def test_attacker_located_on_the_street_map(tmp_path):
    rec = Recorder(Store(":memory:"), str(tmp_path / "r"))
    frame = geo.StreetFrame(LAT0, LON0)
    street = rec.store.street_map()
    for name, (x, y) in SPOTS.items():
        rec.store.place(street, name, *frame.from_m(x, y))
    for i, (name, rssi) in enumerate(_heard(SPOTS, (18.0, 12.0)).items()):
        rec.handle(_incident(name, 1, rssi, first=100.0 + i))
    intel = rec.intel()
    (case,) = intel.cases
    pos = intel.locate(case)["position"]
    lat, lon = pos["map"]
    truth = frame.from_m(18.0, 12.0)
    assert geo.distance(lat, lon, *truth) < 5.0
    assert pos["where"] == f"{lat:.6f}, {lon:.6f}" and pos["link"].startswith("https://www.openstreetmap.org/?mlat=")
    page = open(rec.write_report(case.head["_id"]), encoding="utf-8").read()
    assert pos["where"] in page and "open in OpenStreetMap" in page


def test_attacker_located_on_a_floor_plan_and_drawn_on_it_in_the_report(tmp_path):
    from PyQt6.QtGui import QColor, QImage

    picture = tmp_path / "plan.png"
    image = QImage(1200, 800, QImage.Format.Format_RGB32)
    image.fill(QColor("white"))
    image.save(str(picture))
    rec = Recorder(Store(":memory:"), str(tmp_path / "r"))
    plan = rec.store.add_image_map("plan", str(picture))
    rec.store.set_setting("active_map", plan)
    pixels = {"reception": (100, 100), "lab": (1100, 100), "office": (100, 720), "storage": (1100, 720)}
    for name, (px, py) in pixels.items():
        rec.store.place(plan, name, px, py)
    metres = {name: (px / 40, -py / 40) for name, (px, py) in pixels.items()}  # 40 px per metre
    for i, (name, rssi) in enumerate(_heard(metres, (880 / 40, -300 / 40)).items()):
        rec.handle(_incident(name, 1, rssi, first=100.0 + i))

    intel = rec.intel()
    assert intel.locate(intel.cases[0])["position"] is None  # no scale line yet
    assert "draw a scale line on plan" in intel.locate(intel.cases[0])["why_not"]

    rec.store.set_scale(plan, {"ax": 20, "ay": 20, "bx": 1180, "by": 20, "metres": 29.0}, 29.0 / 1160)
    intel = rec.intel()
    pos = intel.locate(intel.cases[0])["position"]
    px, py = pos["map"]
    assert math.hypot(px - 880, py - 300) < 4 * 40  # within 4 m, in pixels
    assert pos["where"].startswith("pixel ") and pos["where"].endswith("of plan") and pos["link"] is None
    page = open(rec.write_report(intel.cases[0].head["_id"]), encoding="utf-8").read()
    assert "data:image/png;base64," in page and "reception" in page


def test_map_placements_replace_command_line_positions():
    store = Store(":memory:")
    store.record_status({"kind": "status", "ts": 1.0, "sensor": "a", "position": [5.0, 5.0]})
    store.record_status({"kind": "status", "ts": 1.0, "sensor": "b", "position": [9.0, 9.0]})
    assert sensor_positions(store.sensors(), load(store))["a"]["x"] == 5.0  # nothing placed: --position counts
    store.place(store.street_map(), "a", LAT0, LON0)
    positions = sensor_positions(store.sensors(), load(store))
    assert positions["a"]["x"] == pytest.approx(0.0) and positions["b"]["x"] is None  # never mixed


def test_two_sensors_are_not_enough_on_a_map_either():
    store = Store(":memory:")
    frame = geo.StreetFrame(LAT0, LON0)
    for name in ("north", "east"):
        store.place(store.street_map(), name, *frame.from_m(*SPOTS[name]))
    for i, (name, rssi) in enumerate(_heard({k: SPOTS[k] for k in ("north", "east")}, (10.0, 10.0)).items()):
        store.record(_incident(name, 1, rssi, first=100.0 + i))
    site = load(store)
    intel = build(store.incidents(), sensor_positions(store.sensors(), site))
    intel.site = site
    found = intel.locate(intel.cases[0])
    assert found["position"] is None and "needs three" in found["why_not"]
