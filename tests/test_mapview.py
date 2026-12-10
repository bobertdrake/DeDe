"""The Sensors and map tab: placing sensors, floor plans and their scale."""

import os

import pytest

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtCore import QPointF  # noqa: E402
from PyQt6.QtGui import QColor, QImage  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from dede.intel.recorder import Recorder  # noqa: E402
from dede.intel.store import Store  # noqa: E402
from dede.tray.app import TrayApp  # noqa: E402


@pytest.fixture
def tray(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    app = QApplication.instance() or QApplication([])
    rec = Recorder(Store(str(tmp_path / "d.db")), str(tmp_path / "reports"))
    t = TrayApp(str(tmp_path / "none.sock"), rec, open_path=lambda _p: None)
    t.on_connection(True)
    for name in ("lobby", "lab", "dock"):
        t.on_event({"kind": "status", "ts": 1e9, "sensor": name, "packets": 1})
    t.refresh()
    t.window.resize(1200, 800)
    t.window.map.resize(800, 500)
    app.processEvents()
    yield t
    t.tray.hide()


def _select(t, name):
    t.window.sensors.select(("sensor", name))


def test_typed_coordinates_move_the_street_map_and_are_remembered(tray):
    tray.window.search.setText("48.85837, 2.29448")
    tray._search()
    m = tray.window.map
    assert (round(m.lat, 5), round(m.lon, 5), m.zoom) == (48.85837, 2.29448, 18)
    assert tray.recorder.store.setting("street_view")["zoom"] == 18


def test_place_a_sensor_by_clicking_on_the_street_map(tray):
    tray.window.search.setText("48.85837, 2.29448")
    tray._search()
    _select(tray, "lab")
    assert tray.window.place_button.text() == "Place lab"
    tray._place_selected()
    m = tray.window.map
    assert m.mode == "place"
    m.click(QPointF(m.width() / 2 + 40, m.height() / 2))
    store = tray.recorder.store
    lat, lon = store.placements(store.street_map())["lab"]
    assert lat == pytest.approx(48.85837, abs=1e-5) and lon > 2.29448  # east of the centre
    assert m.mode == "pan" and "placed on Street map" in tray.window.sensors.cards[1]["who"]
    tray._on_unplaced("lab")
    assert store.placements(store.street_map()) == {}


def test_floor_plan_is_added_scaled_and_removed(tray, tmp_path):
    picture = tmp_path / "ground floor.png"
    image = QImage(1200, 800, QImage.Format.Format_RGB32)
    image.fill(QColor("white"))
    image.save(str(picture))
    tray._ask_metres = lambda: 29.0
    map_id = tray.add_floor_plan(str(picture))
    store = tray.recorder.store
    info = store.map(map_id)
    assert store.active_map() == map_id and info["name"] == "ground floor"
    assert info["path"] != str(picture) and os.path.exists(info["path"])  # a copy in DeDe's data folder
    m = tray.window.map
    assert m.kind == "image" and m.mode == "scale" and "Set the scale" not in tray.window.map_hint.text()

    # The two ends of the top wall, clicked on screen.
    m.click(m.to_screen(20, 20))
    m.click(m.to_screen(1180, 20))
    assert store.map(map_id)["scale"] == pytest.approx(29.0 / 1160, rel=1e-6)
    assert "one pixel of this picture is 2.5 cm" in tray.window.note.text()

    _select(tray, "dock")
    tray._place_selected()
    m.click(m.to_screen(600, 400))
    assert store.placements(map_id)["dock"] == pytest.approx((600, 400), abs=0.5)

    tray.remove_map(confirm=False)
    assert store.active_map() == store.street_map() and not os.path.exists(info["path"])
    assert m.kind == "street"


def test_a_file_that_is_not_a_picture_is_refused(tray, tmp_path):
    bad = tmp_path / "plan.pdf"
    bad.write_bytes(b"%PDF-1.4 not a picture")
    assert tray.add_floor_plan(str(bad)) is None
    assert "PDFs need exporting" in tray.window.note.text()


def _wheel(m, angle: int, at: QPointF):
    from PyQt6.QtCore import QPoint, Qt
    from PyQt6.QtGui import QWheelEvent

    event = QWheelEvent(at, m.mapToGlobal(at), QPoint(0, 0), QPoint(0, angle), Qt.MouseButton.NoButton,
                        Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.NoScrollPhase, False)
    m.wheelEvent(event)


def test_wheel_zoom_follows_how_far_it_turned(tray):
    m = tray.window.map
    m.show_street(48.85837, 2.29448, 18)
    at = QPointF(m.width() / 2 + 120, m.height() / 2 - 80)
    place = m.from_screen(at)
    _wheel(m, 120, at)  # one notch of a mouse wheel
    assert m.zoom == pytest.approx(18.4)
    assert m.to_screen(*place).x() == pytest.approx(at.x(), abs=0.5)  # what was under the pointer stays there
    for _ in range(10):
        _wheel(m, 12, at)  # a touchpad: many small amounts
    assert m.zoom == pytest.approx(18.8)
    _wheel(m, -2400, at)  # a fast flick is capped
    assert m.zoom == pytest.approx(17.6)
    for _ in range(20):
        _wheel(m, 360, at)
    assert m.zoom == 21  # the closest view: level 19 tiles, enlarged


def test_wheel_zoom_on_a_floor_plan(tray, tmp_path):
    picture = tmp_path / "plan.png"
    image = QImage(400, 300, QImage.Format.Format_RGB32)
    image.fill(QColor("white"))
    image.save(str(picture))
    tray.add_floor_plan(str(picture))
    m = tray.window.map
    m.cancel()
    k = m._k
    _wheel(m, 120, QPointF(100, 100))
    assert m._k == pytest.approx(k * 2 ** 0.4)
