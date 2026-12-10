"""The map on the Sensors tab: a street map or a picture, with sensors on it.

Street maps are OpenStreetMap tiles, drawn here directly (no web engine
needed). Tiles are cached on disk and fetched only for what is on screen,
with an identifying User-Agent, as the OpenStreetMap tile usage policy asks;
point DEDE_TILE_URL at another tile server to use that instead, or set it to
"off" to fetch none. Fetching a tile tells the tile server which area is
being looked at.

A picture map is any image (a floor plan, a site drawing, an aerial photo)
with one line drawn on it whose real length the user types in.

Sensors are placed by clicking, and moved by dragging. The latest attack with
an estimated position is drawn as the area the attacker most likely was in.
"""

from __future__ import annotations

import math
import os
import time
from collections import OrderedDict

from PyQt6.QtCore import QObject, QPointF, QRectF, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QPainter, QPen, QPixmap
from PyQt6.QtNetwork import QNetworkAccessManager, QNetworkReply, QNetworkRequest
from PyQt6.QtWidgets import QMenu, QWidget

from .. import __version__
from ..intel import geo
from . import view

DEFAULT_TILES = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
ATTRIBUTION = "© OpenStreetMap contributors"
USER_AGENT = f"DeDe/{__version__} (+https://github.com/bobertdrake/DeDe)"
GEOCODER = "https://nominatim.openstreetmap.org/search"
TILE_MAX_ZOOM = 19  # the closest zoom level tile servers draw
MAX_ZOOM = 21  # closer than that, the closest tiles are enlarged: useful for placing sensors indoors
MIN_ZOOM = 1
ZOOM_PER_NOTCH = 0.4  # zoom levels per mouse-wheel notch (one level doubles the scale)
_FRESH = 7 * 24 * 3600  # seconds a cached tile is used without asking again
_PARALLEL = 4  # tile requests in flight at once
_MEMORY = 400  # tiles kept in memory
_HIT = 12  # pixels within which a click lands on a sensor


def tile_url() -> str:
    return os.environ.get("DEDE_TILE_URL") or DEFAULT_TILES


def tile_dir() -> str:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return os.path.join(base, "dede", "tiles")


def _request(url: str) -> QNetworkRequest:
    req = QNetworkRequest(QUrl(url))
    req.setRawHeader(b"User-Agent", USER_AGENT.encode())
    return req


class TileCache(QObject):
    """Map tiles from memory, then disk, then the tile server."""

    updated = pyqtSignal()

    def __init__(self, url: str | None = None, cache_dir: str | None = None, online: bool = True) -> None:
        super().__init__()
        self.url = url or tile_url()
        self.dir = cache_dir or tile_dir()
        self.online = online
        self.failures = 0
        self._memory: OrderedDict[tuple, QPixmap] = OrderedDict()
        self._pending: set[tuple] = set()
        if self.url.strip().lower() == "off":  # DEDE_TILE_URL=off: never fetch tiles
            online = False
        self._net = QNetworkAccessManager(self) if online else None

    def _path(self, z: int, x: int, y: int) -> str:
        return os.path.join(self.dir, str(z), str(x), f"{y}.png")

    def get(self, z: int, x: int, y: int) -> QPixmap | None:
        key = (z, x, y)
        if key in self._memory:
            self._memory.move_to_end(key)
            return self._memory[key]
        path = self._path(z, x, y)
        pix = None
        if os.path.exists(path):
            pix = QPixmap(path)
            if pix.isNull():
                pix = None
            else:
                self._remember(key, pix)
                if time.time() - os.path.getmtime(path) < _FRESH:
                    return pix
        self._fetch(key)
        return pix  # a stale tile is better than none while the new one comes

    def _remember(self, key: tuple, pix: QPixmap) -> None:
        self._memory[key] = pix
        while len(self._memory) > _MEMORY:
            self._memory.popitem(last=False)

    def _fetch(self, key: tuple) -> None:
        if self._net is None or key in self._pending or len(self._pending) >= _PARALLEL:
            return  # asked for again on the next paint
        z, x, y = key
        self._pending.add(key)
        reply = self._net.get(_request(self.url.format(z=z, x=x, y=y)))
        reply.finished.connect(lambda: self._done(key, reply))

    def _done(self, key: tuple, reply: QNetworkReply) -> None:
        self._pending.discard(key)
        try:
            if reply.error() != QNetworkReply.NetworkError.NoError:
                self.failures += 1
                return
            data = bytes(reply.readAll())
            pix = QPixmap()
            if not pix.loadFromData(data):
                self.failures += 1
                return
            self.failures = 0
            path = self._path(*key)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(data)
            self._remember(key, pix)
        finally:
            reply.deleteLater()
        self.updated.emit()


class Geocoder(QObject):
    """Find a place by name with OpenStreetMap's Nominatim. Only when asked:
    what is typed is sent to Nominatim."""

    found = pyqtSignal(float, float, str)
    failed = pyqtSignal(str)

    def __init__(self) -> None:
        super().__init__()
        self._net = QNetworkAccessManager(self)

    def search(self, text: str) -> None:
        url = QUrl(GEOCODER)
        from PyQt6.QtCore import QUrlQuery

        query = QUrlQuery()
        query.addQueryItem("q", text)
        query.addQueryItem("format", "jsonv2")
        query.addQueryItem("limit", "1")
        url.setQuery(query)
        reply = self._net.get(_request(url.toString()))
        reply.finished.connect(lambda: self._done(reply, text))

    def _done(self, reply: QNetworkReply, text: str) -> None:
        import json

        try:
            if reply.error() != QNetworkReply.NetworkError.NoError:
                self.failed.emit(f"could not reach the place search ({reply.errorString()})")
                return
            results = json.loads(bytes(reply.readAll()) or b"[]")
            if not results:
                self.failed.emit(f"no place found for “{text}”")
                return
            first = results[0]
            self.found.emit(float(first["lat"]), float(first["lon"]), first.get("display_name", text))
        except (ValueError, KeyError) as exc:
            self.failed.emit(f"the place search answered oddly ({exc})")
        finally:
            reply.deleteLater()


class MapView(QWidget):
    """Draws the map in use, its sensors and the latest estimate, and lets
    sensors be placed and a picture's scale line drawn."""

    placed = pyqtSignal(str, float, float)  # sensor, a, b (latitude and longitude, or pixels)
    unplaced = pyqtSignal(str)
    scale_line = pyqtSignal(float, float, float, float)  # two points on the picture, in its pixels
    view_changed = pyqtSignal()
    message = pyqtSignal(str)

    def __init__(self, tiles: TileCache | None = None) -> None:
        super().__init__()
        self.setMinimumHeight(320)
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._menu)
        self.tiles = tiles or TileCache()
        self.tiles.updated.connect(self.update)
        self.kind = "street"
        self.lat, self.lon, self.zoom = 20.0, 0.0, 2
        self.picture: QPixmap | None = None
        self._picture_path: str | None = None
        self.picture_name = ""
        self.scale: float | None = None  # metres per picture pixel
        self.line: dict | None = None
        self._k = 1.0  # screen pixels per picture pixel
        self._offset = QPointF(0, 0)  # where the picture's corner is on screen
        self._fitted = True  # the picture follows the widget's size until it is panned or zoomed
        self.sensors: dict[str, tuple[float, float]] = {}
        self.heard: dict[str, float] = {}
        self.found: dict | None = None
        self.mode = "pan"  # or "place", "scale"
        self.placing: str | None = None
        self._points: list[tuple[float, float]] = []
        self._drag: tuple | None = None  # ("pan", start, view) or ("sensor", name)
        self._hover = QPointF()

    # -- what to show ----------------------------------------------------------

    def show_street(self, lat: float | None = None, lon: float | None = None, zoom: float | None = None) -> None:
        self.kind, self.picture = "street", None
        if lat is not None:
            self.lat, self.lon = geo.clamp_lat(lat), lon
        if zoom is not None:
            self.zoom = max(MIN_ZOOM, min(MAX_ZOOM, float(zoom)))
        self.update()

    def show_picture(self, path: str, name: str, scale: float | None, line: dict | None) -> bool:
        """Show a picture map. Loading is skipped when it is already shown."""
        if self.kind != "image" or self._picture_path != path or self.picture is None:
            pix = QPixmap(path)
            if pix.isNull():
                return False
            self.picture, self._picture_path = pix, path
            self.kind = "image"
            self.fit_picture()
        self.picture_name, self.scale, self.line = name, scale, line
        self.update()
        return True

    def set_overlay(self, sensors: dict[str, tuple[float, float]], found: dict | None) -> None:
        self.sensors = dict(sensors)
        self.found = found
        self.heard = dict(found["sensors"]) if found else {}
        self.update()

    def fit_picture(self) -> None:
        if not self.picture:
            return
        w, h = max(self.width(), 200), max(self.height(), 200)
        self._k = min((w - 40) / self.picture.width(), (h - 40) / self.picture.height())
        self._offset = QPointF((w - self.picture.width() * self._k) / 2, (h - self.picture.height() * self._k) / 2)
        self._fitted = True
        self.update()

    def fit_street(self, places: list[tuple[float, float]]) -> None:
        """Centre and zoom so all places are in view."""
        if not places:
            return
        lats, lons = [p[0] for p in places], [p[1] for p in places]
        self.lat, self.lon = (min(lats) + max(lats)) / 2, (min(lons) + max(lons)) / 2
        zoom = TILE_MAX_ZOOM
        while zoom > MIN_ZOOM:
            ax, ay = geo.to_world(max(lats), min(lons), zoom)
            bx, by = geo.to_world(min(lats), max(lons), zoom)
            if bx - ax < self.width() * 0.6 and by - ay < self.height() * 0.6:
                break
            zoom -= 1
        self.zoom = zoom
        self.view_changed.emit()
        self.update()

    # -- coordinates -------------------------------------------------------------

    def to_screen(self, a: float, b: float) -> QPointF:
        """A place on the map (latitude and longitude, or picture pixels) on screen."""
        if self.kind == "street":
            cx, cy = geo.to_world(self.lat, self.lon, self.zoom)
            x, y = geo.to_world(a, b, self.zoom)
            return QPointF(x - cx + self.width() / 2, y - cy + self.height() / 2)
        return QPointF(self._offset.x() + a * self._k, self._offset.y() + b * self._k)

    def from_screen(self, p: QPointF) -> tuple[float, float]:
        if self.kind == "street":
            cx, cy = geo.to_world(self.lat, self.lon, self.zoom)
            lat, lon = geo.from_world(cx + p.x() - self.width() / 2, cy + p.y() - self.height() / 2, self.zoom)
            return lat, (lon + 180.0) % 360.0 - 180.0
        return (p.x() - self._offset.x()) / self._k, (p.y() - self._offset.y()) / self._k

    def metres_to_pixels(self, metres: float) -> float | None:
        """How long a distance on the ground is on screen, here."""
        if self.kind == "street":
            return metres / geo.metres_per_pixel(self.lat, self.zoom)
        return metres / self.scale * self._k if self.scale else None

    def _sensor_at(self, p: QPointF) -> str | None:
        for name, (a, b) in self.sensors.items():
            q = self.to_screen(a, b)
            if math.hypot(q.x() - p.x(), q.y() - p.y()) <= _HIT:
                return name
        return None

    # -- modes -------------------------------------------------------------------

    def start_placing(self, sensor: str) -> None:
        self.mode, self.placing = "place", sensor
        self.setCursor(Qt.CursorShape.CrossCursor)
        self.message.emit(f"Click on the map where {sensor} is. Esc cancels.")

    def start_scale(self) -> None:
        self.mode, self._points = "scale", []
        self.setCursor(Qt.CursorShape.CrossCursor)
        self.message.emit("Click one end of something whose length you know, such as a wall. Esc cancels.")

    def cancel(self) -> None:
        self.mode, self.placing, self._points = "pan", None, []
        self.unsetCursor()
        self.message.emit("")
        self.update()

    def click(self, p: QPointF) -> None:
        """A left click at a point on screen (what a mouse press does)."""
        if self.mode == "place" and self.placing:
            a, b = self.from_screen(p)
            name = self.placing
            self.cancel()
            self.sensors[name] = (a, b)
            self.placed.emit(name, a, b)
        elif self.mode == "scale":
            self._points.append(self.from_screen(p))
            if len(self._points) == 1:
                self.message.emit("Now click the other end.")
                self.update()
            else:
                (ax, ay), (bx, by) = self._points
                self.cancel()
                self.scale_line.emit(ax, ay, bx, by)

    # -- mouse -------------------------------------------------------------------

    def mousePressEvent(self, event) -> None:
        if event.button() != Qt.MouseButton.LeftButton:
            return
        p = event.position()
        if self.mode != "pan":
            self.click(p)
            return
        name = self._sensor_at(p)
        if name:
            self._drag = ("sensor", name)
        else:
            view_at = (self.lat, self.lon) if self.kind == "street" else QPointF(self._offset)
            self._drag = ("pan", QPointF(p), view_at)
            self.setCursor(Qt.CursorShape.ClosedHandCursor)

    def mouseMoveEvent(self, event) -> None:
        p = event.position()
        self._hover = p
        if not self._drag:
            if self.mode == "scale" and self._points:
                self.update()
            elif self.mode == "pan":
                if self._sensor_at(p):
                    self.setCursor(Qt.CursorShape.OpenHandCursor)
                else:
                    self.unsetCursor()
            return
        if self._drag[0] == "sensor":
            self.sensors[self._drag[1]] = self.from_screen(p)
            self.update()
            return
        _, start, was = self._drag
        dx, dy = p.x() - start.x(), p.y() - start.y()
        if self.kind == "street":
            cx, cy = geo.to_world(was[0], was[1], self.zoom)
            lat, lon = geo.from_world(cx - dx, cy - dy, self.zoom)
            self.lat, self.lon = geo.clamp_lat(lat), (lon + 180.0) % 360.0 - 180.0
        else:
            self._offset = QPointF(was.x() + dx, was.y() + dy)
            self._fitted = False
        self.update()

    def mouseReleaseEvent(self, event) -> None:
        drag, self._drag = self._drag, None
        if not drag:
            return
        if drag[0] == "sensor":
            a, b = self.sensors[drag[1]]
            self.placed.emit(drag[1], a, b)
        else:
            self.unsetCursor()
            self.view_changed.emit()

    def wheelEvent(self, event) -> None:
        # Zoom in proportion to how far the wheel turned: a notch is 120, a
        # touchpad sends many small amounts. One big jump is capped, so that a
        # fast flick does not leap from the whole world to one street.
        notches = max(-3.0, min(3.0, event.angleDelta().y() / 120))
        if notches:
            self.zoom_at(event.position(), notches * ZOOM_PER_NOTCH)
        event.accept()

    def zoom_at(self, p: QPointF, levels: float) -> None:
        """Zoom in (levels > 0) or out, keeping the place under p where it is.
        One level doubles the scale."""
        if self.kind == "street":
            new = max(MIN_ZOOM, min(MAX_ZOOM, self.zoom + levels))
            if new == self.zoom:
                return
            lat, lon = self.from_screen(p)
            self.zoom = new
            x, y = geo.to_world(lat, lon, new)
            clat, clon = geo.from_world(x - (p.x() - self.width() / 2), y - (p.y() - self.height() / 2), new)
            self.lat, self.lon = geo.clamp_lat(clat), (clon + 180.0) % 360.0 - 180.0
            self.view_changed.emit()
        elif self.picture:
            a, b = self.from_screen(p)
            self._k = max(0.02, min(40.0, self._k * 2.0 ** levels))
            self._fitted = False
            self._offset = QPointF(p.x() - a * self._k, p.y() - b * self._k)
        self.update()

    def mouseDoubleClickEvent(self, event) -> None:
        if self.kind == "image" and self.mode == "pan" and not self._sensor_at(event.position()):
            self.fit_picture()  # double-click: the whole picture again

    def keyPressEvent(self, event) -> None:
        if event.key() == Qt.Key.Key_Escape and self.mode != "pan":
            self.cancel()
        else:
            super().keyPressEvent(event)

    def resizeEvent(self, event) -> None:
        if self.kind == "image" and self.picture and self._fitted:
            self.fit_picture()
        super().resizeEvent(event)

    def _menu(self, pos) -> None:
        name = self._sensor_at(QPointF(pos))
        if not name:
            return
        menu = QMenu(self)
        menu.addAction(f"Remove {name} from this map", lambda: self.unplaced.emit(name))
        menu.exec(self.mapToGlobal(pos))

    # -- drawing -------------------------------------------------------------------

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        painter.fillRect(self.rect(), QColor("#d9d4cc" if self.kind == "street" else view.PANEL))
        if self.kind == "street":
            self._paint_tiles(painter)
        elif self.picture:
            target = QRectF(self._offset.x(), self._offset.y(),
                            self.picture.width() * self._k, self.picture.height() * self._k)
            painter.drawPixmap(target, self.picture, QRectF(self.picture.rect()))
            self._paint_line(painter)
        self._paint_estimate(painter)
        self._paint_sensors(painter)
        if self.mode == "scale" and self._points:
            a = self.to_screen(*self._points[0])
            painter.setPen(QPen(QColor(view.WARN), 2, Qt.PenStyle.DashLine))
            painter.drawLine(a, self._hover)
        self._paint_scale_bar(painter)
        if self.kind == "street":
            self._paint_label(painter, ATTRIBUTION, right=True)
        painter.end()

    def _paint_tiles(self, painter: QPainter) -> None:
        # Between zoom levels, the nearest level's tiles are drawn scaled.
        z = max(0, min(TILE_MAX_ZOOM, round(self.zoom)))
        n = 2 ** z
        size = geo.TILE_SIZE * 2.0 ** (self.zoom - z)  # a tile's size on screen
        cx, cy = geo.to_world(self.lat, self.lon, self.zoom)
        left, top = cx - self.width() / 2, cy - self.height() / 2
        missing = 0
        for ty in range(max(0, int(top // size)), min(n - 1, int((top + self.height()) // size)) + 1):
            for tx in range(int(left // size), int((left + self.width()) // size) + 1):
                pix = self.tiles.get(z, tx % n, ty)
                x, y = tx * size - left, ty * size - top
                if pix is not None:
                    # A fraction of a pixel of overlap hides seams between scaled tiles.
                    painter.drawPixmap(QRectF(x, y, size + 0.6, size + 0.6), pix, QRectF(pix.rect()))
                else:
                    missing += 1
                    painter.setPen(QColor("#c9c3b9"))
                    painter.drawRect(QRectF(x, y, size, size))
        if missing and self.tiles.failures >= 3:
            self._paint_label(painter, "Map tiles could not be loaded. Is this computer online?", top=True)

    def _paint_line(self, painter: QPainter) -> None:
        if not self.line:
            return
        a = self.to_screen(self.line["ax"], self.line["ay"])
        b = self.to_screen(self.line["bx"], self.line["by"])
        painter.setPen(QPen(QColor(view.WARN), 2))
        painter.drawLine(a, b)
        for p in (a, b):
            painter.drawEllipse(p, 3, 3)
        painter.drawText(QPointF((a.x() + b.x()) / 2 + 6, (a.y() + b.y()) / 2 - 6), f"{self.line['metres']:g} m")

    def _paint_estimate(self, painter: QPainter) -> None:
        pos = (self.found or {}).get("position") or {}
        where = pos.get("map")
        if not where:
            return
        centre = self.to_screen(*where)
        radius = self.metres_to_pixels(pos["radius"]) or 0
        fill = QColor(view.ATTACK)
        fill.setAlpha(50)
        painter.setBrush(fill)
        painter.setPen(QPen(QColor(view.ATTACK), 2, Qt.PenStyle.DashLine))
        painter.drawEllipse(centre, radius, radius)
        painter.setBrush(QColor(view.ATTACK))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(centre, 6, 6)
        label = "attacker" + ("" if pos.get("outside") else f", within {pos['radius']:g} m")
        self._paint_tag(painter, centre, label, view.ATTACK)
        alt = (pos.get("alternative") or {}).get("map")
        if alt:
            q = self.to_screen(*alt)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(QColor(view.ATTACK), 2, Qt.PenStyle.DotLine))
            painter.drawEllipse(q, 7, 7)
            self._paint_tag(painter, q, "or here", view.ATTACK)

    def _paint_sensors(self, painter: QPainter) -> None:
        for name, (a, b) in self.sensors.items():
            p = self.to_screen(a, b)
            painter.setBrush(QColor(view.ACCENT))
            painter.setPen(QPen(QColor("white"), 2))
            painter.drawEllipse(p, 7, 7)
            label = name + (f"  {self.heard[name]:.0f} dBm" if name in self.heard else "")
            self._paint_tag(painter, p, label, view.FG)

    def _paint_tag(self, painter: QPainter, at: QPointF, text: str, colour: str) -> None:
        font = QFont()
        font.setPointSizeF(9.5)
        font.setBold(True)
        painter.setFont(font)
        width = painter.fontMetrics().horizontalAdvance(text) + 12
        box = QRectF(at.x() + 11, at.y() - 11, width, 20)
        back = QColor(view.BG)
        back.setAlpha(215)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(back)
        painter.drawRoundedRect(box, 5, 5)
        painter.setPen(QColor(colour))
        painter.drawText(box, Qt.AlignmentFlag.AlignCenter, text)

    def _paint_label(self, painter: QPainter, text: str, right: bool = False, top: bool = False) -> None:
        font = QFont()
        font.setPointSizeF(8.5)
        painter.setFont(font)
        width = painter.fontMetrics().horizontalAdvance(text) + 12
        x = self.width() - width - 4 if right else 8
        y = 6 if top else self.height() - 22
        back = QColor("white")
        back.setAlpha(200)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(back)
        painter.drawRect(QRectF(x, y, width, 18))
        painter.setPen(QColor("#333333"))
        painter.drawText(QRectF(x, y, width, 18), Qt.AlignmentFlag.AlignCenter, text)

    def _paint_scale_bar(self, painter: QPainter) -> None:
        per_metre = self.metres_to_pixels(1.0)
        if not per_metre:
            return
        metres = 1.0
        for step in (1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000, 500000):
            metres = step
            if step * per_metre >= 80:
                break
        length = metres * per_metre
        x, y = 12, self.height() - 34 if self.kind == "street" else self.height() - 16
        painter.setPen(QPen(QColor("#222222" if self.kind == "street" else view.FG), 2))
        painter.drawLine(QPointF(x, y), QPointF(x + length, y))
        painter.drawLine(QPointF(x, y - 4), QPointF(x, y + 4))
        painter.drawLine(QPointF(x + length, y - 4), QPointF(x + length, y + 4))
        label = f"{metres / 1000:g} km" if metres >= 1000 else f"{metres:g} m"
        painter.drawText(QPointF(x + length + 6, y + 4), label)
