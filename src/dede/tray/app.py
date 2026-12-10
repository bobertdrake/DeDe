"""Tray icon, notifications and the main window."""

from __future__ import annotations

import argparse
import html
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

from PyQt6.QtCore import QPointF, QRectF, QSize, Qt, QTimer, QUrl
from PyQt6.QtGui import QAction, QColor, QDesktopServices, QFont, QIcon, QPainter, QPen, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QPushButton,
    QSplitter,
    QSystemTrayIcon,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from ..intel.recorder import Recorder
from ..intel.store import Store
from ..publish import socket_path
from . import text, view
from .client import EventClient
from .model import ATTACK, DOWN, SUSPICIOUS, WATCHING, IncidentStore, NotifyPolicy

_COLOURS = {DOWN: view.IDLE, WATCHING: view.OK, SUSPICIOUS: view.WARN, ATTACK: view.ATTACK}
_NOTIFY_ICONS = {
    "attack": QSystemTrayIcon.MessageIcon.Critical,
    "suspicious": QSystemTrayIcon.MessageIcon.Warning,
    "ended": QSystemTrayIcon.MessageIcon.Information,
}
_ONLINE = 20.0  # seconds since a sensor's last status within which it counts as online
_MAX_CARDS = 300

STYLE = f"""
QWidget {{ background: {view.BG}; color: {view.FG}; font-size: 10.5pt; }}
QFrame#header {{ background: {view.PANEL}; border-bottom: 1px solid {view.LINE}; }}
QLabel#face {{ font-size: 22pt; background: transparent; }}
QLabel#state {{ font-size: 15pt; font-weight: 600; background: transparent; }}
QLabel#sub, QLabel#note {{ color: {view.MUTE}; background: transparent; }}
QPushButton {{ background: {view.RAISED}; border: 1px solid {view.LINE}; border-radius: 6px; padding: 7px 14px; }}
QPushButton:hover {{ border-color: {view.ACCENT}; }}
QPushButton:disabled {{ color: {view.IDLE}; border-color: {view.PANEL}; }}
QPushButton#primary {{ background: {view.ACCENT}; color: {view.BG}; border: none; font-weight: 600; }}
QPushButton#primary:disabled {{ background: {view.RAISED}; color: {view.IDLE}; }}
QTabWidget::pane {{ border: none; }}
QTabBar {{ background: {view.BG}; }}
QTabBar::tab {{ background: transparent; color: {view.MUTE}; padding: 10px 18px; border: none;
               border-bottom: 2px solid transparent; font-weight: 600; }}
QTabBar::tab:selected {{ color: {view.FG}; border-bottom: 2px solid {view.ACCENT}; }}
QTabBar::tab:hover {{ color: {view.FG}; }}
QListWidget {{ background: {view.BG}; border: none; outline: none; padding: 6px; }}
QListWidget::item {{ background: {view.PANEL}; border: 1px solid {view.LINE}; border-radius: 8px; margin: 4px 2px; }}
QListWidget::item:selected {{ background: {view.RAISED}; border: 1px solid {view.ACCENT}; }}
QTextBrowser {{ background: {view.PANEL}; border: 1px solid {view.LINE}; border-radius: 8px; padding: 14px; }}
QSplitter::handle {{ background: {view.BG}; width: 8px; }}
QScrollBar:vertical {{ background: {view.BG}; width: 10px; }}
QScrollBar::handle:vertical {{ background: {view.LINE}; border-radius: 5px; min-height: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
QMenu {{ background: {view.PANEL}; border: 1px solid {view.LINE}; padding: 4px; }}
QMenu::item {{ padding: 6px 18px; }}
QMenu::item:selected {{ background: {view.RAISED}; }}
"""


def state_icon(state: str) -> QIcon:
    pix = QPixmap(64, 64)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(QColor(_COLOURS[state]))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawEllipse(4, 4, 56, 56)
    painter.setPen(QColor("white"))
    font = QFont()
    font.setPixelSize(38)
    font.setBold(True)
    painter.setFont(font)
    glyph = {DOWN: "–", WATCHING: "✓", SUSPICIOUS: "?", ATTACK: "!"}[state]
    painter.drawText(pix.rect(), Qt.AlignmentFlag.AlignCenter, glyph)
    painter.end()
    return QIcon(pix)


def open_in_browser(path: str) -> None:
    """Open a report with the desktop's default application and bring it forward.

    Launched detached with its output discarded: a browser handed a page
    otherwise writes its own start-up chatter into the tray's terminal.

    A browser that is already running opens the page as a new tab without
    coming to the front, which on a second monitor or another workspace looks
    like nothing happened. So the window showing the page is then looked for
    by its title and activated (X11 with xdotool; elsewhere this is skipped).
    """
    try:
        subprocess.Popen(("xdg-open", path), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        QDesktopServices.openUrl(QUrl.fromLocalFile(path))
    title = _page_title(path)
    if title and shutil.which("xdotool"):
        threading.Thread(target=_bring_forward, args=(title,), daemon=True).start()


def _page_title(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            match = re.search(r"<title>(.*?)</title>", fh.read(4096), re.S)
    except OSError:
        return None
    return html.unescape(match.group(1)).strip() if match else None


def _bring_forward(title: str, tries: int = 40) -> None:
    pattern = "^" + re.escape(title)
    for _ in range(tries):
        time.sleep(0.25)
        try:
            found = subprocess.run(("xdotool", "search", "--onlyvisible", "--name", pattern),
                                   capture_output=True, text=True, timeout=3).stdout.split()
            if found:
                subprocess.run(("xdotool", "windowactivate", found[-1]), capture_output=True, timeout=3)
                return
        except (OSError, subprocess.SubprocessError):
            return


class Card(QWidget):
    """One row of a list: a coloured stripe, a title, and two lines beneath."""

    def __init__(self, card: dict) -> None:
        super().__init__()
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        colour = view.SEVERITY.get(card["severity"], view.IDLE)
        stripe = QFrame()
        stripe.setFixedWidth(4)
        stripe.setStyleSheet(f"background: {colour}; border-radius: 2px;")
        title = QLabel(card["title"])
        title.setStyleSheet("font-weight: 600; font-size: 11.5pt; background: transparent;")
        status = QLabel(card.get("live", "LIVE") if card["open"] else card["when"])
        status.setStyleSheet(f"color: {colour if card['open'] else view.MUTE}; background: transparent;"
                             f"font-weight: {'700' if card['open'] else '400'};")
        top = QHBoxLayout()
        top.addWidget(title, 1)
        top.addWidget(status)
        lines = QVBoxLayout()
        lines.setSpacing(2)
        lines.addLayout(top)
        for key, style in (("sub", f"color: {view.FG};"), ("who", f"color: {view.MUTE};")):
            label = QLabel(card[key])
            label.setStyleSheet(style + " background: transparent;")
            lines.addWidget(label)
        row = QHBoxLayout(self)
        row.setContentsMargins(10, 9, 12, 9)
        row.setSpacing(12)
        row.addWidget(stripe)
        row.addLayout(lines, 1)


class CardList(QListWidget):
    """A list of cards that keeps its selection when its contents are replaced."""

    def __init__(self) -> None:
        super().__init__()
        self.setVerticalScrollMode(QListWidget.ScrollMode.ScrollPerPixel)
        self.setSpacing(0)
        self.cards: list[dict] = []
        self.keys: list[tuple] = []

    def replace(self, entries: list[tuple[tuple, dict]]) -> None:
        keep = self.current_key()
        self.blockSignals(True)
        self.clear()
        self.keys = [key for key, _ in entries]
        self.cards = [card for _, card in entries]
        for _, card in entries:
            item = QListWidgetItem(self)
            widget = Card(card)
            item.setSizeHint(QSize(0, widget.sizeHint().height() + 10))
            self.setItemWidget(item, widget)
        if keep in self.keys:
            self.setCurrentRow(self.keys.index(keep))
        self.blockSignals(False)

    def current_key(self) -> tuple | None:
        row = self.currentRow()
        return self.keys[row] if 0 <= row < len(self.keys) else None

    def select(self, key: tuple) -> bool:
        if key in self.keys:
            self.setCurrentRow(self.keys.index(key))
            return True
        return False


class SensorMap(QWidget):
    """Placed sensors on the site's own plan, and where the last attacker was."""

    def __init__(self) -> None:
        super().__init__()
        self.setMinimumHeight(260)
        self.sensors: dict[str, dict] = {}
        self.found: dict | None = None

    def show_state(self, sensors: dict[str, dict], found: dict | None) -> None:
        self.sensors, self.found = sensors, found
        self.update()

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor(view.PANEL))
        placed = {n: s for n, s in self.sensors.items() if s.get("x") is not None and s.get("y") is not None}
        painter.setPen(QColor(view.MUTE))
        if not placed:
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap,
                             "No sensor has a position yet.\n\nStart each sensor with  --position X,Y  "
                             "(metres on your own floor plan).\nWith three placed sensors, an attacker's "
                             "position is estimated and drawn here.")
            painter.end()
            return
        pos = (self.found or {}).get("position")
        xs = [s["x"] for s in placed.values()] + ([pos["x"]] if pos else [])
        ys = [s["y"] for s in placed.values()] + ([pos["y"]] if pos else [])
        pad = max(3.0, (pos or {}).get("radius", 0.0))
        x0, x1, y0, y1 = min(xs) - pad, max(xs) + pad, min(ys) - pad, max(ys) + pad
        scale = min((self.width() - 60) / max(x1 - x0, 1e-6), (self.height() - 60) / max(y1 - y0, 1e-6))

        def at(x: float, y: float) -> QPointF:  # y grows upward on a plan, downward on screen
            return QPointF(30 + (x - x0) * scale, self.height() - 30 - (y - y0) * scale)

        if pos:
            centre = at(pos["x"], pos["y"])
            radius = pos["radius"] * scale
            fill = QColor(view.ATTACK)
            fill.setAlpha(45)
            painter.setBrush(fill)
            painter.setPen(QPen(QColor(view.ATTACK), 1.5, Qt.PenStyle.DashLine))
            painter.drawEllipse(centre, radius, radius)
            painter.setBrush(QColor(view.ATTACK))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(centre, 5, 5)
            painter.setPen(QColor(view.ATTACK))
            painter.drawText(QRectF(centre.x() + 9, centre.y() - 20, 260, 18),
                             f"attacker, within {pos['radius']:g} m")
        heard = (self.found or {}).get("sensors", {})
        for name, s in placed.items():
            point = at(s["x"], s["y"])
            painter.setBrush(QColor(view.ACCENT))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(point, 6, 6)
            painter.setPen(QColor(view.FG))
            label = name + (f"  {heard[name]:.0f} dBm" if name in heard else "")
            painter.drawText(QRectF(point.x() + 10, point.y() - 9, 260, 18), label)
        painter.end()


class MainWindow(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("(⌐■_■) DeDe: Deauth Detector")
        self.resize(1180, 760)
        self.setStyleSheet(STYLE)

        self.face = QLabel()
        self.face.setObjectName("face")
        self.state = QLabel()
        self.state.setObjectName("state")
        self.sub = QLabel()
        self.sub.setObjectName("sub")
        titles = QVBoxLayout()
        titles.setSpacing(1)
        titles.addWidget(self.state)
        titles.addWidget(self.sub)
        self.report_button = QPushButton("Open incident report")
        self.report_button.setObjectName("primary")
        self.report_button.setToolTip("Write and open the full report for the selected attack")
        self.report_button.setEnabled(False)
        self.profiles_button = QPushButton("All attacker profiles")
        header = QFrame()
        header.setObjectName("header")
        bar = QHBoxLayout(header)
        bar.setContentsMargins(20, 14, 20, 14)
        bar.setSpacing(16)
        bar.addWidget(self.face)
        bar.addLayout(titles, 1)
        bar.addWidget(self.profiles_button)
        bar.addWidget(self.report_button)

        self.attacks, self.attack_detail = CardList(), self._detail(
            "Select an attack to see who is attacking and what is being attacked.")
        self.actors, self.actor_detail = CardList(), self._detail(
            "Select an attacker to see its profile.")
        self.sensors, self.sensor_detail = CardList(), self._detail("")
        self.map = SensorMap()
        sensor_side = QSplitter(Qt.Orientation.Vertical)
        sensor_side.addWidget(self.map)
        sensor_side.addWidget(self.sensor_detail)
        sensor_side.setSizes([340, 260])

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self._pair(self.attacks, self.attack_detail), "Attacks")
        self.tabs.addTab(self._pair(self.actors, self.actor_detail), "Attackers")
        self.tabs.addTab(self._pair(self.sensors, sensor_side), "Sensors")

        self.note = QLabel()
        self.note.setObjectName("note")
        self.note.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.note.setContentsMargins(20, 4, 20, 8)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(header)
        layout.addWidget(self.tabs, 1)
        layout.addWidget(self.note)

    @staticmethod
    def _detail(placeholder: str) -> QTextBrowser:
        browser = QTextBrowser()
        browser.setOpenLinks(False)
        browser.setPlaceholderText(placeholder)
        return browser

    @staticmethod
    def _pair(left: QWidget, right: QWidget) -> QSplitter:
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setContentsMargins(12, 8, 12, 4)
        split.addWidget(left)
        split.addWidget(right)
        split.setSizes([430, 750])
        return split

    def set_state(self, state: str, sub: str) -> None:
        self.face.setText(text.STATE_FACES[state])
        self.state.setText(text.STATE_LABELS[state])
        self.state.setStyleSheet(f"color: {_COLOURS[state]};")
        self.sub.setText(sub)

    def closeEvent(self, event) -> None:  # closing the window only hides it
        event.ignore()
        self.hide()


class TrayApp:
    def __init__(self, sources: str | list[str], recorder: Recorder | None = None, open_path=None) -> None:
        self.store = IncidentStore()  # what is live, for the icon and the notifications
        self.policy = NotifyPolicy()
        if recorder is None:  # nothing kept between runs
            recorder = Recorder(Store(":memory:"), tempfile.mkdtemp(prefix="dede-"))
        self.recorder = recorder
        # Whatever was in progress when the last run ended is not in progress
        # now; only a connected sensor can say that something is.
        self._recorded(recorder.store.close_open)
        self.window = MainWindow()
        self.intel = recorder.intel()
        self._items: dict[tuple, object] = {}  # card key -> the case, sighting, incident or profile behind it
        self._status: dict[str, dict] = {}  # sensor name -> its latest status line
        self._history: dict[int, int] = {}  # per connection: backlog events still to come
        self._announced: set[str] = set()  # reports already notified about
        self._last_report: str | None = None
        self._clicked_report: str | None = None
        self._open_path = open_path or open_in_browser

        self.window.report_button.clicked.connect(self.open_selected_report)
        self.window.profiles_button.clicked.connect(self.open_profiles)
        self.window.attacks.currentRowChanged.connect(lambda _row: self._show_attack())
        self.window.actors.currentRowChanged.connect(lambda _row: self._show_actor())
        self.window.sensors.currentRowChanged.connect(lambda _row: self._show_sensor())

        self.tray = QSystemTrayIcon()
        menu = QMenu()
        menu.setStyleSheet(STYLE)
        self._status_action = QAction()
        self._status_action.setEnabled(False)
        menu.addAction(self._status_action)
        menu.addSeparator()
        menu.addAction("Show window", self.show_window)
        self._report_action = menu.addAction("Open latest report", self.open_latest_report)
        self._report_action.setEnabled(False)
        menu.addAction("Attacker profiles", self.open_profiles)
        menu.addSeparator()
        menu.addAction("Quit", QApplication.quit)
        self._menu = menu  # keep a reference; the tray does not own it
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._on_activated)
        self.tray.messageClicked.connect(self._on_message_clicked)

        self._refresh = QTimer()
        self._refresh.setSingleShot(True)
        self._refresh.setInterval(400)
        self._refresh.timeout.connect(self.refresh)
        self._tick = QTimer()  # sensors go offline without sending anything
        self._tick.setInterval(5000)
        self._tick.timeout.connect(self._refresh_sensors)
        self._tick.start()

        self.clients: list[EventClient] = []
        self._connected: set[int] = set()
        for index, source in enumerate([sources] if isinstance(sources, str) else sources):
            client = EventClient(source)
            client.received.connect(lambda event, i=index: self.on_event(event, i))
            client.connection_changed.connect(lambda up, i=index: self.on_connection(up, i))
            self.clients.append(client)
        self.client = self.clients[0]
        self.refresh()
        self.tray.show()
        for client in self.clients:
            client.start()

    # -- events --------------------------------------------------------------

    def on_connection(self, connected: bool, source: int = 0) -> None:
        (self._connected.add if connected else self._connected.discard)(source)
        self._history.pop(source, None)
        self.store.set_connected(bool(self._connected))
        if not self._connected:
            self._recorded(lambda: self.recorder.store.close_open())
        self.refresh()

    def on_event(self, event: dict, source: int = 0) -> None:
        kind = event.get("kind")
        if kind == "backlog":
            self._history[source] = int(event.get("count") or 0)
            return
        history = self._history.get(source, 0) > 0
        if history:
            self._history[source] -= 1
        if kind == "status":
            self._status[str(event.get("sensor") or "local")] = event
            self._recorded(lambda: self.recorder.handle(event))
        elif kind in ("deauth", "pwnagotchi", "campaign"):
            self._on_incident(event, history)
        if history and self._history[source] == 0:
            self._after_history()

    def _after_history(self) -> None:
        """History is shown without popups; say once if an attack is still going."""
        open_attacks = [e for e in self.store.entries.values() if e.open and e.event["severity"] == "attack"]
        if not open_attacks:
            return
        entry = max(open_attacks, key=lambda e: (e.event["kind"] == "campaign", e.event["last_ts"]))
        self.policy.mark_alerted()
        title, body = text.notification(entry.event, "attack")
        self.tray.showMessage(f"{text.face(entry.event, 'attack')}  {title}", body, _NOTIFY_ICONS["attack"], 10_000)

    def _on_incident(self, event: dict, history: bool) -> None:
        entry, trigger = self.store.apply(event)
        trigger = None if history else self.policy.filter(self.store, entry, trigger, time.monotonic())
        report = self._recorded(lambda: self.recorder.handle(event))
        if report:
            self._last_report = report
            self._report_action.setEnabled(True)
        self._clicked_report = None
        if trigger:
            title, body = text.notification(event, trigger)
            if trigger == "ended":
                devices, networks = self.policy.summary()
                if devices > 1 or networks > 1:
                    title = "The attack is over"
                    body = f"{devices} device(s) on {networks} network(s) were targeted. Nothing is being attacked now."
            self.tray.showMessage(f"{text.face(event, trigger)}  {title}", body, _NOTIFY_ICONS[trigger], 10_000)
        elif report and report not in self._announced and not history:
            # Said once per attack, and only when no other notification is going out.
            self._clicked_report = report
            self.tray.showMessage(f"{text.REPORT_FACE}  Incident report ready",
                                  "Click to open it. It is rewritten as the attack goes on.",
                                  QSystemTrayIcon.MessageIcon.Information, 10_000)
        if report:
            self._announced.add(report)
        self._refresh_state()
        if not self._refresh.isActive():
            self._refresh.start()

    def _recorded(self, action):
        """Run a store action; a failing database must never take the tray down."""
        try:
            return action()
        except Exception as exc:  # noqa: BLE001 - sqlite, disk full, a malformed event
            print(f"dede-tray: could not record: {exc}", file=sys.stderr)
            return None

    # -- what the window shows -------------------------------------------------

    def refresh(self) -> None:
        """Rebuild the lists from everything recorded."""
        intel = self._recorded(self.recorder.intel)
        if intel is None:
            return
        self.intel = intel
        incidents = self._recorded(self.recorder.store.incidents) or []
        in_case = {d["_id"] for case in intel.cases for seen in [case] + case.others for d in seen.deauths}
        rows: list[tuple[float, tuple, dict, object]] = []
        for case in intel.cases:
            rows.append((case.first_ts, ("attack", case.head["_id"]), view.attack_card(case, intel), case))
        for inc in incidents:
            if inc["kind"] == "pwnagotchi":
                rows.append((inc["first_ts"], ("sighting", inc["_id"]), view.sighting_card(inc), inc))
            elif inc["kind"] == "deauth" and inc["severity"] == "suspicious" and inc["_id"] not in in_case:
                rows.append((inc["first_ts"], ("minor", inc["_id"]), view.minor_card(inc), inc))
        rows.sort(key=lambda r: -r[0])
        rows = rows[:_MAX_CARDS]
        self._items = {key: item for _, key, _, item in rows}
        self.window.attacks.replace([(key, card) for _, key, card, _ in rows])

        profiles = view.profiles(intel)
        for p in profiles:
            self._items[("actor", p["key"])] = p
        self.window.actors.replace([(("actor", p["key"]), view.actor_card(p)) for p in profiles])
        self._refresh_sensors()
        self._show_attack()
        self._show_actor()

    def _sensor_rows(self) -> dict[str, dict]:
        known = self._recorded(self.recorder.store.sensors) or {}
        now = time.time()
        for name, status in self._status.items():
            known.setdefault(name, {"name": name, "x": None, "y": None, "last_ts": status.get("ts", 0.0)})
            known[name]["status"] = status
            known[name]["last_ts"] = max(known[name]["last_ts"], status.get("ts", 0.0))
        for s in known.values():
            s["online"] = bool(self._connected) and now - s["last_ts"] < _ONLINE
        return known

    def _refresh_sensors(self) -> None:
        sensors = self._sensor_rows()
        entries = []
        for name, s in sorted(sensors.items()):
            st = s.get("status") or {}
            hears = st.get("setup_rate")
            place = f"at x {s['x']:g} m, y {s['y']:g} m" if s.get("x") is not None else "no position set"
            entries.append((("sensor", name), {
                "title": name, "severity": "ok" if s["online"] else "info", "open": s["online"], "live": "ONLINE",
                "when": "offline, last heard " + view.clock(s["last_ts"]),
                "sub": (f"{hears:.0f} frames/s at start · {st.get('channels', '?')} channels"
                        if hears is not None else f"{st.get('packets', 0)} frames heard"),
                "who": place}))
            self._items[("sensor", name)] = s
        self.window.sensors.replace(entries)
        located = None
        for case in reversed(self.intel.cases):
            located = self.intel.locate(case)
            if located:
                break
        self.window.map.show_state(sensors, located)
        self._show_sensor()
        self._refresh_state()

    def _show_attack(self) -> None:
        key = self.window.attacks.current_key()
        item = self._items.get(key)
        self.window.report_button.setEnabled(bool(key) and key[0] == "attack")
        if item is None:
            self.window.attack_detail.clear()
        elif key[0] == "attack":
            self.window.attack_detail.setHtml(view.attack_html(item, self.intel))
        elif key[0] == "sighting":
            self.window.attack_detail.setHtml(view.sighting_html(item))
        else:
            self.window.attack_detail.setHtml(view.minor_html(item))

    def _show_actor(self) -> None:
        item = self._items.get(self.window.actors.current_key())
        if item is None:
            self.window.actor_detail.clear()
        else:
            self.window.actor_detail.setHtml(view.actor_html(item))

    def _show_sensor(self) -> None:
        key = self.window.sensors.current_key()
        s = self._items.get(key)
        if s is None:
            self.window.sensor_detail.setHtml(
                f"<p style='color:{view.MUTE}'>Each sensor is a radio that listens and never transmits. One sensor "
                "detects attacks and measures how strongly it hears the attacker. Several sensors, each started "
                "with a name and a position, are compared: the same attack heard at different strengths in "
                "different places shows where the attacker is.</p>")
            return
        st = s.get("status") or {}
        rows = [("State", "online" if s["online"] else "offline"),
                ("Position", f"x {s['x']:g} m, y {s['y']:g} m" if s.get("x") is not None else "not set (--position X,Y)"),
                ("Listening on", view.esc(st.get("iface", "?"))),
                ("Channels", str(st.get("channels", "?"))),
                ("Frames heard", str(st.get("packets", "?"))),
                ("Unicast frames", f"{st.get('unicast_frames', '?')}"
                                   + ("" if st.get("unicast_frames") else "  (targeted attacks cannot be seen)")),
                ("Deauth frames", str(st.get("deauth_frames", "?"))),
                ("Driver recoveries", str(st.get("recoveries", "?"))),
                ("Last heard from", view.clock(s["last_ts"]))]
        self.window.sensor_detail.setHtml(
            f"<p style='font-size:17pt;font-weight:600;margin:0'>{view.esc(key[1])}</p>" + view._rows(rows))

    def _refresh_state(self) -> None:
        state = self.store.state()
        label = text.STATE_LABELS[state]
        self.tray.setIcon(state_icon(state))
        self.tray.setToolTip(f"DeDe: {label}")
        self._status_action.setText(label)
        now = time.time()
        online = [s for s in self._status.values() if now - s.get("ts", 0) < _ONLINE] if self._connected else []
        if not self._connected:
            sub = "No sensor is connected. Start one with dede-sensor."
        else:
            frames = sum(s.get("packets", 0) for s in online)
            deaf = [str(s.get("sensor") or "local") for s in online if not s.get("unicast_frames")]
            sub = f"{len(online)} sensor(s) online · {frames:,} frames heard · {len(self.intel.cases)} attack(s) on record"
            if deaf:
                sub += f" · {', '.join(deaf)} hearing no unicast frames yet"
        self.window.set_state(state, sub)

    # -- actions -------------------------------------------------------------

    def show_window(self) -> None:
        self.window.show()
        self.window.raise_()
        self.window.activateWindow()

    def _open(self, path: str) -> None:
        self._open_path(path)
        self.window.note.setText(f"Opened in your web browser: {path}")

    def open_latest_report(self) -> None:
        if self._last_report:
            self._open(self._last_report)

    def open_selected_report(self) -> None:
        key = self.window.attacks.current_key()
        if not key or key[0] != "attack":
            return
        path = self._recorded(lambda: self.recorder.write_report(key[1]))
        if path:
            self._open(path)

    def open_profiles(self) -> None:
        path = self._recorded(self.recorder.write_profiles)
        if path:
            self._open(path)

    def _on_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            if self.window.isVisible():
                self.window.hide()
            else:
                self.show_window()

    def _on_message_clicked(self) -> None:
        if self._clicked_report:
            self._open(self._clicked_report)
            return
        self.show_window()
        self.window.tabs.setCurrentIndex(0)
        if self.window.attacks.count():
            self.window.attacks.setCurrentRow(0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dede-tray", description=__doc__)
    parser.add_argument("--socket", action="append", metavar="SOURCE",
                        help=f"a sensor to follow: a socket path, or tcp://host:port for a sensor on another "
                             f"machine. Repeat for several sensors (default: {socket_path()})")
    parser.add_argument("--show", action="store_true", help="open the window at startup")
    parser.add_argument("--no-record", action="store_true",
                        help="keep nothing between runs: no incident database, profiles or reports")
    args = parser.parse_args(argv)

    app = QApplication(sys.argv[:1])
    app.setApplicationName("DeDe")
    app.setQuitOnLastWindowClosed(False)
    signal.signal(signal.SIGINT, signal.SIG_DFL)  # let Ctrl+C stop it from a terminal
    recorder = None
    if not args.no_record:
        try:
            recorder = Recorder(Store())
        except Exception as exc:  # noqa: BLE001 - run without history rather than not at all
            print(f"dede-tray: not keeping incidents between runs: {exc}", file=sys.stderr)
    tray_app = TrayApp(args.socket or [socket_path()], recorder)
    if args.show or not QSystemTrayIcon.isSystemTrayAvailable():
        tray_app.show_window()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
