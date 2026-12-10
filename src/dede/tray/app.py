"""Tray icon, notifications and the main window."""

from __future__ import annotations

import argparse
import html
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

from PyQt6.QtCore import QSize, Qt, QTimer, QUrl
from PyQt6.QtGui import QAction, QColor, QDesktopServices, QFont, QIcon, QPainter, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QSystemTrayIcon,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from ..intel import geo
from ..intel.recorder import Recorder
from ..intel.store import data_dir
from ..intel.store import Store
from ..publish import socket_path
from . import text, view
from .client import EventClient
from .mapview import Geocoder, MapView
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
QComboBox, QLineEdit {{ background: {view.RAISED}; border: 1px solid {view.LINE}; border-radius: 6px;
                        padding: 6px 10px; }}
QComboBox:focus, QLineEdit:focus {{ border-color: {view.ACCENT}; }}
QComboBox QAbstractItemView {{ background: {view.PANEL}; border: 1px solid {view.LINE};
                               selection-background-color: {view.RAISED}; }}
QCheckBox {{ color: {view.MUTE}; spacing: 6px; }}
QCheckBox::indicator {{ width: 14px; height: 14px; border: 1px solid {view.LINE}; border-radius: 3px;
                        background: {view.RAISED}; }}
QCheckBox::indicator:checked {{ background: {view.ACCENT}; border-color: {view.ACCENT}; }}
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
        hidden = card.get("hidden", False)
        colour = view.IDLE if hidden else view.SEVERITY.get(card["severity"], view.IDLE)
        stripe = QFrame()
        stripe.setFixedWidth(4)
        stripe.setStyleSheet(f"background: {colour}; border-radius: 2px;")
        title = QLabel(card["title"])
        title.setStyleSheet(f"font-weight: 600; font-size: 11.5pt; background: transparent;"
                            f"{'color: ' + view.MUTE + ';' if hidden else ''}")
        live = card["open"] and not hidden
        label = hidden if isinstance(hidden, str) else "HIDDEN"
        status = QLabel(label if hidden else card.get("live", "LIVE") if live else card["when"])
        status.setStyleSheet(f"color: {colour if live else view.MUTE}; background: transparent;"
                             f"font-weight: {'700' if live or hidden else '400'};")
        top = QHBoxLayout()
        top.addWidget(title, 1)
        top.addWidget(status)
        lines = QVBoxLayout()
        lines.setSpacing(2)
        lines.addLayout(top)
        for key, style in (("sub", f"color: {view.MUTE if hidden else view.FG};"), ("who", f"color: {view.MUTE};")):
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

    def selected_keys(self) -> list[tuple]:
        """Every selected card's key (several with Ctrl or Shift)."""
        rows = sorted(self.row(item) for item in self.selectedItems())
        keys = [self.keys[r] for r in rows if 0 <= r < len(self.keys)]
        current = self.current_key()
        return keys or ([current] if current else [])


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
        self.attacks.setSelectionMode(QListWidget.SelectionMode.ExtendedSelection)
        self.attacks.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.show_hidden = QCheckBox("Show hidden")
        self.show_hidden.setToolTip("Also list what was archived or marked as normal traffic")
        self.archive_button = QPushButton("Archive")
        self.archive_button.setToolTip("Take old attacks off this list. They stay in the database, in attacker "
                                       "profiles and in reports. Attacks still in progress are not archived.")
        self.archive_menu = QMenu(self.archive_button)
        self.archive_menu.setStyleSheet(STYLE)
        self.archive_button.setMenu(self.archive_menu)
        self.normal_button = QPushButton("Mark as normal")
        self.normal_button.setToolTip("Hide the selected items from the dashboard, profiles and reports. "
                                      "They stay in the database. Ctrl or Shift selects several.")
        self.normal_button.setEnabled(False)
        tools = QHBoxLayout()
        tools.setContentsMargins(4, 0, 4, 2)
        tools.addWidget(self.show_hidden)
        tools.addStretch(1)
        tools.addWidget(self.archive_button)
        tools.addWidget(self.normal_button)
        attack_side = QWidget()
        side = QVBoxLayout(attack_side)
        side.setContentsMargins(0, 0, 0, 0)
        side.setSpacing(4)
        side.addLayout(tools)
        side.addWidget(self.attacks, 1)
        self.actors, self.actor_detail = CardList(), self._detail(
            "Select an attacker to see its profile.")
        self.sensors, self.sensor_detail = CardList(), self._detail("")
        self.map = MapView()
        self.map_choice = QComboBox()
        self.map_choice.setToolTip("The map in use. Sensors are placed on each map separately.")
        self.search = QLineEdit()
        self.search.setPlaceholderText("Find a place, or type latitude, longitude")
        self.search.setToolTip("Coordinates go straight to the map. Anything else is looked up with "
                               "OpenStreetMap's Nominatim, which receives what you type.")
        self.place_button = QPushButton("Place sensor")
        self.place_button.setObjectName("primary")
        self.place_button.setToolTip("Select a sensor in the list, press this, then click where it is. "
                                     "Drag a placed sensor to move it; right-click to remove it.")
        self.add_map_button = QPushButton("Add floor plan…")
        self.add_map_button.setToolTip("Use a picture of your own: a floor plan, site plan or aerial photo")
        self.scale_button = QPushButton("Set scale")
        self.scale_button.setToolTip("Click two points a known distance apart, then type the distance")
        self.remove_map_button = QPushButton("Remove map")
        tools = QHBoxLayout()
        tools.setSpacing(8)
        tools.addWidget(self.map_choice)
        tools.addWidget(self.search, 1)
        for button in (self.place_button, self.add_map_button, self.scale_button, self.remove_map_button):
            tools.addWidget(button)
        self.map_hint = QLabel()
        self.map_hint.setObjectName("note")
        self.map_hint.setWordWrap(True)
        self.map_hint.setOpenExternalLinks(True)
        map_panel = QWidget()
        panel = QVBoxLayout(map_panel)
        panel.setContentsMargins(0, 0, 0, 0)
        panel.setSpacing(6)
        panel.addLayout(tools)
        panel.addWidget(self.map, 1)
        panel.addWidget(self.map_hint)
        sensor_side = QSplitter(Qt.Orientation.Vertical)
        sensor_side.addWidget(map_panel)
        sensor_side.addWidget(self.sensor_detail)
        sensor_side.setSizes([560, 170])

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self._pair(attack_side, self.attack_detail), "Attacks")
        self.tabs.addTab(self._pair(self.actors, self.actor_detail), "Attackers")
        self.tabs.addTab(self._pair(self.sensors, sensor_side), "Sensors and map")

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
        browser.anchorClicked.connect(QDesktopServices.openUrl)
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


def _case_rows(case) -> list[dict]:
    """Every stored incident behind one attack, from every sensor that heard it."""
    return [d for seen in [case] + case.others for d in [seen.head] + seen.deauths]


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
        self._shown = self.intel  # what the Attacks list was built from (with hidden items, if shown)
        self._items: dict[tuple, object] = {}  # card key -> the case, sighting, incident or profile behind it
        self._status: dict[str, dict] = {}  # sensor name -> its latest status line
        self._history: dict[int, int] = {}  # per connection: backlog events still to come
        self._announced: set[str] = set()  # reports already notified about
        self._last_report: str | None = None
        self._clicked_report: str | None = None
        self._open_path = open_path or open_in_browser
        self.waiting: str | None = None  # what to say while no sensor is connected, if not the default

        self.window.report_button.clicked.connect(self.open_selected_report)
        self.window.profiles_button.clicked.connect(self.open_profiles)
        self.window.attacks.currentRowChanged.connect(lambda _row: self._show_attack())
        self.window.attacks.itemSelectionChanged.connect(self._update_normal_button)
        self.window.attacks.customContextMenuRequested.connect(self._attack_menu)
        self.window.normal_button.clicked.connect(self.toggle_normal)
        self.window.show_hidden.toggled.connect(lambda _on: self.refresh())
        menu = self.window.archive_menu
        self._archive_selected = menu.addAction("Archive selected", self.archive_selected)
        menu.addSeparator()
        for days, label in ((1, "Archive everything older than a day"), (7, "Archive everything older than a week"),
                            (30, "Archive everything older than a month")):
            menu.addAction(label, lambda d=days: self.archive_older(d))
        w = self.window
        self.geocoder: Geocoder | None = None
        self._map_shown: int | None = None  # the map last put in the view
        self._map_note = ""  # a passing message under the map
        self._ask_metres = self._metres_dialog
        w.map_choice.activated.connect(self._choose_map)
        w.search.returnPressed.connect(self._search)
        w.place_button.clicked.connect(self._place_selected)
        w.add_map_button.clicked.connect(lambda: self.add_floor_plan())
        w.scale_button.clicked.connect(w.map.start_scale)
        w.remove_map_button.clicked.connect(self.remove_map)
        w.map.placed.connect(self._on_placed)
        w.map.unplaced.connect(self._on_unplaced)
        w.map.scale_line.connect(self._on_scale_line)
        w.map.message.connect(self._map_message)
        self._view_saver = QTimer()
        self._view_saver.setSingleShot(True)
        self._view_saver.setInterval(1000)
        self._view_saver.timeout.connect(self._save_view)
        w.map.view_changed.connect(self._view_saver.start)
        self.window.actors.currentRowChanged.connect(lambda _row: self._show_actor())
        self.window.sensors.currentRowChanged.connect(lambda _row: (self._show_sensor(), self._update_map_buttons()))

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
        if connected:
            self.waiting = None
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
        if trigger == "suspicious" and event.get("origin") in ("network", "unclear"):
            trigger = None  # not shown to be forged: listed, but nobody is interrupted for it
        report = self._recorded(lambda: self.recorder.handle(event))
        if self._recorded(lambda: self.recorder.store.is_normal(self.recorder.store.find(event))):
            # Marked as normal traffic while still going: no popups, no alarm colour.
            trigger, report = None, None
            self.store.entries.pop(entry.key, None)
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
        hidden = self.window.show_hidden.isChecked()
        shown = (self._recorded(lambda: self.recorder.intel(include_normal=True)) if hidden else None) or intel
        self._shown = shown
        incidents = self._recorded(lambda: self.recorder.store.incidents(include_normal=hidden)) or []
        in_case = {d["_id"] for case in shown.cases for seen in [case] + case.others for d in seen.deauths}
        rows: list[tuple[float, tuple, dict, object]] = []

        def mark(card: dict, normal: bool, archived: bool) -> dict:
            return {**card, "hidden": "NORMAL" if normal else "ARCHIVED" if archived else False}

        for case in shown.cases:
            archived = all(d.get("_archived") for d in _case_rows(case))
            if archived and not hidden:
                continue
            rows.append((case.first_ts, ("attack", case.head["_id"]),
                         mark(view.attack_card(case, shown), case.head.get("_normal"), archived), case))
        for inc in incidents:
            if inc.get("_archived") and not hidden:
                continue
            if inc["kind"] == "pwnagotchi":
                rows.append((inc["first_ts"], ("sighting", inc["_id"]),
                             mark(view.sighting_card(inc), inc["_normal"], inc["_archived"]), inc))
            elif inc["kind"] == "deauth" and inc["severity"] == "suspicious" and inc["_id"] not in in_case:
                rows.append((inc["first_ts"], ("minor", inc["_id"]),
                             mark(view.minor_card(inc), inc["_normal"], inc["_archived"]), inc))
        rows.sort(key=lambda r: -r[0])
        rows = rows[:_MAX_CARDS]
        self._items = {key: item for _, key, _, item in rows}
        self.window.attacks.replace([(key, card) for _, key, card, _ in rows])
        store = self.recorder.store
        count = (self._recorded(store.count_normal) or 0) + (self._recorded(store.count_archived) or 0)
        self.window.show_hidden.setText(f"Show hidden ({count})" if count else "Show hidden")
        self._update_normal_button()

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
        store = self.recorder.store
        active = self._recorded(store.active_map)
        placed = (self._recorded(lambda: store.placements(active)) or {}) if active is not None else {}
        info = self._recorded(lambda: store.map(active)) if active is not None else None
        map_name = info["name"] if info else "the map"
        entries = []
        for name, s in sorted(sensors.items()):
            st = s.get("status") or {}
            hears = st.get("setup_rate")
            if name in placed:
                place = f"placed on {map_name}"
            elif not placed and s.get("x") is not None:
                place = f"at x {s['x']:g} m, y {s['y']:g} m (from --position)"
            else:
                place = f"not placed on {map_name}"
            entries.append((("sensor", name), {
                "title": name, "severity": "ok" if s["online"] else "info", "open": s["online"], "live": "ONLINE",
                "when": "offline, last heard " + view.clock(s["last_ts"]),
                "sub": (f"{hears:.0f} frames/s at start · {st.get('channels', '?')} channels"
                        if hears is not None else f"{st.get('packets', 0)} frames heard"),
                "who": place}))
            self._items[("sensor", name)] = s
        self.window.sensors.replace(entries)
        self._refresh_map(placed, info)
        self._show_sensor()
        self._refresh_state()

    # -- the map -------------------------------------------------------------

    def _refresh_map(self, placed: dict, info: dict | None) -> None:
        w, store = self.window, self.recorder.store
        maps = self._recorded(store.maps) or []
        w.map_choice.blockSignals(True)
        w.map_choice.clear()
        for m in maps:
            label = m["name"] + ("" if m["kind"] == "street" or m["scale"] else "  (no scale yet)")
            w.map_choice.addItem(label, m["id"])
        if info:
            w.map_choice.setCurrentIndex(max(0, w.map_choice.findData(info["id"])))
        w.map_choice.blockSignals(False)
        if info is None:
            return
        first = self._map_shown != info["id"]
        self._map_shown = info["id"]
        missing = ""
        if info["kind"] == "street":
            if first:
                saved = self._recorded(lambda: store.setting("street_view"))
                if saved:
                    w.map.show_street(saved["lat"], saved["lon"], saved["zoom"])
                elif placed:
                    w.map.show_street()
                    w.map.fit_street(list(placed.values()))
                else:
                    w.map.show_street(20.0, 0.0, 2)
        elif not w.map.show_picture(info["path"], info["name"], info["scale"], info["line"]):
            missing = f"The picture for {view.esc(info['name'])} is missing: {view.esc(info['path'])}"
        located, when = None, None
        for case in reversed(self.intel.cases):
            found = self.intel.locate(case)
            if found and (found.get("position") or {}).get("map"):
                located, when = found, case.first_ts
                break
        w.map.set_overlay(placed, located)
        self._update_map_buttons()
        self._map_hint(info, placed, located, when, missing)

    def _map_hint(self, info: dict, placed: dict, located: dict | None, when: float | None, missing: str) -> None:
        if self._map_note:
            text_ = self._map_note
        elif missing:
            text_ = missing
        elif info["kind"] == "image" and not info["scale"]:
            text_ = ("Set the scale: press Set scale, click both ends of something whose length you know "
                     "(a wall, a doorway, a room), and type its length.")
        elif not placed:
            text_ = ("Place each sensor: select it in the list, press Place sensor, and click where it is."
                     + (" Find your site first with the search box." if info["kind"] == "street" else ""))
        elif len(placed) < 3:
            text_ = (f"{len(placed)} sensor(s) placed. An attacker's position needs three or more sensors, "
                     "not in a line, that hear the same attack.")
        elif located:
            pos = located["position"]
            text_ = f"Showing the attack at {view.clock(when)}: estimated at {view.esc(pos['where'])}"
            if pos.get("link"):
                text_ += f" (<a href='{pos['link']}' style='color:{view.ACCENT}'>open in OpenStreetMap</a>)"
        else:
            text_ = f"{len(placed)} sensors placed. No attack heard by three of them yet."
        self.window.map_hint.setText(text_)

    def _map_message(self, message: str) -> None:
        self._map_note = message
        if message:
            self.window.map_hint.setText(message)
        else:
            self._refresh_sensors()

    def _update_map_buttons(self) -> None:
        w = self.window
        key = w.sensors.current_key()
        w.place_button.setEnabled(bool(key))
        w.place_button.setText(f"Place {key[1]}" if key else "Place sensor")
        image = w.map.kind == "image"
        w.search.setEnabled(not image)
        w.scale_button.setEnabled(image)
        w.remove_map_button.setEnabled(image)

    def _active(self) -> int | None:
        return self._recorded(self.recorder.store.active_map)

    def _choose_map(self, index: int) -> None:
        map_id = self.window.map_choice.itemData(index)
        if map_id is None:
            return
        self.window.map.cancel()
        self._recorded(lambda: self.recorder.store.set_setting("active_map", map_id))
        self.refresh()

    def _place_selected(self) -> None:
        key = self.window.sensors.current_key()
        if key:
            self.window.map.start_placing(key[1])

    def _on_placed(self, name: str, a: float, b: float) -> None:
        active = self._active()
        self._recorded(lambda: self.recorder.store.place(active, name, a, b))
        self.window.note.setText(f"Placed {name}.")
        self.refresh()

    def _on_unplaced(self, name: str) -> None:
        active = self._active()
        self._recorded(lambda: self.recorder.store.unplace(active, name))
        self.window.note.setText(f"Removed {name} from this map.")
        self.refresh()

    def _metres_dialog(self) -> float | None:
        metres, ok = QInputDialog.getDouble(self.window, "Set scale", "How long is that line in reality, in metres?",
                                            5.0, 0.01, 100000.0, 2)
        return metres if ok else None

    def _on_scale_line(self, ax: float, ay: float, bx: float, by: float) -> None:
        metres = self._ask_metres()
        if metres is None:
            return
        try:
            scale = geo.scale_from_line(ax, ay, bx, by, metres)
        except ValueError as exc:
            self.window.note.setText(f"Scale not set: {exc}.")
            return
        active = self._active()
        line = {"ax": ax, "ay": ay, "bx": bx, "by": by, "metres": metres}
        self._recorded(lambda: self.recorder.store.set_scale(active, line, scale))
        self.window.note.setText(f"Scale set: one pixel of this picture is {scale * 100:.1f} cm.")
        self.refresh()

    def add_floor_plan(self, path: str | None = None) -> int | None:
        """Copy a picture into DeDe's data folder and make it the map in use."""
        if path is None:
            path, _ = QFileDialog.getOpenFileName(
                self.window, "Add a floor plan or map picture", os.path.expanduser("~"),
                "Pictures (*.png *.jpg *.jpeg *.bmp *.gif *.webp *.tif *.tiff)")
            if not path:
                return None
        if QPixmap(path).isNull():
            self.window.note.setText(f"Could not read {path} as a picture. PDFs need exporting to PNG first.")
            return None
        folder = os.path.join(data_dir(), "maps")
        os.makedirs(folder, exist_ok=True)
        name = os.path.splitext(os.path.basename(path))[0]
        dest = os.path.join(folder, f"{int(time.time())}-{os.path.basename(path)}")
        shutil.copyfile(path, dest)
        store = self.recorder.store
        map_id = self._recorded(lambda: store.add_image_map(name, dest))
        self._recorded(lambda: store.set_setting("active_map", map_id))
        self.refresh()
        self.window.tabs.setCurrentIndex(2)
        self.window.map.start_scale()
        return map_id

    def remove_map(self, confirm: bool = True) -> None:
        active = self._active()
        info = self._recorded(lambda: self.recorder.store.map(active))
        if not info or info["kind"] == "street":
            return
        if confirm and QMessageBox.question(
                self.window, "Remove map", f"Remove {info['name']} and the sensor positions on it? "
                "Recorded attacks are kept.") != QMessageBox.StandardButton.Yes:
            return
        path = self._recorded(lambda: self.recorder.store.remove_map(active))
        folder = os.path.join(data_dir(), "maps")
        if path and os.path.abspath(path).startswith(os.path.abspath(folder) + os.sep) and os.path.exists(path):
            os.remove(path)  # only the copy DeDe made
        self._map_shown = None
        self.refresh()

    def _search(self) -> None:
        text_ = self.window.search.text().strip()
        if not text_:
            return
        place = geo.parse_latlon(text_)
        if place:
            self._go_to(place[0], place[1], text_)
            return
        if self.geocoder is None:
            self.geocoder = Geocoder()
            self.geocoder.found.connect(self._go_to)
            self.geocoder.failed.connect(lambda why: self.window.map_hint.setText(f"Search: {why}."))
        self.window.map_hint.setText("Searching…")
        self.geocoder.search(text_)

    def _go_to(self, lat: float, lon: float, label: str = "") -> None:
        self.window.map.show_street(lat, lon, 18)
        self._save_view()
        self.window.map_hint.setText(f"Showing {view.esc(label)}. Now place your sensors." if label else "")

    def _save_view(self) -> None:
        m = self.window.map
        if m.kind == "street":
            self._recorded(lambda: self.recorder.store.set_setting(
                "street_view", {"lat": m.lat, "lon": m.lon, "zoom": m.zoom}))

    def _show_attack(self) -> None:
        key = self.window.attacks.current_key()
        item = self._items.get(key)
        self.window.report_button.setEnabled(bool(key) and key[0] == "attack")
        if item is None:
            self.window.attack_detail.clear()
        else:
            head = item.head if key[0] == "attack" else item
            card = dict(zip(self.window.attacks.keys, self.window.attacks.cards)).get(key, {})
            banner = (view.normal_banner(head) if head.get("_normal") else
                      view.archived_banner(head) if card.get("hidden") == "ARCHIVED" else "")
            if key[0] == "attack":
                page = view.attack_html(item, self._shown)
            elif key[0] == "sighting":
                page = view.sighting_html(item)
            else:
                page = view.minor_html(item)
            self.window.attack_detail.setHtml(banner + page)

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
        site = self.intel.site
        if site is not None and key[1] in site.placements:
            a, b = site.placements[key[1]]
            where = (f"{a:.6f}, {b:.6f}" if site.map["kind"] == "street" else f"pixel {a:.0f}, {b:.0f}")
            position = f"{where} on {view.esc(site.map['name'])}"
        elif s.get("x") is not None and not (site and site.placements):
            position = f"x {s['x']:g} m, y {s['y']:g} m (from --position)"
        else:
            position = "not placed on this map: select it and press Place"
        rows = [("State", "online" if s["online"] else "offline"),
                ("Position", position),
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
            sub = self.waiting or "No sensor is connected. Start one with dede-sensor."
        else:
            frames = sum(s.get("packets", 0) for s in online)
            deaf = [str(s.get("sensor") or "local") for s in online if not s.get("unicast_frames")]
            sub = f"{len(online)} sensor(s) online · {frames:,} frames heard · {len(self.intel.cases)} attack(s) on record"
            if deaf:
                sub += f" · {', '.join(deaf)} hearing no unicast frames yet"
        self.window.set_state(state, sub)

    # -- actions -------------------------------------------------------------

    def _row_ids(self, key: tuple) -> set[int]:
        """The stored incidents behind one card of the Attacks list."""
        item = self._items.get(key)
        if item is None:
            return set()
        if key[0] != "attack":
            return {item["_id"]}
        return {d["_id"] for d in _case_rows(item)}

    def _selection(self) -> tuple[list[tuple], bool]:
        """Selected cards of the Attacks list, and whether they are all hidden ones."""
        keys = [k for k in self.window.attacks.selected_keys() if k in self._items]
        cards = dict(zip(self.window.attacks.keys, self.window.attacks.cards))
        return keys, bool(keys) and all(cards.get(k, {}).get("hidden") for k in keys)

    def _update_normal_button(self) -> None:
        keys, restoring = self._selection()
        self.window.normal_button.setEnabled(bool(keys))
        self.window.normal_button.setText("Restore to dashboard" if restoring else "Mark as normal")
        self._archive_selected.setEnabled(bool(keys) and not restoring)
        self._archive_selected.setText(f"Archive {len(keys)} selected" if len(keys) > 1 else "Archive selected")

    def _attack_menu(self, pos) -> None:
        keys, restoring = self._selection()
        if not keys:
            return
        menu = QMenu(self.window)
        menu.setStyleSheet(STYLE)
        label = "Restore to dashboard" if restoring else (
            "Mark as normal traffic" if len(keys) == 1 else f"Mark {len(keys)} items as normal traffic")
        menu.addAction(label, self.toggle_normal)
        if not restoring:
            menu.addAction("Archive" if len(keys) == 1 else f"Archive {len(keys)} items", self.archive_selected)
        menu.exec(self.window.attacks.viewport().mapToGlobal(pos))

    def toggle_normal(self) -> int:
        """Mark the selected items as normal traffic, or restore them if they
        all already are. The incidents stay in the database either way."""
        keys, restoring = self._selection()
        ids = set().union(*(self._row_ids(k) for k in keys)) if keys else set()
        if not ids:
            return 0
        changed = self._recorded(lambda: self.recorder.store.mark_normal(ids, not restoring)) or 0
        if restoring:
            changed += self._recorded(lambda: self.recorder.store.archive(ids, False)) or 0
        if not restoring:
            # Whatever was live among them stops counting towards the alarm.
            for row_id in ids:
                row = self._recorded(lambda r=row_id: self.recorder.store.get(r))
                if row:
                    self.store.entries.pop((row["kind"], row["incident"], row["first_ts"]), None)
        what = f"{len(keys)} item(s)"
        self.window.note.setText(
            f"Restored {what} to the dashboard." if restoring else
            f"Marked {what} as normal traffic. They are kept in the database; tick Show hidden to see or restore them.")
        self.refresh()
        self._refresh_state()
        return changed

    def archive_selected(self) -> int:
        """Archive the selected items of the Attacks list."""
        keys, restoring = self._selection()
        ids = set().union(*(self._row_ids(k) for k in keys)) if keys and not restoring else set()
        if not ids:
            return 0
        store = self.recorder.store
        changed = self._recorded(lambda: store.archive(ids)) or 0
        live = [i for i in ids if (self._recorded(lambda r=i: store.get(r)) or {}).get("_open")]
        note = f"Archived {len(keys)} item(s). They stay in attacker profiles and reports; tick Show hidden to see them."
        if live:
            note += " Attacks still in progress were left on the list."
        self.window.note.setText(note)
        self.refresh()
        return changed

    def archive_older(self, days: float, now: float | None = None) -> int:
        """Archive everything that ended more than ``days`` ago."""
        before = (now if now is not None else time.time()) - days * 86400
        changed = self._recorded(lambda: self.recorder.store.archive_before(before)) or 0
        age = {1: "a day", 7: "a week", 30: "a month"}.get(days, f"{days:g} days")
        self.window.note.setText(f"Archived {changed} record(s) older than {age}." if changed else
                                 f"Nothing older than {age} to archive.")
        self.refresh()
        return changed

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
