"""Tray tests: pure model/text logic, plus a headless end-to-end run over a real socket."""

import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PyQt6.QtWidgets import QApplication

from dede.publish import EventPublisher
from dede.intel.profile import build
from dede.intel.store import Store
from dede.tray import text, view
from dede.tray.app import TrayApp
from dede.tray.model import ATTACK, DOWN, SUSPICIOUS, WATCHING, IncidentStore
from scenarios import AP, BROADCAST, STA, Scenario

from conftest import T0


@pytest.fixture
def leave_events(tmp_path):
    s = Scenario()
    s.deauth(T0, dst=AP, src=STA, bssid=AP, reason=3)
    return s.run(tmp_path / "leave.pcap")


def test_store_state_and_notification_triggers(flood_events):
    store = IncidentStore()
    assert store.state() == DOWN
    store.set_connected(True)
    assert store.state() == WATCHING

    triggers, states = [], []
    for event in flood_events:
        triggers.append(store.apply(event)[1])
        states.append(store.state())
    assert triggers == [None, "suspicious", "attack", "ended"]
    assert states == [WATCHING, SUSPICIOUS, ATTACK, WATCHING]
    assert len(store.entries) == 1


def test_store_never_notifies_for_normal_disconnect(leave_events):
    store = IncidentStore()
    store.set_connected(True)
    assert [store.apply(e)[1] for e in leave_events] == [None, None]
    assert store.state() == WATCHING


def test_store_sensor_loss_ends_open_incidents(flood_events):
    store = IncidentStore()
    store.set_connected(True)
    for event in flood_events[:3]:
        store.apply(event)
    assert store.state() == ATTACK
    store.set_connected(False)
    assert store.state() == DOWN
    store.set_connected(True)
    assert store.state() == WATCHING


def test_store_keeps_incidents_apart_across_sensor_restarts(flood_events):
    store = IncidentStore()
    store.set_connected(True)
    store.apply(flood_events[0])
    store.apply({**flood_events[0], "first_ts": T0 + 500})  # same id, later run
    assert len(store.entries) == 2


def test_notification_names_the_network_as_the_victim_not_the_sender(flood_events):
    title, body = text.notification(flood_events[2], "attack")
    assert title == "home is under deauth attack"
    assert f"Being knocked offline: device {STA}" in body
    assert "channel 6" in body
    # The attacker is its own line, described only by what is known about it.
    assert "Attacker: unidentified, heard at -75 dBm (30 dB weaker than the device it imitates)" in body

    title, body = text.notification(flood_events[3], "ended")
    assert title == "Attack on home has stopped"
    assert "64 forged frames" in body and f"aimed at device {STA}" in body


def _case(events):
    store = Store(":memory:")
    for event in events:
        store.record(event)
    intel = build(store.incidents())
    return intel.cases[0], intel


def test_attack_view_keeps_attacker_and_targets_apart(flood_events):
    case, intel = _case(flood_events)
    card = view.attack_card(case, intel)
    assert card["title"] == "Attack on home" and card["who"] == "Attacker: unidentified"
    assert card["sub"] == "1 device(s) knocked off · 64 forged frames"

    page = view.attack_html(case, intel)
    attacker, targets = page.index("ATTACKER"), page.index("TARGETS")
    assert attacker < targets
    # The network and its access point appear only under targets, never as the attacker.
    assert AP not in page[attacker:targets] and "home" not in page[attacker:targets]
    assert AP in page[targets:] and "Target network" in page and "Targeted device" in page
    assert "Unidentified" in page[attacker:targets] and "forged addresses" in page[attacker:targets]
    assert "-30 dB" in page  # the forged frames against the real access point's strength
    assert "One sensor heard this attack" in page


def test_minor_incident_view_for_broadcast_without_baseline(tmp_path):
    s = Scenario()
    for i in range(5):
        s.deauth(T0 + i * 0.1, dst=BROADCAST, src=AP, bssid=AP)
    event = s.run(tmp_path / "b.pcap")[-1]
    page = view.minor_html({**event, "_open": False})
    assert "every device (broadcast)" in page and "Target network" in page
    assert view.minor_card({**event, "_open": False})["title"].startswith("Possible attack on")


def _pump(app, until, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if until():
            return True
        time.sleep(0.01)
    return False


def test_tray_app_end_to_end_over_socket(tmp_path, flood_events):
    app = QApplication.instance() or QApplication([])
    sock = str(tmp_path / "events.sock")
    publisher = EventPublisher(sock)
    tray = TrayApp(sock)
    shown = []
    tray.tray.showMessage = lambda title, body, *_: shown.append(title)
    try:
        assert _pump(app, lambda: (publisher.poll(), tray.store.connected)[1])
        assert tray.store.state() == WATCHING

        for event in flood_events[:3]:
            publisher.publish(event)
        assert _pump(app, lambda: tray.store.state() == ATTACK)
        assert tray.tray.toolTip() == "DeDe: Deauth attack in progress"
        tray.refresh()
        assert [c["title"] for c in tray.window.attacks.cards] == ["Attack on home"]
        assert tray.window.attacks.cards[0]["open"]

        publisher.publish(flood_events[3])
        assert _pump(app, lambda: (tray.refresh(), not tray.window.attacks.cards[0]["open"])[1])
        assert shown == ["(⌐ಠ_ಠ)  Possible deauth attack on home", "🚨(⌐■益■)🚨  home is under deauth attack",
                         "(⌐■‿■)ゞ  Attack on home has stopped"]

        tray.window.attacks.setCurrentRow(0)
        detail = tray.window.attack_detail.toPlainText()
        assert "ATTACKER" in detail and "TARGETS" in detail and "Unidentified" in detail

        publisher.close()
        assert _pump(app, lambda: tray.store.state() == DOWN)
    finally:
        tray.tray.hide()


def test_late_client_receives_backlog(tmp_path, flood_events):
    app = QApplication.instance() or QApplication([])
    sock = str(tmp_path / "events.sock")
    publisher = EventPublisher(sock)
    for event in flood_events[:3]:
        publisher.publish(event)  # nobody listening yet
    tray = TrayApp(sock)
    tray.tray.showMessage = lambda *_: None
    try:
        assert _pump(app, lambda: (publisher.poll(), tray.store.state() == ATTACK)[1])
    finally:
        tray.tray.hide()
        publisher.close()


def test_tray_records_incidents_and_offers_the_report(tmp_path, flood_events):
    from dede.intel.recorder import Recorder
    from dede.intel.store import Store

    app = QApplication.instance() or QApplication([])
    opened, shown = [], []
    rec = Recorder(Store(str(tmp_path / "d.db")), str(tmp_path / "reports"))
    tray = TrayApp(str(tmp_path / "none.sock"), rec, open_path=opened.append)
    tray.tray.showMessage = lambda title, body, *_: shown.append(title)
    try:
        tray.on_connection(True)
        for event in flood_events:
            tray.on_event(event)
        (stored,) = rec.store.incidents()
        assert stored["severity"] == "attack" and not stored["_open"]
        (report,) = [path for _, path, _ in rec.store.reports()]

        tray.open_latest_report()
        assert opened == [report]
        tray.refresh()
        tray.window.attacks.setCurrentRow(0)
        assert tray.window.report_button.isEnabled()
        tray.open_selected_report()
        tray.open_profiles()
        assert opened[1] == report and opened[2].endswith("profiles.html")
        # The attack's own "ended" notification went out; no second one for the report.
        assert not any("report" in title.lower() for title in shown)

        rec.store.close()  # a broken database must not take the tray down
        tray.on_event({**flood_events[0], "incident": 99, "first_ts": T0 + 500})
        assert len(tray.store.entries) == 2
    finally:
        tray.client.deleteLater()
        tray.tray.hide()
        app.processEvents()


def _dev(incident, bssid, client, severity, phase="escalate", first=None):
    return {"kind": "deauth", "incident": incident, "first_ts": first or float(incident), "last_ts": 50.0,
            "phase": phase, "severity": severity, "bssid": bssid, "client": client, "broadcast": False}


def _said(policy, store, event, now):
    entry, trigger = store.apply(event)
    return policy.filter(store, entry, trigger, now)


def test_one_attack_on_many_devices_is_announced_once_and_ends_once():
    from dede.tray.model import NotifyPolicy

    store, policy = IncidentStore(), NotifyPolicy()
    store.set_connected(True)
    said = []
    for i in range(1, 7):  # six devices of one network, each going suspicious, then attack
        said.append(_said(policy, store, _dev(i, "aa", f"c{i}", "suspicious"), 10.0 + i))
        said.append(_said(policy, store, _dev(i, "aa", f"c{i}", "attack"), 10.5 + i))
    assert [s for s in said if s] == ["suspicious", "attack"]

    ended = [_said(policy, store, _dev(i, "aa", f"c{i}", "attack", phase="close"), 30.0 + i) for i in range(1, 7)]
    assert ended == [None] * 5 + ["ended"]  # only when the last one is over
    assert policy.summary() == (6, 1)

    # Much later the same network is attacked again: that is news.
    assert _said(policy, store, _dev(9, "aa", "c1", "attack"), 500.0) == "attack"
    # A different network is announced straight away.
    assert _said(policy, store, _dev(10, "bb", "c7", "attack"), 501.0) == "attack"


def test_devices_inside_an_announced_roaming_attack_are_not_announced():
    from dede.tray.model import NotifyPolicy

    store, policy = IncidentStore(), NotifyPolicy()
    store.set_connected(True)
    camp = {"kind": "campaign", "incident": 1, "first_ts": 1.0, "last_ts": 5.0, "phase": "escalate",
            "severity": "attack", "networks": [{"bssid": "aa"}, {"bssid": "bb"}, {"bssid": "cc"}]}
    assert _said(policy, store, camp, 5.0) == "attack"
    assert _said(policy, store, _dev(1, "bb", "c1", "suspicious"), 6.0) is None
    assert _said(policy, store, _dev(1, "bb", "c1", "attack"), 7.0) is None
    assert _said(policy, store, _dev(1, "bb", "c1", "attack", phase="close"), 8.0) is None  # the campaign is still on
    assert _said(policy, store, {**camp, "phase": "close"}, 700.0) == "ended"


def test_history_sent_at_connect_is_shown_without_notifications(tmp_path, flood_events):
    app = QApplication.instance() or QApplication([])
    sock = str(tmp_path / "events.sock")
    publisher = EventPublisher(sock)
    for event in flood_events:  # an attack that came and went before the tray started
        publisher.publish(event)
    tray = TrayApp(sock)
    shown = []
    tray.tray.showMessage = lambda title, body, *_: shown.append(title)
    try:
        assert _pump(app, lambda: (publisher.poll(), len(tray.store.entries) == 1)[1])
        assert _pump(app, lambda: (tray.refresh(), len(tray.window.attacks.cards) == 1)[1])
        assert not tray.window.attacks.cards[0]["open"] and shown == []

        later = [{**e, "incident": 7, "first_ts": e["first_ts"] + 900, "last_ts": e["last_ts"] + 900}
                 for e in flood_events]
        for event in later:  # a new one, live
            publisher.publish(event)
        assert _pump(app, lambda: len(shown) >= 3)
        assert ["Possible" in shown[0], "under deauth attack" in shown[1], "stopped" in shown[2]] == [True] * 3
    finally:
        tray.client.deleteLater()
        tray.tray.hide()
        publisher.close()
        app.processEvents()


def test_an_attack_still_going_at_connect_is_announced_once(tmp_path, flood_events):
    app = QApplication.instance() or QApplication([])
    sock = str(tmp_path / "events.sock")
    publisher = EventPublisher(sock)
    for event in flood_events[:3]:  # open, suspicious, attack; not closed
        publisher.publish(event)
    tray = TrayApp(sock)
    shown = []
    tray.tray.showMessage = lambda title, body, *_: shown.append(title)
    try:
        assert _pump(app, lambda: (publisher.poll(), len(shown) == 1)[1])
        assert "under deauth attack" in shown[0] and tray.store.state() == ATTACK
    finally:
        tray.client.deleteLater()
        tray.tray.hide()
        publisher.close()
        app.processEvents()
