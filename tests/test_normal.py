"""Marking incidents as normal traffic: off the dashboard, still in the database."""

import sqlite3

import pytest

pytest.importorskip("PyQt6.QtWidgets")
from PyQt6.QtWidgets import QApplication  # noqa: E402

from dede.intel.recorder import Recorder  # noqa: E402
from dede.intel.store import Store  # noqa: E402
from dede.tray.app import TrayApp  # noqa: E402
from scenarios import AP, STA, Scenario  # noqa: E402

T0 = 1_700_000_000.0


def test_store_keeps_marked_incidents_and_leaves_them_out_by_default(flood_events):
    store = Store(":memory:")
    for event in flood_events:
        store.record(event)
    (row,) = store.incidents()
    assert store.mark_normal([row["_id"]]) == 1 and store.mark_normal([row["_id"]]) == 0
    assert store.incidents() == [] and store.count_normal() == 1
    (kept,) = store.incidents(include_normal=True)
    assert kept["_normal"] and kept["frames"] == row["frames"]
    # Later updates of the same incident keep the mark.
    store.record({**flood_events[-1], "last_ts": flood_events[-1]["last_ts"] + 5})
    assert store.incidents() == [] and store.is_normal(row["_id"])
    assert store.mark_normal([row["_id"]], normal=False) == 1 and len(store.incidents()) == 1


def test_older_databases_gain_the_column(tmp_path):
    path = str(tmp_path / "old.db")
    db = sqlite3.connect(path)
    db.executescript("""CREATE TABLE incidents (id INTEGER PRIMARY KEY, sensor TEXT NOT NULL, kind TEXT NOT NULL,
        incident INTEGER NOT NULL, first_ts REAL NOT NULL, last_ts REAL NOT NULL, severity TEXT NOT NULL,
        open INTEGER NOT NULL, data TEXT NOT NULL, UNIQUE (sensor, kind, incident, first_ts));
        INSERT INTO incidents VALUES (1, 'local', 'deauth', 1, 1.0, 2.0, 'attack', 0,
        '{"kind": "deauth", "incident": 1, "first_ts": 1.0, "bssid": "aa", "client": "bb", "frames": 9}');""")
    db.commit()
    db.close()
    store = Store(path)
    assert [r["_normal"] for r in store.incidents()] == [False]


def test_marked_attack_leaves_profiles_and_gets_no_report(tmp_path, flood_events):
    rec = Recorder(Store(":memory:"), str(tmp_path / "reports"))
    for event in flood_events[:3]:
        rec.handle(event)
    row = rec.store.find(flood_events[0])
    rec.store.mark_normal([row])
    assert rec.handle(flood_events[3]) is None  # the close would normally write the report
    assert rec.intel().cases == [] and rec.store.reports() == []
    assert len(rec.intel(include_normal=True).cases) == 1


def _tray(tmp_path):
    app = QApplication.instance() or QApplication([])
    rec = Recorder(Store(str(tmp_path / "d.db")), str(tmp_path / "reports"))
    tray = TrayApp(str(tmp_path / "none.sock"), rec, open_path=lambda _p: None)
    shown = []
    tray.tray.showMessage = lambda title, *_: shown.append(title)
    tray.on_connection(True)
    return app, tray, rec, shown


def _minor(tmp_path, client, start):
    s = Scenario()
    for i in range(4):
        s.deauth(start + i * 0.1, dst=client, src=AP, bssid=AP, seq=i)
    return s.run(tmp_path / f"m{client[-2:]}.pcap")


def test_tray_hides_marked_items_and_can_show_and_restore_them(tmp_path, flood_events):
    _app, tray, rec, _shown = _tray(tmp_path)
    try:
        for event in flood_events + _minor(tmp_path, "02:11:22:33:44:66", T0 + 100):
            tray.on_event(event)
        tray.refresh()
        attacks = tray.window.attacks
        assert len(attacks.cards) == 2

        attacks.setCurrentRow(0)
        attacks.item(0).setSelected(True)
        attacks.item(1).setSelected(True)
        assert tray.window.normal_button.text() == "Mark as normal" and tray.window.normal_button.isEnabled()
        assert tray.toggle_normal() == 2
        assert attacks.cards == [] and "kept in the database" in tray.window.note.text()
        assert tray.window.show_hidden.text() == "Show hidden (2)"
        assert len(rec.store.incidents(include_normal=True)) == 2  # nothing deleted

        tray.window.show_hidden.setChecked(True)
        assert [c["hidden"] for c in attacks.cards] == ["NORMAL", "NORMAL"]
        attacks.setCurrentRow(1)
        assert "Marked as normal traffic" in tray.window.attack_detail.toPlainText()
        assert tray.window.normal_button.text() == "Restore to dashboard"
        tray.toggle_normal()
        tray.window.show_hidden.setChecked(False)
        assert len(attacks.cards) == 1 and not attacks.cards[0]["hidden"]
    finally:
        tray.tray.hide()


def test_marking_a_live_attack_calms_the_icon_and_silences_its_updates(tmp_path, flood_events):
    _app, tray, rec, shown = _tray(tmp_path)
    try:
        for event in flood_events[:3]:  # still going
            tray.on_event(event)
        assert tray.store.state() == "attack"
        tray.refresh()
        tray.window.attacks.setCurrentRow(0)
        tray.toggle_normal()
        assert tray.store.state() == "watching"
        before = len(shown)
        tray.on_event(flood_events[3])  # its "ended" would normally pop up
        assert len(shown) == before and tray.store.state() == "watching"
        assert rec.store.reports() == []
    finally:
        tray.tray.hide()


def test_archived_attacks_leave_the_list_but_stay_attacks(tmp_path, flood_events):
    _app, tray, rec, _shown = _tray(tmp_path)
    try:
        for event in flood_events + _minor(tmp_path, "02:11:22:33:44:66", T0 + 100):
            tray.on_event(event)
        tray.refresh()
        attacks = tray.window.attacks
        attack_row = next(i for i, k in enumerate(attacks.keys) if k[0] == "attack")
        attacks.setCurrentRow(attack_row)
        assert tray._archive_selected.isEnabled()
        assert tray.archive_selected() >= 1
        assert [k[0] for k in attacks.keys] == ["minor"] and tray.window.show_hidden.text() == "Show hidden (1)"

        # Still an attack: stored, in the attacker profiles, and counted on record.
        assert len(rec.intel().cases) == 1 and rec.store.count_archived() == 1
        assert "1 attack(s) on record" in tray.window.sub.text()

        tray.window.show_hidden.setChecked(True)
        row = next(i for i, k in enumerate(attacks.keys) if k[0] == "attack")
        assert attacks.cards[row]["hidden"] == "ARCHIVED"
        attacks.setCurrentRow(row)
        assert "Archived on" in tray.window.attack_detail.toPlainText()
        assert tray.window.normal_button.text() == "Restore to dashboard" and not tray._archive_selected.isEnabled()
        tray.toggle_normal()
        tray.window.show_hidden.setChecked(False)
        assert sorted(k[0] for k in attacks.keys) == ["attack", "minor"] and rec.store.count_archived() == 0
    finally:
        tray.tray.hide()


def test_archive_everything_older_than_a_day(tmp_path, flood_events):
    _app, tray, rec, _shown = _tray(tmp_path)
    try:
        for event in flood_events + _minor(tmp_path, "02:11:22:33:44:66", T0 + 100):
            tray.on_event(event)
        tray.refresh()
        assert tray.archive_older(1, now=T0 + 3600) == 0  # an hour later: nothing that old
        assert "Nothing older than a day" in tray.window.note.text()
        assert tray.archive_older(1, now=T0 + 3 * 86400) == 2
        assert tray.window.attacks.cards == [] and len(rec.store.incidents()) == 2
    finally:
        tray.tray.hide()


def test_an_attack_in_progress_is_not_archived(tmp_path, flood_events):
    _app, tray, rec, _shown = _tray(tmp_path)
    try:
        for event in flood_events[:3]:  # still going
            tray.on_event(event)
        tray.refresh()
        tray.window.attacks.setCurrentRow(0)
        assert tray.archive_selected() == 0
        assert "still in progress were left" in tray.window.note.text()
        assert len(tray.window.attacks.cards) == 1 and tray.store.state() == "attack"
        assert rec.store.archive_before(T0 + 10 * 86400) == 0
    finally:
        tray.tray.hide()


def test_archive_marks_survive_and_old_databases_gain_the_column(tmp_path):
    import sqlite3

    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE incidents (id INTEGER PRIMARY KEY, sensor TEXT NOT NULL, kind TEXT NOT NULL, "
               "incident INTEGER NOT NULL, first_ts REAL NOT NULL, last_ts REAL NOT NULL, severity TEXT NOT NULL, "
               "open INTEGER NOT NULL, data TEXT NOT NULL, UNIQUE (sensor, kind, incident, first_ts))")
    db.execute("INSERT INTO incidents VALUES (1, 'local', 'deauth', 1, 10.0, 12.0, 'attack', 0, '{}')")
    db.commit()
    db.close()
    store = Store(str(path))
    assert store.incidents()[0]["_archived"] is None
    assert store.archive([1], ts=99.0) == 1 and store.archive([1]) == 0  # already archived
    store.close()
    assert Store(str(path)).incidents()[0]["_archived"] == 99.0
