"""SQLite store of incidents.

The sensor publishes each incident as a series of events (open, escalate,
update, close), each carrying the incident's whole state so far. The store
keeps the latest state per incident, which is all that profiles and reports
need, and stays small however long a sensor runs.

Every record is tagged with the sensor that heard it. With one sensor that is
always the same value; with several, the same attack heard in different
places at the same moment is what locating a transmitter would be built on.
"""

from __future__ import annotations

import json
import os
import sqlite3

_RANK = {"info": 0, "suspicious": 1, "attack": 2}
KINDS = ("deauth", "pwnagotchi", "campaign")
LOCAL = "local"  # sensor name for events that do not carry one

_SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id        INTEGER PRIMARY KEY,
    sensor    TEXT NOT NULL,
    kind      TEXT NOT NULL,
    incident  INTEGER NOT NULL,
    first_ts  REAL NOT NULL,
    last_ts   REAL NOT NULL,
    severity  TEXT NOT NULL,
    open      INTEGER NOT NULL,
    data      TEXT NOT NULL,
    UNIQUE (sensor, kind, incident, first_ts)
);
CREATE INDEX IF NOT EXISTS incidents_time ON incidents (kind, first_ts);
CREATE TABLE IF NOT EXISTS sensors (
    name      TEXT PRIMARY KEY,
    first_ts  REAL NOT NULL,
    last_ts   REAL NOT NULL,
    x         REAL,
    y         REAL,
    status    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
    incident_id INTEGER PRIMARY KEY REFERENCES incidents (id),
    path        TEXT NOT NULL,
    written_ts  REAL NOT NULL
);
"""


def data_dir() -> str:
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "dede")


def default_path() -> str:
    return os.environ.get("DEDE_DB") or os.path.join(data_dir(), "dede.db")


class Store:
    def __init__(self, path: str | None = None) -> None:
        self.path = path or default_path()
        if self.path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self._db = sqlite3.connect(self.path, timeout=10)
        self._db.row_factory = sqlite3.Row
        if self.path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")  # a tray and a recorder may share the file
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    def record(self, event: dict) -> int | None:
        """Store an incident event. Returns the incident's row id, or None for
        events that are not incidents (status lines, unknown kinds)."""
        if event.get("kind") not in KINDS or "incident" not in event or "first_ts" not in event:
            return None
        sensor = str(event.get("sensor") or LOCAL)
        key = (sensor, event["kind"], int(event["incident"]), float(event["first_ts"]))
        last_ts = float(event.get("last_ts") or event.get("ts") or event["first_ts"])
        is_open = int(event.get("phase") != "close")
        severity = event.get("severity") if event.get("severity") in _RANK else "info"
        with self._db:
            row = self._db.execute(
                "SELECT id, severity, last_ts, open FROM incidents "
                "WHERE sensor=? AND kind=? AND incident=? AND first_ts=?",
                key).fetchone()
            if row is None:
                cur = self._db.execute(
                    "INSERT INTO incidents (sensor, kind, incident, first_ts, last_ts, severity, open, data) "
                    "VALUES (?,?,?,?,?,?,?,?)", (*key, last_ts, severity, is_open, json.dumps(event)))
                return cur.lastrowid
            # History can arrive again (a sensor resends its backlog to every
            # new connection). An older state must not replace a newer one.
            if last_ts < row["last_ts"] or (last_ts == row["last_ts"] and not row["open"] and is_open):
                return row["id"]
            if _RANK[row["severity"]] > _RANK[severity]:
                severity = row["severity"]  # an incident keeps the worst severity it reached
            self._db.execute("UPDATE incidents SET last_ts=?, severity=?, open=?, data=? WHERE id=?",
                             (last_ts, severity, is_open, json.dumps(event), row["id"]))
            return row["id"]

    def record_status(self, event: dict) -> None:
        """Remember a sensor: when it was last heard from, where it is, how it is doing."""
        name = str(event.get("sensor") or LOCAL)
        ts = float(event.get("ts") or 0.0)
        pos = event.get("position") or (None, None)
        with self._db:
            self._db.execute(
                "INSERT INTO sensors (name, first_ts, last_ts, x, y, status) VALUES (?,?,?,?,?,?) "
                "ON CONFLICT (name) DO UPDATE SET last_ts=excluded.last_ts, x=excluded.x, y=excluded.y, "
                "status=excluded.status", (name, ts, ts, pos[0], pos[1], json.dumps(event)))

    def sensors(self) -> dict[str, dict]:
        """Every sensor ever heard from, by name."""
        out = {}
        for row in self._db.execute("SELECT * FROM sensors ORDER BY name"):
            out[row["name"]] = {"name": row["name"], "first_ts": row["first_ts"], "last_ts": row["last_ts"],
                                "x": row["x"], "y": row["y"], "status": json.loads(row["status"])}
        return out

    def close_open(self, sensor: str | None = None) -> None:
        """Mark incidents as ended: the sensor that had them open has gone."""
        with self._db:
            if sensor is None:
                self._db.execute("UPDATE incidents SET open=0 WHERE open=1")
            else:
                self._db.execute("UPDATE incidents SET open=0 WHERE open=1 AND sensor=?", (sensor,))

    def incidents(self, kind: str | None = None, since: float | None = None,
                  until: float | None = None) -> list[dict]:
        """Stored incidents, oldest first. Each is its latest event, plus
        ``_id``, ``_sensor``, ``_open`` and the worst ``severity`` reached."""
        sql, args = "SELECT * FROM incidents WHERE 1=1", []
        if kind:
            sql, args = sql + " AND kind=?", args + [kind]
        if since is not None:
            sql, args = sql + " AND last_ts>=?", args + [since]
        if until is not None:
            sql, args = sql + " AND first_ts<=?", args + [until]
        return [self._load(row) for row in self._db.execute(sql + " ORDER BY first_ts, id", args)]

    def get(self, row_id: int) -> dict | None:
        row = self._db.execute("SELECT * FROM incidents WHERE id=?", (row_id,)).fetchone()
        return self._load(row) if row else None

    @staticmethod
    def _load(row: sqlite3.Row) -> dict:
        event = json.loads(row["data"])
        event.update(_id=row["id"], _sensor=row["sensor"], _open=bool(row["open"]), severity=row["severity"])
        return event

    def set_report(self, row_id: int, path: str, ts: float) -> None:
        with self._db:
            self._db.execute("INSERT INTO reports (incident_id, path, written_ts) VALUES (?,?,?) "
                             "ON CONFLICT (incident_id) DO UPDATE SET path=excluded.path, "
                             "written_ts=excluded.written_ts", (row_id, path, ts))

    def drop_report(self, row_id: int) -> None:
        with self._db:
            self._db.execute("DELETE FROM reports WHERE incident_id=?", (row_id,))

    def find(self, event: dict) -> int | None:
        """Row id of the stored incident an event belongs to."""
        row = self._db.execute(
            "SELECT id FROM incidents WHERE sensor=? AND kind=? AND incident=? AND first_ts=?",
            (str(event.get("sensor") or LOCAL), event.get("kind"), event.get("incident"),
             event.get("first_ts"))).fetchone()
        return row["id"] if row else None

    def report_path(self, row_id: int) -> str | None:
        row = self._db.execute("SELECT path FROM reports WHERE incident_id=?", (row_id,)).fetchone()
        return row["path"] if row else None

    def reports(self) -> list[tuple[int, str, float]]:
        """(incident row id, path, when written), newest first."""
        return [(r["incident_id"], r["path"], r["written_ts"]) for r in
                self._db.execute("SELECT * FROM reports ORDER BY written_ts DESC")]
