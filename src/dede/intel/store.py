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
import time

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
CREATE TABLE IF NOT EXISTS maps (
    id        INTEGER PRIMARY KEY,
    kind      TEXT NOT NULL,          -- 'street' or 'image'
    name      TEXT NOT NULL,
    path      TEXT,                   -- the picture, for an image map
    scale     REAL,                   -- metres per pixel, once a scale line is drawn
    line      TEXT,                   -- that line: {"ax", "ay", "bx", "by", "metres"}
    created_ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS placements (
    map_id    INTEGER NOT NULL REFERENCES maps (id),
    sensor    TEXT NOT NULL,
    a         REAL NOT NULL,          -- latitude, or pixel x on a picture
    b         REAL NOT NULL,          -- longitude, or pixel y
    PRIMARY KEY (map_id, sensor)
);
CREATE TABLE IF NOT EXISTS settings (
    key       TEXT PRIMARY KEY,
    value     TEXT NOT NULL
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
        columns = {row["name"] for row in self._db.execute("PRAGMA table_info(incidents)")}
        for column in ("normal", "archived"):  # databases from before these marks existed
            if column not in columns:
                with self._db:
                    self._db.execute(f"ALTER TABLE incidents ADD COLUMN {column} REAL")

    def close(self) -> None:
        self._db.close()

    # -- maps and where sensors are on them ----------------------------------

    def setting(self, key: str, default=None):
        row = self._db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def set_setting(self, key: str, value) -> None:
        with self._db:
            self._db.execute("INSERT INTO settings (key, value) VALUES (?,?) "
                             "ON CONFLICT (key) DO UPDATE SET value=excluded.value", (key, json.dumps(value)))

    def street_map(self) -> int:
        """The street map's id; there is always exactly one."""
        row = self._db.execute("SELECT id FROM maps WHERE kind='street' ORDER BY id LIMIT 1").fetchone()
        if row:
            return row["id"]
        with self._db:
            return self._db.execute("INSERT INTO maps (kind, name, created_ts) VALUES ('street', 'Street map', ?)",
                                    (time.time(),)).lastrowid

    def maps(self) -> list[dict]:
        """Every map, the street map first."""
        self.street_map()
        out = []
        for row in self._db.execute("SELECT * FROM maps ORDER BY kind != 'street', id"):
            out.append({"id": row["id"], "kind": row["kind"], "name": row["name"], "path": row["path"],
                        "scale": row["scale"], "line": json.loads(row["line"]) if row["line"] else None})
        return out

    def map(self, map_id: int) -> dict | None:
        return next((m for m in self.maps() if m["id"] == map_id), None)

    def add_image_map(self, name: str, path: str) -> int:
        with self._db:
            return self._db.execute("INSERT INTO maps (kind, name, path, created_ts) VALUES ('image', ?, ?, ?)",
                                    (name, path, time.time())).lastrowid

    def set_scale(self, map_id: int, line: dict, scale: float) -> None:
        with self._db:
            self._db.execute("UPDATE maps SET scale=?, line=? WHERE id=? AND kind='image'",
                             (scale, json.dumps(line), map_id))

    def remove_map(self, map_id: int) -> str | None:
        """Forget a picture map and the sensors placed on it. Returns the
        picture's path, for the caller to delete. The street map stays."""
        row = self._db.execute("SELECT kind, path FROM maps WHERE id=?", (map_id,)).fetchone()
        if not row or row["kind"] == "street":
            return None
        with self._db:
            self._db.execute("DELETE FROM placements WHERE map_id=?", (map_id,))
            self._db.execute("DELETE FROM maps WHERE id=?", (map_id,))
        if self.setting("active_map") == map_id:
            self.set_setting("active_map", self.street_map())
        return row["path"]

    def active_map(self) -> int:
        chosen = self.setting("active_map")
        if chosen is not None and self._db.execute("SELECT 1 FROM maps WHERE id=?", (chosen,)).fetchone():
            return chosen
        return self.street_map()

    def place(self, map_id: int, sensor: str, a: float, b: float) -> None:
        with self._db:
            self._db.execute("INSERT INTO placements (map_id, sensor, a, b) VALUES (?,?,?,?) "
                             "ON CONFLICT (map_id, sensor) DO UPDATE SET a=excluded.a, b=excluded.b",
                             (map_id, sensor, a, b))

    def unplace(self, map_id: int, sensor: str) -> None:
        with self._db:
            self._db.execute("DELETE FROM placements WHERE map_id=? AND sensor=?", (map_id, sensor))

    def placements(self, map_id: int) -> dict[str, tuple[float, float]]:
        return {row["sensor"]: (row["a"], row["b"])
                for row in self._db.execute("SELECT * FROM placements WHERE map_id=?", (map_id,))}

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

    def reassess(self, match_db: float = 8.0, forged_db: float = 15.0, flood: int = 50) -> list[tuple[dict, str]]:
        """Judge stored deauth incidents again by where their frames came from.

        For incidents recorded before the sensor told a network's own
        disconnects from forged ones. Uses what was stored: retransmissions
        are taken off the frame count, and the incident's signal strength is
        compared with the access point's (its own reading, or failing that
        the usual one from other incidents on the same network). Returns the
        incidents whose severity changed, with what they were before.
        """
        rows = self.incidents("deauth")
        usual: dict[tuple, list[float]] = {}
        for r in rows:
            if r.get("ap_rssi") is not None:
                usual.setdefault((r["_sensor"], r["bssid"]), []).append(r["ap_rssi"])
        changed = []
        for r in rows:
            if r.get("origin") or r["severity"] == "info" or not r.get("rssi"):
                continue
            known = sorted(usual.get((r["_sensor"], r["bssid"]), []))
            ap = r.get("ap_rssi") if r.get("ap_rssi") is not None else known[len(known) // 2] if known else None
            if ap is None:
                continue
            diff = round(r["rssi"]["avg"] - ap, 1)
            messages = max(1, r.get("frames", 0) - r.get("retries", 0))
            if abs(diff) <= match_db:
                origin, severity = "network", "suspicious" if messages >= flood else "info"
            elif abs(diff) <= forged_db:
                origin, severity = "unclear", "suspicious"
            else:
                continue  # forged: the verdict stands
            if _RANK[severity] >= _RANK[r["severity"]]:
                continue
            before = r["severity"]
            data = {k: v for k, v in r.items() if not k.startswith("_")}
            data.update(severity=severity, origin=origin, origin_delta=diff, messages=messages,
                        evidence=list(r.get("evidence") or []) + [
                            f"reassessed: signal {diff:+g} dB from the access point's usual"
                            + (", sent from where it is" if origin == "network" else ", too close to call forged")])
            with self._db:
                self._db.execute("UPDATE incidents SET severity=?, data=? WHERE id=?",
                                 (severity, json.dumps(data), r["_id"]))
                self._db.execute("DELETE FROM reports WHERE incident_id=?", (r["_id"],))
            changed.append((r, before))
        return changed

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
                  until: float | None = None, include_normal: bool = False) -> list[dict]:
        """Stored incidents, oldest first. Each is its latest event, plus
        ``_id``, ``_sensor``, ``_open``, ``_normal`` and the worst
        ``severity`` reached. Incidents marked as normal traffic are left out
        unless ``include_normal``."""
        sql, args = "SELECT * FROM incidents WHERE 1=1", []
        if not include_normal:
            sql += " AND normal IS NULL"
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
        event.update(_id=row["id"], _sensor=row["sensor"], _open=bool(row["open"]), severity=row["severity"],
                     _normal=row["normal"] is not None, _archived=row["archived"])
        return event

    def mark_normal(self, row_ids, normal: bool = True, ts: float | None = None) -> int:
        """Mark incidents as normal traffic (or not). They stay stored, and
        are left out of the dashboard, attacker profiles and reports.
        Returns how many changed."""
        ids = sorted({int(i) for i in row_ids})
        if not ids:
            return 0
        marks = ",".join("?" * len(ids))
        with self._db:
            if normal:
                cur = self._db.execute(f"UPDATE incidents SET normal=? WHERE normal IS NULL AND id IN ({marks})",
                                       [ts if ts is not None else time.time(), *ids])
            else:
                cur = self._db.execute(f"UPDATE incidents SET normal=NULL WHERE normal IS NOT NULL AND id IN ({marks})",
                                       ids)
        return cur.rowcount

    def archive(self, row_ids, archived: bool = True, ts: float | None = None) -> int:
        """Archive incidents (or bring them back). Archived incidents are
        still attacks: they stay in attacker profiles and reports, and only
        leave the dashboard's list. Incidents still in progress are not
        archived. Returns how many changed."""
        ids = sorted({int(i) for i in row_ids})
        if not ids:
            return 0
        marks = ",".join("?" * len(ids))
        with self._db:
            if archived:
                cur = self._db.execute(f"UPDATE incidents SET archived=? WHERE archived IS NULL AND open=0 "
                                       f"AND id IN ({marks})", [ts if ts is not None else time.time(), *ids])
            else:
                cur = self._db.execute(f"UPDATE incidents SET archived=NULL WHERE archived IS NOT NULL "
                                       f"AND id IN ({marks})", ids)
        return cur.rowcount

    def archive_before(self, before: float, ts: float | None = None) -> int:
        """Archive every finished incident whose last activity was before
        ``before``. Returns how many were archived."""
        with self._db:
            cur = self._db.execute("UPDATE incidents SET archived=? WHERE archived IS NULL AND open=0 AND last_ts<?",
                                   (ts if ts is not None else time.time(), before))
        return cur.rowcount

    def count_archived(self) -> int:
        return self._db.execute(
            "SELECT COUNT(*) FROM incidents WHERE archived IS NOT NULL AND normal IS NULL").fetchone()[0]

    def is_normal(self, row_id: int | None) -> bool:
        if row_id is None:
            return False
        row = self._db.execute("SELECT normal FROM incidents WHERE id=?", (row_id,)).fetchone()
        return bool(row) and row["normal"] is not None

    def count_normal(self) -> int:
        return self._db.execute("SELECT COUNT(*) FROM incidents WHERE normal IS NOT NULL").fetchone()[0]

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
