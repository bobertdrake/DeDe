"""Record sensor events, and show profiles and reports from what was recorded.

    dede-intel record            follow the sensor and record (no window needed)
    dede-intel import FILE       record events from a JSON-lines file ("-" for stdin)
    dede-intel incidents         list recorded attacks
    dede-intel profiles          print attacker profiles and write profiles.html
    dede-intel report [ID|all]   write the report for an attack (default: the latest)
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time

from ..publish import socket_path
from . import report
from .profile import profile
from .recorder import Recorder
from .store import Store, default_path


def _record(rec: Recorder, sock_path: str, once: bool) -> int:
    while True:
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.connect(sock_path)
        except OSError as exc:
            if once:
                print(f"dede-intel: cannot reach the sensor at {sock_path}: {exc}", file=sys.stderr)
                return 2
            time.sleep(2)
            continue
        print(f"dede-intel: recording from {sock_path} into {rec.store.path}", file=sys.stderr)
        buf = b""
        try:
            while True:
                chunk = sock.recv(1 << 16)
                if not chunk:
                    break
                buf += chunk
                *lines, buf = buf.split(b"\n")
                for line in lines:
                    _feed(rec, line)
        except KeyboardInterrupt:
            return 0
        finally:
            sock.close()
        rec.store.close_open()  # the sensor went away: nothing is ongoing
        if once:
            return 0
        time.sleep(2)


def _feed(rec: Recorder, line: bytes | str) -> None:
    line = line.strip()
    if not line or line[:1] not in (b"{", "{"):
        return
    try:
        event = json.loads(line)
    except ValueError:
        return
    path = rec.handle(event)
    if path:
        print(f"dede-intel: report written: {path}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dede-intel", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", default=default_path(), help="incident database (default: %(default)s)")
    parser.add_argument("--out", default=report.reports_dir(), help="where reports go (default: %(default)s)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("record")
    p.add_argument("--socket", default=socket_path())
    p.add_argument("--once", action="store_true", help="stop when the sensor does, instead of waiting for it")
    sub.add_parser("import").add_argument("file")
    sub.add_parser("incidents")
    sub.add_parser("profiles")
    sub.add_parser("reassess")
    sub.add_parser("report").add_argument("which", nargs="?", default="latest")
    args = parser.parse_args(argv)

    store = Store(args.db)
    rec = Recorder(store, args.out)
    if args.cmd == "record":
        return _record(rec, args.socket, args.once)
    if args.cmd == "import":
        with (sys.stdin if args.file == "-" else open(args.file, encoding="utf-8", errors="replace")) as fh:
            for line in fh:
                _feed(rec, line)
        store.close_open()
        return 0

    intel = rec.intel()
    if args.cmd == "incidents":
        for case in intel.cases:
            actor = intel.actors.get(case.actor)
            nets = ", ".join(str(n["ssid"] or n["bssid"]) for n in case.networks())
            print(f"{case.head['_id']:>5}  {report.when(case.first_ts)}  {case.head['severity']:<10} "
                  f"{case.frames:>6} frames  {nets}  [{case.confidence}: {actor.label if actor else '?'}]")
        return 0
    if args.cmd == "reassess":
        changed = store.reassess()
        for row, before in changed:
            print(f"{report.when(row['first_ts'])}  {row.get('ssid') or row['bssid']}: {before} -> "
                  f"{store.get(row['_id'])['severity']}")
        print(f"{len(changed)} incident(s) were a network's own disconnects, not attacks")
        return 0
    if args.cmd == "profiles":
        for actor in intel.actors.values():
            p = profile(actor)
            print(f"{p['label']}: {p['attacks']} attack(s), {p['sightings']} sighting(s), "
                  f"{report.when(p['first_ts'])} to {report.when(p['last_ts'])}, "
                  f"attack strength {p['attack_rssi']} dBm, vs access points {p['vs_ap_median']} dB, "
                  f"{len(p['targets'])} network(s) attacked")
        print(rec.write_profiles())
        return 0
    cases = intel.cases if args.which == "all" else intel.cases[-1:] if args.which == "latest" else \
        [c for c in intel.cases if str(c.head["_id"]) == args.which]
    if not cases:
        print("dede-intel: no such attack recorded", file=sys.stderr)
        return 1
    for case in cases:
        print(rec.write_report(case.head["_id"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
