"""Feeds sensor events into the store and writes a report for each major
incident. Used by the tray app and by the headless ``dede-intel record``."""

from __future__ import annotations

import os
import time

from . import report
from .profile import build
from .site import load as load_site
from .site import sensor_positions
from .store import Store

_REWRITE_EVERY = 60.0  # seconds between rewrites of a report whose attack is still going


class Recorder:
    def __init__(self, store: Store, out_dir: str | None = None, clock=time.time) -> None:
        self.store = store
        self.out_dir = out_dir or report.reports_dir()
        self._clock = clock
        self._written: dict[int, float] = {}

    def handle(self, event: dict) -> str | None:
        """Record an event. Returns a report's path when one was (re)written.

        A roaming attack is reported as soon as it is judged an attack, and
        rewritten as it grows. An attack on a single network is reported when
        it ends, by which time it is known not to be part of a roaming one.
        """
        if event.get("kind") == "status":
            self.store.record_status(event)
            return None
        row_id = self.store.record(event)
        if row_id is None or event.get("severity") != "attack" or event["kind"] == "pwnagotchi":
            return None
        if self.store.is_normal(row_id):
            return None  # marked as normal traffic: no report
        closing = event.get("phase") == "close"
        if event["kind"] == "deauth" and not closing:
            return None
        now = self._clock()
        if not closing and now - self._written.get(row_id, 0.0) < _REWRITE_EVERY:
            return None
        intel = self.intel()
        case = intel.case_for(row_id)
        if case is None or (event["kind"] == "deauth" and case.campaign is not None):
            return None  # part of a roaming attack: covered by that attack's report
        self._written[row_id] = now
        return self._write(case, intel)

    def intel(self, include_normal: bool = False):
        """Everything recorded, grouped into attacks and attackers. Incidents
        marked as normal traffic are left out unless ``include_normal``."""
        site = load_site(self.store)
        intel = build(self.store.incidents(include_normal=include_normal),
                      sensor_positions(self.store.sensors(), site))
        intel.site = site
        return intel

    def write_report(self, row_id: int) -> str | None:
        """Write the report for the attack a stored incident belongs to."""
        intel = self.intel()
        case = intel.case_for(row_id)
        return self._write(case, intel) if case else None

    def _write(self, case, intel) -> str:
        path = os.path.join(self.out_dir, report.case_filename(case))
        report.write(path, report.render_case(case, intel))
        self.store.set_report(case.head["_id"], path, self._clock())
        if case.campaign is not None:
            # Reports written for single incidents before they turned out to be
            # part of this attack are now misleading duplicates.
            for d in case.deauths:
                old = self.store.report_path(d["_id"])
                if old:
                    self.store.drop_report(d["_id"])
                    try:
                        os.unlink(old)
                    except OSError:
                        pass
        return path

    def write_profiles(self) -> str:
        path = os.path.join(self.out_dir, "profiles.html")
        return report.write(path, report.render_profiles(self.intel()))
