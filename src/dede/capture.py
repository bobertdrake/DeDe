"""Getting a monitor-mode interface that actually delivers frames.

Monitor mode "succeeding" says little: on mt7921u with kernel 7.2 the same
commands left the adapter hearing 2 frames a second in one run and 170 in the
next (tools/monitor_probe.sh). So setup here is empirical. Each known way of
entering monitor mode is tried and judged by what actually arrives on busy
reference channels; the best one is kept, and the same measurement is repeated
while running to notice capture going deaf.

Two things are measured. The frame rate, and whether frames addressed to one
specific device arrive at all: a setup can deliver a healthy stream of beacons
while silently dropping everything unicast, and deauth attacks and association
requests are unicast.
"""

from __future__ import annotations

import select
import socket
import time

from . import iface as ifc

REFERENCE = (2412, 2437, 2462)  # channels 1, 6, 11: busy almost everywhere
FLOOR = 15.0  # frames/s below which capture is treated as suspect
COLLAPSE = 0.25  # fraction of the established rate that counts as "gone deaf"
UNICAST_FLOOR = 1.0  # unicast frames/s on a busy channel that show they get through


def sniff(iface: str, secs: float) -> tuple[int, int]:
    """Count (all frames, frames addressed to a single device) heard in ``secs``."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    try:
        sock.bind((iface, 0))
        sock.setblocking(False)
        frames = unicast = 0
        end = time.monotonic() + secs
        while (left := end - time.monotonic()) > 0:
            if not select.select([sock], [], [], left)[0]:
                break
            try:
                while True:
                    pkt = sock.recv(256)
                    frames += 1
                    if len(pkt) >= 4:
                        rt = pkt[2] | pkt[3] << 8  # radiotap header length
                        # byte 0 of the 802.11 header is the type; control frames
                        # (type 1) say nothing about what the filter lets through
                        if len(pkt) > rt + 4 and (pkt[rt] >> 2) & 3 != 1 and not pkt[rt + 4] & 1:
                            unicast += 1
            except BlockingIOError:
                pass
        return frames, unicast
    except OSError as exc:
        raise ifc.IfaceError(f"cannot listen on {iface}: {exc}") from exc
    finally:
        sock.close()


class Capture:
    def __init__(self, iface: str, phy: str, supported: list[int], log=None,
                 ops=ifc, sniff=sniff, measure_secs: float = 1.0, sleep=time.sleep) -> None:
        self.base = iface  # the adapter's own interface
        self.phy = phy
        self.iface = iface  # the interface to capture on; differs for "vif"
        self.mon = f"{iface}mon"[:15]
        self.refs = [f for f in REFERENCE if f in supported] or list(supported[:3])
        self.strategy: str | None = None
        self.rate: float | None = None
        self.unicast: float | None = None  # unicast frames/s when set up
        self._log = log or (lambda msg: None)
        self._ops = ops
        self._sniff = sniff
        self._sleep = sleep
        self._secs = measure_secs
        self._vif_up = False
        self.reloads = 0  # driver reloads needed to get unicast capture back
        # In the order to try them; the first that hears properly is kept.
        # "vif" leads because it is the only one that has heard anything on
        # mt7921u. Tried there and removed because they did not help: the
        # "otherbss" flag (stops capture), bouncing the interface, and letting
        # the adapter connect as a client first.
        self.strategies = {"vif": self._vif, "cycled": self._cycled,
                           "cycled-control": self._cycled_control}

    # -- ways of entering monitor mode --------------------------------------

    def _cycled(self, flags: tuple[str, ...] = ("otherbss",)) -> None:
        """The adapter's own interface, warmed up by two tuned up/down cycles."""
        self._drop_vif()
        self._ops.set_monitor(self.base, flags, tune=self.refs[0], cycles=2)
        self.iface = self.base

    def _cycled_control(self) -> None:
        """As "cycled", also asking for control frames (dropped again in the kernel)."""
        self._cycled(("control", "otherbss"))

    def _vif(self) -> None:
        """A second, monitor-only interface; the adapter's own one parked."""
        self._drop_vif()
        self._ops.add_monitor_vif(self.base, self.phy, self.mon)
        self._vif_up = True
        self.iface = self.mon

    def _reload_driver(self) -> None:
        self._drop_vif()
        try:
            name, phy = self._ops.reload_driver(self.base)
        except (ifc.IfaceError, OSError) as exc:
            self._log(f"could not reload the adapter's driver: {exc}")
            return
        self._log(f"no unicast frames with any setup; reloaded the adapter's driver ({name}, {phy})")
        self.base = self.iface = name
        self.phy = phy
        self.mon = f"{name}mon"[:15]
        self.reloads += 1
        self._sleep(1.0)
        self._ops.set_nm_managed(name, False)  # the new device starts out NetworkManager's
        self._sleep(1.0)

    def _drop_vif(self) -> None:
        try:
            self._ops.del_interface(self.mon)
        except ifc.IfaceError:
            pass  # usually: it was not there
        self._vif_up = False

    # -- measuring -----------------------------------------------------------

    def measure(self) -> tuple[float, float]:
        """(frames/s, unicast frames/s) heard on the reference channels."""
        frames = unicast = 0
        for freq in self.refs:
            self._ops.set_frequency(self.iface, freq)
            got, uni = self._sniff(self.iface, self._secs)
            frames += got
            unicast += uni
        secs = len(self.refs) * self._secs
        return frames / secs, unicast / secs

    def establish(self, rounds: int = 2) -> float:
        """Find a setup that hears properly and stay on it. Returns its frame rate.

        Setups are tried in order, for up to ``rounds`` passes, stopping at the
        first that delivers both a healthy rate and unicast frames. Stopping
        there matters: re-applying a setup does not reliably reproduce its
        result. If none qualifies, the best one seen is re-applied and whatever
        it then delivers is reported, with a warning.
        """
        results: list[tuple[bool, float, float, str]] = []
        last = None
        for attempt in range(rounds):
            if attempt == 1 and results and not any(r[0] for r in results):
                # Frames may arrive, but no unicast ones. Measured on mt7921u:
                # in that state no setup recovered (0 of 10), and after a
                # driver reload every setup did.
                self._reload_driver()
                results.clear()
            for name, apply in self.strategies.items():
                try:
                    apply()
                    rate, unicast = self.measure()
                except ifc.IfaceError as exc:
                    self._log(f"capture setup '{name}' failed: {exc}")
                    continue
                self._log(f"capture setup '{name}': {rate:.0f} frames/s, {unicast:.0f} of them unicast")
                last = name
                if rate >= FLOOR and unicast >= UNICAST_FLOOR:
                    self.strategy, self.rate, self.unicast = name, rate, unicast
                    return rate
                results.append((unicast >= UNICAST_FLOOR, rate, unicast, name))
        if not results:
            raise ifc.IfaceError(f"no monitor-mode setup worked on {self.base}")
        _, rate, unicast, best = max(results)
        if best != last:  # the best one is not the one currently applied
            self.strategies[best]()
            rate, unicast = self.measure()
            self._log(f"capture setup '{best}' re-applied: {rate:.0f} frames/s, {unicast:.0f} unicast")
        self.strategy, self.rate, self.unicast = best, rate, unicast
        if rate < FLOOR:
            self._log(f"WARNING: only {rate:.1f} frames/s on channels 1/6/11. Either this place is "
                      f"very quiet or the adapter is not capturing; detections cannot be trusted.")
        elif unicast < UNICAST_FLOOR:
            self._log("WARNING: only broadcast frames are arriving. Targeted deauths and "
                      "association requests will be missed with this adapter setup.")
        return rate

    def healthy(self) -> tuple[bool, float]:
        """Re-measure. False when capture has collapsed since it was set up."""
        rate, unicast = self.measure()
        ok = rate >= max(FLOOR, COLLAPSE * (self.rate or 0.0))
        if ok and unicast == 0:
            ok = False  # beacons arrive, but unicast is not (or no longer) getting through
        return ok, rate

    def teardown(self) -> None:
        """Leave the adapter as an ordinary managed interface."""
        self._drop_vif()
        try:
            self._ops.set_managed(self.base)
        except ifc.IfaceError:
            pass
