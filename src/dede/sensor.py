"""Live sensor: capture on a monitor-mode interface, detect, publish events.

Receive-only. Needs root (or CAP_NET_RAW + CAP_NET_ADMIN) to open the capture
socket and to put the interface into monitor mode.
"""

from __future__ import annotations

import argparse
import os
import signal
import socket
import sys
import threading
import time

from . import events as ev
from . import iface as ifc
from .capture import FLOOR, UNICAST_FLOOR, Capture
from .channels import Scheduler
from .detectors.flood import FloodConfig
from .engine import Engine
from .frames import freq_to_channel
from .publish import DEFAULT_PORT, EventPublisher, parse_endpoint, socket_path
from .sources.live import LiveSource

_STATUS_INTERVAL = 5.0
_READ_TIMEOUT = 0.05
_CHECK_INTERVAL = 300.0  # seconds between capture health checks
_CHECK_MAX = 3600.0


def choose_frequencies(supported: list[int], bands: list[str], lock: int | None) -> list[int]:
    if lock is not None:
        if lock not in supported:
            raise ValueError(f"{lock} MHz is not supported by this adapter")
        return [lock]
    freqs = [f for f in supported if ifc.band_of(f) in bands]
    if not freqs:
        raise ValueError(f"adapter supports no channels in band(s) {', '.join(bands)}")
    return freqs


class Sensor:
    """The capture/detect/publish loop, with the radio and clock injectable for tests."""

    def __init__(self, source, engine: Engine, scheduler: Scheduler, publisher, iface_name: str,
                 set_frequency=ifc.set_frequency, log=None, clock=None,
                 capture=None, open_source=None, notice=None, check_interval: float = _CHECK_INTERVAL,
                 name: str | None = None, position: tuple[float, float] | None = None) -> None:
        self.name = name  # tags every event, so several sensors can be told apart
        self.position = position  # (x, y) in metres on the site's own plan, if known
        self.source = source
        self.engine = engine
        self.scheduler = scheduler
        self.publisher = publisher
        self.iface = iface_name
        self.freq: int | None = None
        self._set_frequency = set_frequency
        self._log = log or (lambda msg: None)
        self._notice = notice or self._log  # shown even when not verbose
        self._clock = clock  # None in tests: retuning is treated as instant
        self._last_status = 0.0
        self._tunes = 0
        self._tune_time = 0.0
        self._listen: dict[int, float] = {}  # MHz -> seconds spent listening there
        self._heard: dict[int, int] = {}  # MHz -> frames received there
        self._last_now: float | None = None
        self._base_packets = 0  # counts from capture sockets since replaced
        self._base_malformed = 0
        self.capture = capture
        self._open_source = open_source
        self._check_interval = check_interval
        self._next_check: float | None = None
        self.recoveries = 0
        self.stop = False

    def step(self, now: float) -> None:
        if self.capture is not None:
            if self._next_check is None:
                self._next_check = now + self._check_interval
            elif now >= self._next_check and not self.scheduler.holding(now):
                self._check_capture()
                now = self._clock() if self._clock else now
                self._next_check = now + self._check_interval
                self._last_now = None  # the check's listening is not this channel's

        if self._last_now is not None and self.freq is not None:
            self._listen[self.freq] = self._listen.get(self.freq, 0.0) + max(0.0, now - self._last_now)
        target = self.scheduler.tick(now)
        if target is not None and target != self.freq:
            try:
                self._set_frequency(self.iface, target)
                self.freq = target
                if self._clock:  # start the dwell once the radio is actually there
                    done = self._clock()
                    self._tunes += 1
                    self._tune_time += done - now
                    now = done
                    self.scheduler.settled(now)
            except ifc.IfaceError as exc:
                self._log(f"cannot tune to {target} MHz, skipping it: {exc}")
                self.scheduler.remove(target)

        self._last_now = now
        before = self.source.packets
        for rec in self.source.read(_READ_TIMEOUT):
            if rec.channel is None and self.freq:
                rec.channel = freq_to_channel(self.freq)
            self._handle(self.engine.process(rec), rec.ts)
        if self.freq is not None:
            self._heard[self.freq] = self._heard.get(self.freq, 0) + self.source.packets - before
        self._handle(self.engine.tick(now), now)

        self.publisher.poll()
        if now - self._last_status >= _STATUS_INTERVAL:
            self._last_status = now
            self._emit(self.status(now))

    def _handle(self, batch: list[dict], now: float) -> None:
        for event in batch:
            self._emit(event)
            self._log(ev.encode(event))
            # Hold only for deauth activity: a pwnagotchi's beacons follow it
            # across channels, so staying put for those would gain nothing.
            if event["kind"] == "deauth" and event["phase"] != "close" and ev.at_least(event, "suspicious"):
                self.scheduler.pursue(now)  # stay here to see the rest of it

    def _check_capture(self) -> None:
        """Re-measure the radio; if it has gone deaf, set it up again.

        A failed re-setup raises: with no working capture there is no sensor.
        """
        self.freq = None  # measuring leaves the radio on another channel
        try:
            ok, rate = self.capture.healthy()
        except ifc.IfaceError as exc:
            self._notice(f"capture check failed: {exc}")
            return
        if ok:
            return
        self._notice(f"capture dropped to {rate:.1f} frames/s (was {self.capture.rate:.0f}); "
                     f"setting the adapter up again")
        self.source.close()
        self._base_packets += self.source.packets
        self._base_malformed += self.source.malformed
        rate = self.capture.establish()
        self.iface = self.capture.iface
        self.source = self._open_source(self.iface)
        self.recoveries += 1
        # Still poor after a fresh setup: don't spend the day re-trying.
        good = rate >= FLOOR and (self.capture.unicast or 0.0) >= UNICAST_FLOOR
        self._check_interval = _CHECK_INTERVAL if good else min(self._check_interval * 2, _CHECK_MAX)

    def channel_rates(self) -> dict[str, float]:
        """Management frames per second heard on each channel, while tuned to it."""
        rates = {}
        for freq in sorted(self._listen):
            secs = self._listen[freq]
            if secs >= 0.5:
                rates[str(freq_to_channel(freq) or freq)] = round(self._heard.get(freq, 0) / secs, 1)
        return rates

    def _emit(self, event: dict) -> None:
        if self.name:
            event["sensor"] = self.name
        self.publisher.publish(event)

    def status(self, now: float) -> dict:
        return {
            "ts": round(now, 3),
            "kind": "status",
            "position": list(self.position) if self.position else None,
            "iface": self.iface,
            "freq": self.freq,
            "holding": self.scheduler.holding(now),
            "channels": len(self.scheduler.freqs),
            "tune_ms": round(1000 * self._tune_time / self._tunes) if self._tunes else None,
            "packets": self._base_packets + self.source.packets,
            "malformed": self._base_malformed + self.source.malformed,
            "rates": self.channel_rates(),
            "setup": self.capture.strategy if self.capture else None,
            "setup_rate": round(self.capture.rate, 1) if self.capture and self.capture.rate is not None else None,
            "setup_unicast": round(self.capture.unicast, 1) if self.capture and self.capture.unicast is not None else None,
            "recoveries": self.recoveries,
            "devices": len(self.engine.devices),
            "deauth_frames": self.engine.deauth_frames,
            "pwnagotchi_beacons": self.engine.pwnagotchi_beacons,
            "unicast_frames": self.engine.unicast_frames,
        }

    def run(self) -> None:
        while not self.stop:
            self.step(time.time())
        for event in self.engine.flush():
            self._emit(event)


def _started(pid: int) -> str | None:
    """When a process started (from /proc), or None if it is gone. Telling a
    process from a later one that was given the same number needs both."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as fh:
            stat = fh.read()
    except OSError:
        return None
    fields = stat.rsplit(")", 1)[-1].split()
    if fields[0] in ("Z", "X"):  # exited, only waiting to be reaped
        return None
    return fields[19]


def watch(sensor, parent: int | None, stop_file: str | None, log=None, poll: float = 1.0) -> None:
    """Stop the sensor when the process that started it is gone, or when it
    asks by creating ``stop_file``. The launcher runs as the user and cannot
    signal a sensor running as root; this is how it says stop."""
    born = _started(parent) if parent else None
    while not sensor.stop:
        if parent and (born is None or _started(parent) != born):
            if log:
                log("dede-sensor: the program that started me has exited; stopping")
            sensor.stop = True
        elif stop_file and os.path.exists(stop_file):
            sensor.stop = True
        else:
            time.sleep(poll)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dede-sensor", description=__doc__)
    parser.add_argument("--iface", help="wireless interface (default: the only one present)")
    parser.add_argument("--band", action="append", choices=("2.4", "5", "6"),
                        help="band to scan; repeatable (default: 2.4 and 5)")
    parser.add_argument("--lock", type=int, metavar="MHZ", help="stay on one frequency instead of hopping")
    parser.add_argument("--dwell", type=float, default=0.25, help="seconds per channel (default: %(default)s)")
    parser.add_argument("--hold", type=float, default=10.0,
                        help="seconds to stay on a channel after suspicious activity (default: %(default)s)")
    parser.add_argument("--socket", default=socket_path(), help="event socket (default: %(default)s)")
    parser.add_argument("--name", default=socket.gethostname(),
                        help="this sensor's name, for telling several apart (default: %(default)s)")
    parser.add_argument("--position", metavar="X,Y",
                        help="where this sensor is, in metres on your own floor plan; "
                             "with three or more placed sensors an attacker can be located")
    parser.add_argument("--trust", action="append", default=[], metavar="NETWORK",
                        help="a network name or access point address whose own disconnects are never raised "
                             "(frames at its usual signal strength); forged frames against it still are. Repeatable")
    parser.add_argument("--listen", metavar="HOST:PORT",
                        help=f"also serve events over TCP for a collector on another machine "
                             f"(default port {DEFAULT_PORT}). Unauthenticated: trusted networks only")
    parser.add_argument("--parent", type=int, metavar="PID",
                        help="stop when process PID exits (the dede launcher passes its own)")
    parser.add_argument("--stop-file", metavar="PATH",
                        help="stop when this file appears (how the dede launcher asks it to stop)")
    parser.add_argument("--no-setup", action="store_true",
                        help="interface is already in monitor mode; skips the capture check too")
    parser.add_argument("-v", "--verbose", action="store_true", help="print events to stderr")
    args = parser.parse_args(argv)

    def log(msg: str) -> None:
        # Whoever was reading may have gone (a launcher that quit). Losing a
        # log line must not stop the adapter being handed back.
        try:
            print(msg, file=sys.stderr, flush=True)
        except (OSError, ValueError):
            pass

    released = False
    name = None
    capture = None
    try:
        position = None
        if args.position:
            try:
                x, y = (float(v) for v in args.position.split(","))
            except ValueError:
                raise ValueError("--position takes two numbers, for example 12.5,3") from None
            position = (x, y)
        interfaces = ifc.list_interfaces()
        if args.iface:
            match = [i for i in interfaces if i["iface"] == args.iface]
            if not match:
                raise ifc.IfaceError(f"no wireless interface named {args.iface}")
        elif len(interfaces) == 1:
            match = interfaces
        elif not interfaces:
            raise ifc.IfaceError("no wireless interface found; is the adapter plugged in?")
        else:
            names = ", ".join(i["iface"] for i in interfaces)
            raise ifc.IfaceError(f"several wireless interfaces ({names}); pick one with --iface")
        name, phy = match[0]["iface"], match[0]["phy"]

        freqs = choose_frequencies(ifc.supported_frequencies(phy), args.band or ["2.4", "5"], args.lock)
        claim = ifc.claim(name)  # noqa: F841 - held open for the life of the process
        if not args.no_setup:
            released = ifc.set_nm_managed(name, False)
            capture = Capture(name, phy, ifc.supported_frequencies(phy),
                              log=lambda msg: log(f"dede-sensor: {msg}"))
            log(f"dede-sensor: checking that {name} can hear (5 to 40 seconds)")
            capture.establish()
        mon = capture.iface if capture else name
        source = LiveSource.open(mon)
        publisher = EventPublisher(args.socket, mode=0o666,
                                   listen=parse_endpoint(args.listen) if args.listen else None)
    except (ifc.IfaceError, ValueError) as exc:
        log(f"dede-sensor: {exc}")
        _restore(name if released else None, log, capture)
        return 2
    except PermissionError:
        log("dede-sensor: permission denied; run as root (sudo)")
        _restore(name if released else None, log, capture)
        return 2
    except KeyboardInterrupt:  # Ctrl+C during the startup check
        log("dede-sensor: interrupted during startup")
        _restore(name if released else None, log, capture)
        return 130

    engine = Engine(FloodConfig(trusted=frozenset(t.strip().lower() for t in args.trust)))
    sensor = Sensor(source, engine, Scheduler(freqs, args.dwell, args.hold), publisher, mon,
                    log=log if args.verbose else None, clock=time.time,
                    capture=capture, open_source=LiveSource.open,
                    notice=lambda msg: log(f"dede-sensor: {msg}"),
                    name=args.name, position=position)

    def on_signal(_signum, _frame) -> None:
        sensor.stop = True

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    if args.parent or args.stop_file:
        threading.Thread(target=watch, args=(sensor, args.parent, args.stop_file, log),
                         daemon=True).start()
    served = args.socket + (f" and tcp {args.listen}" if args.listen else "")
    log(f"dede-sensor: '{args.name}' listening on {mon}, {len(freqs)} channel(s), events at {served}")
    code = 0
    try:
        sensor.run()
    except (OSError, ifc.IfaceError) as exc:
        # Adapter unplugged, or something else took the interface down.
        log(f"dede-sensor: lost {name}: {exc}")
        code = 1
    finally:
        publisher.close()
        sensor.source.close()
        _restore(name if released else None, log, capture)
    return code


def _restore(name: str | None, log, capture=None) -> None:
    """Hand the interface back to NetworkManager, which reconnects it."""
    if capture is not None:
        capture.teardown()
    if name and ifc.set_nm_managed(name, True):
        log(f"dede-sensor: returned {name} to NetworkManager")


if __name__ == "__main__":
    sys.exit(main())
