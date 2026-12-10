"""Run the detection engine over a pcap file and print events as JSON lines.

With --publish the events are also served on a Unix socket, which lets the
tray app be driven by a recorded capture instead of the live sensor.
"""

from __future__ import annotations

import argparse
import sys
import time
from collections import Counter

from . import events as ev
from .engine import Engine
from .publish import EventPublisher
from .sources.pcap import PcapError, read_pcap

_CLIENT_WAIT = 30.0
_MAX_REALTIME_GAP = 5.0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dede-replay", description=__doc__)
    parser.add_argument("pcap", help="monitor-mode capture (classic pcap, radiotap or raw 802.11)")
    parser.add_argument("--min-severity", choices=ev.SEVERITIES, default="info")
    parser.add_argument("--publish", metavar="SOCKET",
                        help="serve events on this Unix socket; waits for a client before starting")
    parser.add_argument("--realtime", action="store_true",
                        help="pace the replay by capture timestamps (long gaps are shortened)")
    parser.add_argument("-q", "--quiet", action="store_true", help="no summary on stderr")
    args = parser.parse_args(argv)

    publisher = None
    if args.publish:
        publisher = EventPublisher(args.publish)
        deadline = time.monotonic() + _CLIENT_WAIT
        while not publisher.client_count and time.monotonic() < deadline:
            publisher.poll()
            time.sleep(0.05)

    engine = Engine()
    counts: Counter = Counter()

    def emit(batch: list[dict]) -> None:
        for event in batch:
            if ev.at_least(event, args.min_severity):
                counts[event["severity"]] += 1
                print(ev.encode(event), flush=True)
                if publisher:
                    publisher.publish(event)

    try:
        prev_ts = None
        for rec in read_pcap(args.pcap):
            if args.realtime and prev_ts is not None:
                time.sleep(max(0.0, min(rec.ts - prev_ts, _MAX_REALTIME_GAP)))
            prev_ts = rec.ts
            emit(engine.process(rec))
        emit(engine.flush())
    except (PcapError, OSError) as exc:
        print(f"dede-replay: {exc}", file=sys.stderr)
        return 2
    finally:
        if publisher:
            time.sleep(0.2)  # let clients drain before the socket goes away
            publisher.close()

    if not args.quiet:
        by_sev = ", ".join(f"{counts[s]} {s}" for s in ev.SEVERITIES)
        print(
            f"{engine.frames_seen} frames, {engine.frames_parsed} parsed, "
            f"{len(engine.devices)} devices; events: {by_sev}",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
