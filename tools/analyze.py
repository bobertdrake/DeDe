#!/usr/bin/env python3
"""Summarise a recording: what attack-shaped traffic does it contain?

    PYTHONPATH=src python3 tools/analyze.py captures/NAME.pcap

Prints frame types, pwnagotchi advertisements, deauth bursts, and transmitters
that probe or associate with several networks: the raw material for detectors.
"""

import os
import sys
import time
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from dede.frames import PWNGRID_ADDR, parse_dot11, parse_pwngrid  # noqa: E402
from dede.sources.pcap import read_pcap  # noqa: E402

NAMES = {0: "assoc-req", 1: "assoc-resp", 2: "reassoc-req", 3: "reassoc-resp", 4: "probe-req",
         5: "probe-resp", 8: "beacon", 10: "disassoc", 11: "auth", 12: "deauth", 13: "action"}


def mac(b):
    return b.hex(":") if b else "-"


def clock(ts):
    return time.strftime("%H:%M:%S", time.localtime(ts)) + f".{int(ts % 1 * 1000):03d}"


def local(addr):  # locally administered: randomised or made up
    return bool(addr[0] & 2)


def main(path):
    recs = [(r, d) for r in read_pcap(path) if (d := parse_dot11(r.data)) is not None]
    if not recs:
        sys.exit("no frames")
    mgmt = [(r, d) for r, d in recs if d.type == 0]
    print(f"{len(recs)} frames, {clock(recs[0][0].ts)} to {clock(recs[-1][0].ts)}")
    print("types:", ", ".join(f"{NAMES.get(k, k)}={v}" for k, v in sorted(Counter(d.subtype for _, d in mgmt).items())))
    uni = sum(not d.addr1[0] & 1 for _, d in mgmt)
    print(f"unicast management frames: {uni} ({100 * uni / max(1, len(mgmt)):.0f}%)")

    ssid = {}
    for r, d in mgmt:
        if d.subtype in (5, 8):
            body = r.data[36:]
            if len(body) >= 2 and body[0] == 0 and d.addr3 not in ssid:
                ssid[d.addr3] = body[2:2 + body[1]].decode("utf-8", "replace") or "<hidden>"

    adverts = [(r, d) for r, d in mgmt if d.subtype == 8 and d.addr2 == PWNGRID_ADDR]
    print(f"\npwnagotchi advertisements: {len(adverts)}")
    for r, d in adverts[:3]:
        print("  ", clock(r.ts), "rssi", r.rssi, parse_pwngrid(r.data[36:]))

    print("\ndeauth / disassoc frames:")
    bursts = defaultdict(list)
    for r, d in mgmt:
        if d.subtype in (10, 12):
            bursts[(d.addr3, frozenset((d.addr1, d.addr2)))].append((r, d))
    if not bursts:
        print("   none")
    for (bssid, pair), frames in bursts.items():
        rs = [r.rssi for r, _ in frames if r.rssi is not None]
        seqs = [getattr(d, "seq", None) for _, d in frames]
        reasons = Counter(int.from_bytes(r.data[24:26], "little") for r, d in frames if len(r.data) >= 26 and not d.protected)
        print(f"   {clock(frames[0][0].ts)} +{frames[-1][0].ts - frames[0][0].ts:.2f}s  {len(frames)} frames  "
              f"bssid {mac(bssid)} ({ssid.get(bssid, '?')})  between {' <-> '.join(mac(a) for a in pair)}")
        print(f"      rssi {min(rs)}..{max(rs)}  reasons {dict(reasons)}  retries {sum(d.retry for _, d in frames)}  "
              f"seq {seqs[:12]}{'...' if len(seqs) > 12 else ''}")

    print("\ntransmitters sending auth / assoc requests:")
    senders = defaultdict(list)
    for r, d in mgmt:
        if d.subtype in (0, 2, 11) and d.addr2 != d.addr3:  # from a client, not the AP's reply
            senders[d.addr2].append((r, d))
    if not senders:
        print("   none")
    for tx, frames in sorted(senders.items(), key=lambda kv: -len({d.addr3 for _, d in kv[1]})):
        targets = {d.addr3 for _, d in frames}
        rs = [r.rssi for r, _ in frames if r.rssi is not None]
        print(f"   {mac(tx)}{' (random)' if local(tx) else ''}  {len(frames)} frames to {len(targets)} network(s)  "
              f"rssi {min(rs)}..{max(rs)}  {clock(frames[0][0].ts)}-{clock(frames[-1][0].ts)}  "
              f"types {dict(Counter(NAMES[d.subtype] for _, d in frames))}")
        for t in list(targets)[:6]:
            print(f"        -> {mac(t)} ({ssid.get(t, '?')})")

    print("\nstrongest transmitters (likely in the room):")
    tx = defaultdict(lambda: [0, [], Counter()])
    for r, d in mgmt:
        if d.addr2 and r.rssi is not None:
            t = tx[d.addr2]
            t[0] += 1
            t[1].append(r.rssi)
            t[2][NAMES.get(d.subtype, d.subtype)] += 1
    for a, (n, rs, st) in sorted(tx.items(), key=lambda kv: -max(kv[1][1]))[:10]:
        print(f"   {mac(a)}{' (random)' if local(a) else ''}  {ssid.get(a, '')}  n={n}  rssi max {max(rs)} avg {sum(rs) / len(rs):.0f}  {dict(st)}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else sys.exit(__doc__))
