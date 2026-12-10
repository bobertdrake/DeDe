#!/usr/bin/env python3
"""Find a monitor-mode setup that delivers unicast frames, not just broadcasts.

    sudo env PYTHONPATH=src python3 tools/unicast_probe.py [IFACE] [MHZ]

Stop the sensor first. Tries many ways of entering monitor mode and, for each,
counts frames and unicast frames heard in a few seconds. Receive-only. Returns
the adapter to NetworkManager at the end.
"""

import os
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from dede.capture import sniff  # noqa: E402

IFACE = sys.argv[1] if len(sys.argv) > 1 else "wlan0"
FREQ = sys.argv[2] if len(sys.argv) > 2 else "2437"
MON = f"{IFACE}mon"
SECS = 3.0


def sh(*cmd, check=False):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if check and proc.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {proc.stderr.strip()}")
    return proc.returncode == 0


def phy_of(iface):
    with open(f"/sys/class/net/{iface}/phy80211/name") as fh:
        return fh.read().strip()


def reset():
    """Back to a known start: no extra interface, adapter managed and down."""
    sh("iw", "dev", MON, "del")
    sh("ip", "link", "set", IFACE, "down")
    sh("iw", "dev", IFACE, "set", "type", "managed")


def promisc_socket(iface):
    """Hold the interface in promiscuous mode, as tcpdump does."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.bind((iface, 0))
    mreq = struct.pack("IHH8s", socket.if_nametoindex(iface), 1, 0, b"")  # PACKET_MR_PROMISC
    sock.setsockopt(263, 1, mreq)  # SOL_PACKET, PACKET_ADD_MEMBERSHIP
    return sock


def measure(label, iface, promisc=False):
    try:
        sh("iw", "dev", iface, "set", "freq", FREQ)
        hold = promisc_socket(iface) if promisc else None
        frames, unicast = sniff(iface, SECS)
        if hold:
            hold.close()
        mark = "  <== hears unicast" if unicast / SECS >= 1 else ""
        print(f"{label:<58} {frames / SECS:6.0f} frames/s {unicast / SECS:6.1f} unicast/s{mark}", flush=True)
    except Exception as exc:  # keep going: the point is to compare
        print(f"{label:<58} failed: {exc}", flush=True)


def own_iface(flags, pre_tune=False, cycles=1):
    """Monitor mode on the adapter's own interface."""
    reset()
    sh("iw", "dev", IFACE, "set", "type", "monitor", check=True)
    for _ in range(cycles):
        sh("ip", "link", "set", IFACE, "up")
        if pre_tune:
            sh("iw", "dev", IFACE, "set", "freq", FREQ)
            time.sleep(0.5)
        sh("ip", "link", "set", IFACE, "down")
    if flags and not sh("iw", "dev", IFACE, "set", "monitor", *flags):
        raise RuntimeError("flags refused")
    sh("ip", "link", "set", IFACE, "up", check=True)


def vif(add_flags=(), set_flags=(), base_up=False):
    """A separate monitor interface."""
    reset()
    extra = ("flags", *add_flags) if add_flags else ()
    sh("iw", "phy", phy_of(IFACE), "interface", "add", MON, "type", "monitor", *extra, check=True)
    if set_flags and not sh("iw", "dev", MON, "set", "monitor", *set_flags):
        raise RuntimeError("flags refused")
    sh("ip", "link", "set", MON, "up", check=True)
    sh("iw", "dev", MON, "set", "freq", FREQ)
    if base_up:
        sh("ip", "link", "set", IFACE, "up")


CASES = [
    ("1. own iface, no flags", lambda: own_iface(()), IFACE, False),
    ("2. own iface, otherbss (sensor's 'flags')", lambda: own_iface(("otherbss",)), IFACE, False),
    ("3. own iface, otherbss, tuned before re-cycle", lambda: own_iface(("otherbss",), pre_tune=True), IFACE, False),
    ("4. own iface, otherbss, tuned, two cycles", lambda: own_iface(("otherbss",), pre_tune=True, cycles=2), IFACE, False),
    ("5. own iface, control otherbss, tuned", lambda: own_iface(("control", "otherbss"), pre_tune=True), IFACE, False),
    ("6. own iface, fcsfail otherbss, tuned", lambda: own_iface(("fcsfail", "otherbss"), pre_tune=True), IFACE, False),
    ("7. own iface, otherbss, tuned + promiscuous", lambda: own_iface(("otherbss",), pre_tune=True), IFACE, True),
    ("8. own iface, no flags + promiscuous", lambda: own_iface(()), IFACE, True),
    ("9. separate iface, no flags", lambda: vif(), MON, False),
    ("10. separate iface, added with otherbss", lambda: vif(add_flags=("otherbss",)), MON, False),
    ("11. separate iface, otherbss set after adding", lambda: vif(set_flags=("otherbss",)), MON, False),
    ("12. separate iface, control otherbss", lambda: vif(add_flags=("control", "otherbss")), MON, False),
    ("13. separate iface, no flags + promiscuous", lambda: vif(), MON, True),
    ("14. separate iface, otherbss + promiscuous", lambda: vif(add_flags=("otherbss",)), MON, True),
    ("15. separate iface, otherbss, adapter's own iface up", lambda: vif(add_flags=("otherbss",), base_up=True), MON, False),
]


def main():
    if os.geteuid() != 0:
        sys.exit("run with sudo")
    if sh("pgrep", "-f", "dede.sensor"):
        sys.exit("stop the sensor first (Ctrl+C in its tab)")
    from dede import iface as ifc
    try:
        claim = ifc.claim(IFACE)  # noqa: F841 - held open until exit
    except ifc.IfaceError as exc:
        sys.exit(str(exc))
    print(f"adapter {IFACE} ({phy_of(IFACE)}), {FREQ} MHz, kernel {os.uname().release}; {SECS:.0f}s per case")
    sh("nmcli", "device", "set", IFACE, "managed", "no")
    try:
        for label, setup, iface, promisc in CASES:
            try:
                setup()
            except Exception as exc:
                print(f"{label:<58} setup failed: {exc}", flush=True)
                continue
            measure(label, iface, promisc)
            if label.startswith(("2.", "9.", "10.")):  # is the result stable over time?
                time.sleep(2)
                measure("    same, 5 s later", iface, promisc)
    finally:
        reset()
        sh("nmcli", "device", "set", IFACE, "managed", "yes")
        print(f"done; {IFACE} returned to NetworkManager")


if __name__ == "__main__":
    main()
