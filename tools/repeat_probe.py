#!/usr/bin/env python3
"""Does the same setup give the same result every time?

    sudo env PYTHONPATH=src python3 tools/repeat_probe.py [IFACE] [ROUNDS]

Stop the sensor first. Runs the sensor's own setup code, over and over, and
prints frames/s and unicast/s after each step. Two sequences alternate:

  A  the 20:11 sequence that heard unicast: cycled, cycled-control, then vif
  B  vif alone, from a clean managed interface

If A (or B) is good every round, that sequence is the fix. If the same
sequence is good in some rounds and bad in others, the driver is not
deterministic and no ordering of commands will make it so.
"""

import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from dede import iface as ifc  # noqa: E402
from dede.capture import Capture  # noqa: E402

IFACE = sys.argv[1] if len(sys.argv) > 1 else "wlan0"
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 5


def state(cap):
    out = subprocess.run(("iw", "dev"), capture_output=True, text=True).stdout
    types = [line.split()[1] for line in out.splitlines() if line.strip().startswith("type ")]
    up = []
    for name in (cap.base, cap.mon):
        try:
            with open(f"/sys/class/net/{name}/operstate") as fh:
                up.append(f"{name}={fh.read().strip()}")
        except OSError:
            pass
    return f"[{','.join(types)}; {' '.join(up)}]"


def step(cap, label, apply):
    try:
        apply()
        rate, unicast = cap.measure()
        mark = "  <== unicast" if unicast >= 1 else ""
        print(f"  {label:<16} {rate:6.0f} frames/s {unicast:6.1f} unicast/s  {state(cap)}{mark}", flush=True)
        return unicast >= 1
    except ifc.IfaceError as exc:
        print(f"  {label:<16} failed: {exc}", flush=True)
        return False


def main():
    if os.geteuid() != 0:
        sys.exit("run with sudo")
    try:
        claim = ifc.claim(IFACE)  # noqa: F841
    except ifc.IfaceError as exc:
        sys.exit(str(exc))
    phy = next(i["phy"] for i in ifc.list_interfaces() if i["iface"] == IFACE)
    cap = Capture(IFACE, phy, ifc.supported_frequencies(phy))
    ifc.set_nm_managed(IFACE, False)
    score = {"A": [], "B": []}
    try:
        for n in range(1, ROUNDS + 1):
            print(f"round {n}, sequence A (cycled, cycled-control, vif)")
            cap.teardown()
            step(cap, "cycled", cap._cycled)
            step(cap, "cycled-control", cap._cycled_control)
            score["A"].append(step(cap, "vif", cap._vif))
            print(f"round {n}, sequence B (vif alone)")
            cap.teardown()
            score["B"].append(step(cap, "vif", cap._vif))
    except KeyboardInterrupt:
        print("interrupted")
    finally:
        cap.teardown()
        ifc.set_nm_managed(IFACE, True)
    for name, results in score.items():
        print(f"sequence {name}: unicast heard in {sum(results)} of {len(results)} rounds  "
              f"{''.join('Y' if r else '.' for r in results)}")
    print(f"done; {IFACE} returned to NetworkManager")


if __name__ == "__main__":
    main()
