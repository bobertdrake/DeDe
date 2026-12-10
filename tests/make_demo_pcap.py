"""Write a synthetic capture for demoing the tray app: python3 tests/make_demo_pcap.py demo.pcap

Timeline: normal beacons, one device leaving (harmless), then an
aireplay-style flood against one device, then a broadcast flood.
"""

import sys
import time
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parent.parent / "src")]

from scenarios import AP, AP2, BROADCAST, STA, Scenario  # noqa: E402


def build(t0: float) -> Scenario:
    s = Scenario()
    s.beacons(AP, "home", t0, t0 + 30, rssi=-45)
    s.beacons(AP2, "CoffeeShop", t0, t0 + 30, rssi=-70)
    s.deauth(t0 + 3, dst=AP, src="02:aa:aa:aa:aa:aa", bssid=AP, reason=3, rssi=-52)
    for burst in range(3):
        t = t0 + 8 + burst * 2
        for i in range(64):
            s.deauth(t, dst=STA, src=AP, bssid=AP, rssi=-75, seq=i)
            s.deauth(t + 0.001, dst=AP, src=STA, bssid=AP, rssi=-75, seq=i)
            t += 0.004
    for i in range(20):
        s.deauth(t0 + 20 + i * 0.1, dst=BROADCAST, src=AP2, bssid=AP2, reason=1, rssi=-48)
    return s


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "demo.pcap")
    build(time.time()).write(out)
    print(f"wrote {out}")
