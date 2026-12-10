"""Fixtures shared between test files."""

import os

import pytest

os.environ.setdefault("DEDE_TILE_URL", "off")  # tests never fetch map tiles

from scenarios import AP, STA, Scenario

T0 = 1_700_000_000.0


@pytest.fixture
def flood_events(tmp_path):
    s = Scenario()
    s.beacons(AP, "home", T0, T0 + 20, rssi=-45)
    for i in range(64):
        s.deauth(T0 + 10 + i * 0.004, dst=STA, src=AP, bssid=AP, rssi=-75, seq=i)
    return s.run(tmp_path / "flood.pcap")  # open(info), escalate(suspicious), escalate(attack), close
