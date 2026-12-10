"""Capture setup and health checks, against a simulated adapter."""

import pytest

from dede import iface as ifc
from dede.capture import FLOOR, Capture
from dede.channels import Scheduler
from dede.engine import Engine
from dede.sensor import Sensor
from test_sensor import FakePublisher, FakeSource


class FakeRadio:
    """Stands in for the iface module: each setup hears (frames/s, unicast/s)."""

    def __init__(self, rates, broken=()):
        self.rates = {k: v if isinstance(v, tuple) else (v, v / 10) for k, v in rates.items()}
        self.broken = set(broken)
        self.current = None
        self.calls = []
        self.vif = False
        self.nm_managed = False
        self.after_reload = {}  # rates the setups take on once the driver is reloaded
        self.primed = False
        self.managed_type = False

    def set_monitor(self, iface, flags=("otherbss",), tune=None, cycles=1):
        self._apply("cycled-control" if "control" in flags else "cycled")

    def add_monitor_vif(self, iface, phy, mon, flags=()):
        self._apply("primed-vif" if self.primed else "vif")
        self.primed = False
        self.vif = True

    def _apply(self, name):
        if name == "primed-vif" and name not in self.rates:
            name = "vif"  # priming makes no difference to this simulated adapter
        self.calls.append(name)
        if name in self.broken or name not in self.rates:
            raise ifc.IfaceError(f"{name} not supported")
        self.current = name

    def set_nm_managed(self, iface, managed):
        self.nm_managed = managed
        if managed:
            self.primed = True
        return True

    def nm_connect(self, iface, wait=15):
        return self.nm_managed

    def reload_driver(self, iface):
        self.calls.append("reload")
        self.rates.update(self.after_reload)
        self.nm_managed = True  # a re-created device belongs to NetworkManager again
        return iface, "phy10"

    def del_interface(self, iface):
        if not self.vif:
            raise ifc.IfaceError("no such device")
        self.vif = False

    def set_managed(self, iface):
        self.managed_type = True

    def set_frequency(self, iface, freq):
        pass

    def sniff(self, iface, secs):
        rate, unicast = self.rates[self.current]
        return int(rate * secs), int(unicast * secs)


def _capture(radio, supported=(2412, 2437, 2462, 5180)):
    log = []
    return Capture("wlan9", "phy9", list(supported), log=log.append, ops=radio, sniff=radio.sniff,
                   sleep=lambda secs: None), log


def test_stops_at_the_first_setup_that_hears_properly():
    radio = FakeRadio({"vif": (170, 20), "cycled": (400, 170), "cycled-control": (500, 130)})
    cap, _ = _capture(radio)
    assert cap.establish() == 170
    assert (cap.strategy, cap.iface, cap.unicast) == ("vif", "wlan9mon", 20)
    assert radio.calls == ["vif"]  # good enough: nothing else is disturbed


def test_reloading_the_driver_brings_unicast_back():
    # Measured on the real adapter: broadcast-only with every setup, 10 times
    # out of 10; after reloading mt7921u, unicast with every setup.
    radio = FakeRadio({"vif": (170, 0), "cycled": 0, "cycled-control": 0})
    radio.after_reload = {"vif": (1000, 126)}
    cap, log = _capture(radio)
    assert cap.establish() == 1000
    assert radio.calls == ["vif", "cycled", "cycled-control", "reload", "vif"]
    assert (cap.strategy, cap.phy, cap.unicast, cap.reloads) == ("vif", "phy10", 126, 1)
    assert radio.nm_managed is False  # taken back from NetworkManager after the reload
    assert any("reloaded the adapter's driver" in line for line in log)
    assert not any("WARNING" in line for line in log)


def test_moves_on_past_setups_that_are_deaf_or_broadcast_only():
    # What the real adapter did at one point: plenty of frames but only
    # broadcast ones, hiding targeted deauths entirely.
    radio = FakeRadio({"vif": (300, 0), "cycled": (0, 0), "cycled-control": (150, 60)})
    cap, log = _capture(radio)
    assert cap.establish() == 150
    assert (cap.strategy, cap.iface) == ("cycled-control", "wlan9")
    assert radio.calls == ["vif", "cycled", "cycled-control"]
    assert not radio.vif  # the unused monitor interface was removed
    assert not any("WARNING" in line for line in log)


def test_falls_back_to_the_best_seen_and_warns_when_only_broadcast_arrives():
    radio = FakeRadio({"vif": (150, 0), "cycled": (0, 0), "cycled-control": (90, 0)})
    cap, log = _capture(radio)
    assert cap.establish() == 150
    assert cap.strategy == "vif"
    # a pass, a driver reload that changes nothing, a second pass, the best re-applied
    assert radio.calls[-1] == "vif" and radio.calls.count("reload") == 1 and len(radio.calls) == 8
    assert any("only broadcast" in line for line in log)


def test_survives_a_setup_the_driver_refuses_and_fails_when_none_work():
    radio = FakeRadio({"vif": 90, "cycled": 80, "cycled-control": 85}, broken=["vif"])
    cap, log = _capture(radio)
    assert cap.establish() == 80 and cap.strategy == "cycled"
    assert any("'vif' failed" in line for line in log)

    cap, _ = _capture(FakeRadio({}))
    with pytest.raises(ifc.IfaceError):
        cap.establish()


def test_warns_when_nothing_hears_enough():
    cap, log = _capture(FakeRadio({"cycled": 2, "cycled-control": 2, "vif": 3}))
    assert cap.establish() < FLOOR
    assert any("WARNING" in line for line in log)


def test_healthy_notices_a_collapse():
    radio = FakeRadio({"vif": 0, "cycled": 160})
    cap, _ = _capture(radio)
    cap.establish()
    assert cap.healthy() == (True, 160)
    radio.rates["cycled"] = (60, 6)  # quieter, but not deaf
    assert cap.healthy()[0]
    radio.rates["cycled"] = (150, 0)  # beacons still arrive, unicast has stopped
    assert cap.healthy() == (False, 150)
    radio.rates["cycled"] = (4, 1)
    assert cap.healthy() == (False, 4)


def test_reference_channels_fall_back_for_a_5ghz_only_adapter():
    cap, _ = _capture(FakeRadio({}), supported=(5180, 5200, 5220, 5240))
    assert cap.refs == [5180, 5200, 5220]


def test_teardown_restores_a_managed_interface():
    radio = FakeRadio({"cycled": 3, "cycled-control": 3, "vif": 150})
    cap, _ = _capture(radio)
    cap.establish()
    cap.teardown()
    assert not radio.vif and radio.managed_type


def test_sensor_recovers_a_deaf_radio_and_keeps_its_counts():
    radio = FakeRadio({"vif": 0, "cycled": 160, "cycled-control": 0})
    cap, _ = _capture(radio)
    cap.establish()
    first, opened, notices = FakeSource(), [], []

    def open_source(name):
        opened.append(name)
        return FakeSource()

    sensor = Sensor(first, Engine(), Scheduler([2412, 2437], dwell=0.25), FakePublisher(), cap.iface,
                    set_frequency=lambda _i, _f: None, capture=cap, open_source=open_source,
                    notice=notices.append, check_interval=60)
    sensor.step(0.0)
    first.packets = 40
    sensor.step(61.0)  # healthy: nothing changes
    assert sensor.source is first and sensor.recoveries == 0

    radio.rates.update(cycled=(2, 0), vif=(120, 12))  # the current setup goes deaf; the other one works
    sensor.step(122.0)
    assert sensor.recoveries == 1 and sensor.source is not first
    assert opened == ["wlan9mon"] and sensor.iface == "wlan9mon"
    assert any("setting the adapter up again" in n for n in notices)
    sensor.source.packets = 5
    status = sensor.status(123.0)
    assert status["packets"] == 45  # counts carry over the reopened socket
    assert (status["setup"], status["setup_rate"], status["recoveries"]) == ("vif", 120, 1)


def test_sensor_reports_per_channel_rates():
    source = FakeSource()

    sensor = Sensor(source, Engine(), Scheduler([2412, 2437], dwell=1.0), FakePublisher(), "wlan9",
                    set_frequency=lambda _i, _f: None)
    real_read = source.read

    def read(timeout, n=[0, 60, 2, 2, 0]):  # frames arriving at each step
        source.packets += n.pop(0) if n else 0
        return real_read(timeout)

    source.read = read
    for t in (0.0, 0.5, 1.0, 1.5, 2.0):  # 1 s on channel 1, then 1 s on channel 6
        sensor.step(t)
    assert sensor.channel_rates() == {"1": 60.0, "6": 4.0}
