"""Sensor tests that need no radio and no root."""

import socket
import struct

import pytest
from scapy.layers.dot11 import Dot11, Dot11Deauth, Dot11QoS

from dede import iface as ifc
from dede.channels import Scheduler
from dede.engine import Engine
from dede.sensor import Sensor, choose_frequencies
from dede.sources.live import MGMT_ONLY_FILTER, LiveSource
from scenarios import AP, STA, radiotap

DEAUTH = bytes(Dot11(type=0, subtype=12, addr1=STA, addr2=AP, addr3=AP) / Dot11Deauth(reason=7))
DATA = bytes(Dot11(type=2, subtype=8, addr1=AP, addr2=STA, addr3=AP) / Dot11QoS()) + b"payload"
ACK = bytes([0xD4, 0, 0, 0]) + bytes(6)


def run_bpf(program, pkt: bytes) -> int:
    """Minimal classic-BPF interpreter for the opcodes the sensor's filter uses."""
    a = x = pc = 0
    while True:
        code, jt, jf, k = program[pc]
        pc += 1
        if code == 0x30:  # ldb [k]
            if k >= len(pkt):
                return 0
            a = pkt[k]
        elif code == 0x50:  # ldb [x + k]
            if x + k >= len(pkt):
                return 0
            a = pkt[x + k]
        elif code == 0x64:
            a = (a << k) & 0xFFFFFFFF
        elif code == 0x4C:
            a |= x
        elif code == 0x54:
            a &= k
        elif code == 0x07:
            x = a
        elif code == 0x15:
            pc += jt if a == k else jf
        elif code == 0x06:
            return k
        else:
            raise AssertionError(f"unexpected opcode {code:#x}")


def test_kernel_filter_passes_only_management_frames():
    rt = radiotap()
    assert run_bpf(MGMT_ONLY_FILTER, rt + DEAUTH) > 0
    assert run_bpf(MGMT_ONLY_FILTER, rt + DATA) == 0
    assert run_bpf(MGMT_ONLY_FILTER, rt + ACK) == 0
    assert run_bpf(MGMT_ONLY_FILTER, rt) == 0  # truncated: no 802.11 header


def test_kernel_filter_handles_long_radiotap_headers():
    # 300-byte radiotap header: needs both length bytes
    rt = struct.pack("<BBHI", 0, 0, 300, 0) + bytes(292)
    assert run_bpf(MGMT_ONLY_FILTER, rt + DEAUTH) > 0
    assert run_bpf(MGMT_ONLY_FILTER, rt + DATA) == 0


def test_parse_iw_dev():
    out = """phy#1
\tInterface wlan1
\t\tifindex 5
\t\twdev 0x100000001
\t\taddr 00:c0:ca:00:00:01
\t\ttype monitor
\t\tchannel 6 (2437 MHz), width: 20 MHz (no HT), center1: 2437 MHz
phy#0
\tInterface wlan0
\t\tifindex 3
\t\ttype managed
"""
    assert ifc.parse_iw_dev(out) == [
        {"phy": "phy1", "iface": "wlan1", "type": "monitor"},
        {"phy": "phy0", "iface": "wlan0", "type": "managed"},
    ]
    assert ifc.parse_iw_dev("") == []


def test_parse_frequencies_keeps_listen_only_channels():
    info = """Wiphy phy1
\tBand 1:
\t\tFrequencies:
\t\t\t* 2412 MHz [1] (20.0 dBm)
\t\t\t* 2437.0 MHz [6] (20.0 dBm)
\t\t\t* 2484 MHz [14] (disabled)
\tBand 2:
\t\tFrequencies:
\t\t\t* 5180 MHz [36] (20.0 dBm)
\t\t\t* 5260 MHz [52] (20.0 dBm) (no IR, radar detection)
\tBand 4:
\t\tFrequencies:
\t\t\t* 5955 MHz [1] (disabled)
\t\t\t* 5975 MHz [5] (12.0 dBm) (no IR)
"""
    freqs = ifc.parse_frequencies(info)
    assert freqs == [2412, 2437, 5180, 5260, 5975]
    assert [ifc.band_of(f) for f in freqs] == ["2.4", "2.4", "5", "5", "6"]


def test_choose_frequencies():
    supported = [2412, 2437, 5180, 5975]
    assert choose_frequencies(supported, ["2.4", "5"], None) == [2412, 2437, 5180]
    assert choose_frequencies(supported, ["6"], None) == [5975]
    assert choose_frequencies(supported, ["2.4"], 5180) == [5180]
    with pytest.raises(ValueError):
        choose_frequencies(supported, ["2.4"], 5200)
    with pytest.raises(ValueError):
        choose_frequencies([2412], ["5"], None)


def test_scheduler_hops_holds_and_resumes():
    s = Scheduler([2412, 2437, 2462], dwell=0.25, hold=10)
    assert s.tick(0.0) == 2412
    assert s.tick(0.1) is None
    assert s.tick(0.25) == 2437
    s.pursue(0.3)
    assert s.holding(5.0)
    assert s.tick(5.0) is None
    assert s.tick(10.3) == 2462
    assert s.tick(10.6) == 2412  # wraps


def test_scheduler_remove_keeps_order_and_last_channel():
    s = Scheduler([1, 2, 3], dwell=1)
    assert s.tick(0) == 1
    assert s.tick(1) == 2
    s.remove(2)
    assert s.tick(2) == 3
    s.remove(1)
    s.remove(3)  # last one stays
    assert s.freqs == [3]
    assert s.tick(3) == 3


def test_live_source_reads_and_counts_malformed():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    src = LiveSource(b)
    assert list(src.read(0.01)) == []
    a.send(radiotap(rssi=-61, freq=5180) + DEAUTH)
    a.send(b"\x01not radiotap")
    recs = list(src.read(0.5))
    assert len(recs) == 1
    assert (recs[0].rssi, recs[0].channel, recs[0].data) == (-61, 36, DEAUTH)
    assert (src.packets, src.malformed) == (2, 1)
    a.close()
    src.close()


class FakeSource:
    packets = malformed = 0

    def __init__(self):
        self.pending = []

    def read(self, _timeout):
        batch, self.pending = self.pending, []
        yield from batch

    def close(self):
        self.closed = True


class FakePublisher:
    def __init__(self):
        self.events = []

    def poll(self):
        pass

    def publish(self, event):
        self.events.append(event)


def _sensor(freqs, set_frequency):
    source, publisher = FakeSource(), FakePublisher()
    sensor = Sensor(source, Engine(), Scheduler(freqs, dwell=0.25, hold=10), publisher, "wlan9",
                    set_frequency=set_frequency)
    return sensor, source, publisher


def test_sensor_holds_channel_during_attack_then_resumes_and_closes():
    from dede.frames import record_from_radiotap

    tuned = []
    sensor, source, publisher = _sensor([2412, 2437, 2462], lambda _i, f: tuned.append(f))
    sensor.step(0.0)
    sensor.step(0.3)
    assert tuned == [2412, 2437]

    burst = [bytes(Dot11(type=0, subtype=12, addr1=STA, addr2=AP, addr3=AP, SC=i << 4) / Dot11Deauth(reason=7))
             for i in range(12)]  # twelve messages, not one sent twelve times
    source.pending = [record_from_radiotap(0.4 + i * 0.01, radiotap(freq=2437) + f) for i, f in enumerate(burst)]
    sensor.step(0.5)  # still inside the dwell on 2437
    deauth = [e for e in publisher.events if e["kind"] == "deauth"]
    assert [e["severity"] for e in deauth] == ["info", "suspicious", "attack"]

    for t in (1.0, 3.0, 9.0):  # held on the attack channel
        sensor.step(t)
    assert tuned == [2412, 2437]

    sensor.step(11.0)  # hold over: hopping resumes
    assert tuned[-1] == 2462
    sensor.step(30.0)  # quiet long enough: incident closes without any new frame
    assert [e["phase"] for e in publisher.events if e["kind"] == "deauth"][-1] == "close"

    status = [e for e in publisher.events if e["kind"] == "status"]
    assert status and status[0]["iface"] == "wlan9"


def test_sensor_drops_channels_the_radio_refuses():
    def set_frequency(_iface, freq):
        if freq == 2437:
            raise ifc.IfaceError("busy")

    sensor, _, _ = _sensor([2412, 2437, 2462], set_frequency)
    for t in (0.0, 0.3, 0.6, 0.9):
        sensor.step(t)
    assert sensor.scheduler.freqs == [2412, 2462]
    assert sensor.freq in (2412, 2462)


def test_dwell_starts_after_a_slow_retune():
    clock = [0.0]

    def slow_tune(_iface, _freq):
        clock[0] += 0.2  # retuning takes most of a 0.25 s dwell

    source, publisher = FakeSource(), FakePublisher()
    sensor = Sensor(source, Engine(), Scheduler([1, 2, 3], dwell=0.25), publisher, "wlan9",
                    set_frequency=slow_tune, clock=lambda: clock[0])
    sensor.step(0.0)
    assert sensor.freq == 1 and clock[0] == 0.2
    sensor.step(0.3)  # only 0.1 s of listening so far: must not hop yet
    assert sensor.freq == 1
    clock[0] = 0.45
    sensor.step(0.45)
    assert sensor.freq == 2
    assert sensor.status(1.0)["tune_ms"] == 200


def test_only_one_process_can_claim_an_adapter(monkeypatch, tmp_path):
    import builtins

    real_open = builtins.open
    monkeypatch.setattr(builtins, "open", lambda path, *a, **k: real_open(
        tmp_path / "lock" if str(path).startswith("/run/lock/") else path, *a, **k))
    first = ifc.claim("wlan9")
    with pytest.raises(ifc.IfaceError, match="already in use"):
        ifc.claim("wlan9")
    first.close()
    ifc.claim("wlan9").close()  # free again once the holder is gone
