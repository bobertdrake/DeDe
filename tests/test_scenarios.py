"""End-to-end scenarios: synthetic capture -> pcap -> engine -> events."""

import json
import subprocess
import sys

from scenarios import AP, AP2, BROADCAST, STA, Scenario, peak_severity

T0 = 1_700_000_000.0


def test_quiet_network_produces_no_events(tmp_path):
    s = Scenario()
    s.beacons(AP, "home", T0, T0 + 30)
    s.beacons(AP2, "neighbour", T0, T0 + 30, rssi=-70)
    for i in range(10):
        s.probe_req(T0 + i * 3, STA)
    assert s.run(tmp_path / "quiet.pcap") == []


def test_single_client_leaving_is_info_only(tmp_path):
    s = Scenario()
    s.beacons(AP, "home", T0, T0 + 30)
    s.deauth(T0 + 5, dst=AP, src=STA, bssid=AP, reason=3, rssi=-58)
    events = s.run(tmp_path / "leave.pcap")

    assert [e["phase"] for e in events] == ["open", "close"]
    assert peak_severity(events) == "info"
    close = events[-1]
    assert close["frames"] == 1
    assert close["from_client"] == 1
    assert close["reasons"] == {"3": 1}
    assert close["ssid"] == "home"
    assert close["evidence"] == []


def test_two_frames_stay_info_three_become_suspicious(tmp_path):
    s = Scenario()
    s.deauth(T0, dst=STA, src=AP, bssid=AP)
    s.deauth(T0 + 1, dst=STA, src=AP, bssid=AP)
    assert peak_severity(s.run(tmp_path / "two.pcap")) == "info"

    s.deauth(T0 + 2, dst=STA, src=AP, bssid=AP)
    assert peak_severity(s.run(tmp_path / "three.pcap")) == "suspicious"


def test_aireplay_style_flood_is_attack_with_signal_mismatch(tmp_path):
    s = Scenario()
    s.beacons(AP, "home", T0, T0 + 20, rssi=-45)
    t = T0 + 10
    for i in range(64):  # aireplay-ng -0 1: 64 frames each direction, reason 7
        s.deauth(t, dst=STA, src=AP, bssid=AP, reason=7, rssi=-75, seq=i)
        s.deauth(t + 0.001, dst=AP, src=STA, bssid=AP, reason=7, rssi=-75, seq=i)
        t += 0.004
    events = s.run(tmp_path / "aireplay.pcap")

    assert len({e["incident"] for e in events}) == 1
    assert [e["phase"] for e in events] == ["open", "escalate", "escalate", "close"]
    assert [e["severity"] for e in events] == ["info", "suspicious", "attack", "attack"]
    close = events[-1]
    assert close["frames"] == 128
    assert close["from_ap"] == 64 and close["from_client"] == 64
    assert close["reasons"] == {"7": 128}
    assert close["channel"] == 6
    assert close["rssi"] == {"min": -75, "avg": -75.0, "max": -75}
    assert close["claimed_sender"] == AP
    assert close["claimed_sender_rssi"] == -45.0
    assert close["rssi_delta"] == -30.0
    assert any("vs. normal for claimed sender" in line for line in close["evidence"])


def test_attack_is_reported_before_the_flood_ends(tmp_path):
    s = Scenario()
    for i in range(200):
        s.deauth(T0 + i * 0.01, dst=STA, src=AP, bssid=AP)
    events = s.run(tmp_path / "early.pcap")
    first_attack = next(e for e in events if e["severity"] == "attack")
    assert first_attack["phase"] == "escalate"
    assert first_attack["frames"] == 10
    assert first_attack["ts"] - T0 < 0.2


def test_broadcast_flood_is_attack(tmp_path):
    s = Scenario()
    for i in range(20):
        s.deauth(T0 + i * 0.1, dst=BROADCAST, src=AP, bssid=AP, reason=1)
    events = s.run(tmp_path / "broadcast.pcap")

    assert peak_severity(events) == "attack"
    assert events[-1]["broadcast"] is True
    first_attack = next(e for e in events if e["severity"] == "attack")
    assert first_attack["frames"] == 3


def test_slow_drip_is_caught_by_long_window(tmp_path):
    s = Scenario()
    for i in range(24):  # one frame every 2.5 s never trips the 10 s rule
        s.deauth(T0 + i * 2.5, dst=STA, src=AP, bssid=AP)
    events = s.run(tmp_path / "drip.pcap")

    assert peak_severity(events) == "attack"
    assert any("slow flood" in line for line in events[-1]["evidence"])


def test_separate_victims_are_separate_incidents(tmp_path):
    other = "02:aa:aa:aa:aa:aa"
    s = Scenario()
    for i in range(12):
        s.deauth(T0 + i * 0.01, dst=STA, src=AP, bssid=AP)
    s.deauth(T0 + 1, dst=AP, src=other, bssid=AP, reason=3)
    events = s.run(tmp_path / "two_victims.pcap")

    closes = {e["client"]: e for e in events if e["phase"] == "close"}
    assert closes[STA]["severity"] == "attack"
    assert closes[other]["severity"] == "info"


def test_incident_closes_after_quiet_period_and_reopens(tmp_path):
    s = Scenario()
    s.beacons(AP, "home", T0, T0 + 60)
    s.deauth(T0 + 1, dst=AP, src=STA, bssid=AP, reason=3)
    s.deauth(T0 + 40, dst=AP, src=STA, bssid=AP, reason=3)
    events = s.run(tmp_path / "reopen.pcap")

    assert [e["phase"] for e in events] == ["open", "close", "open", "close"]
    assert events[0]["incident"] != events[2]["incident"]
    assert peak_severity(events) == "info"


def test_disassoc_frames_count_too(tmp_path):
    s = Scenario()
    for i in range(12):
        s.deauth(T0 + i * 0.01, dst=STA, src=AP, bssid=AP, reason=8, disassoc=True)
    close = s.run(tmp_path / "disassoc.pcap")[-1]
    assert close["severity"] == "attack"
    assert close["disassoc"] == 12 and close["deauth"] == 0


def test_replay_cli_prints_json_lines(tmp_path):
    s = Scenario()
    for i in range(12):
        s.deauth(T0 + i * 0.01, dst=STA, src=AP, bssid=AP)
    pcap = s.write(tmp_path / "cli.pcap")

    proc = subprocess.run(
        [sys.executable, "-m", "dede.replay", str(pcap), "--min-severity", "attack"],
        capture_output=True, text=True, env={"PYTHONPATH": "src"}, cwd=str(_repo_root()),
    )
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(line) for line in proc.stdout.splitlines()]
    assert lines and all(e["severity"] == "attack" for e in lines)
    assert "12 frames" in proc.stderr


def test_replay_cli_rejects_non_pcap(tmp_path):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"this is not a capture file at all")
    proc = subprocess.run(
        [sys.executable, "-m", "dede.replay", str(bad)],
        capture_output=True, text=True, env={"PYTHONPATH": "src"}, cwd=str(_repo_root()),
    )
    assert proc.returncode == 2
    assert "not a pcap" in proc.stderr


def _repo_root():
    from pathlib import Path

    return Path(__file__).resolve().parent.parent
