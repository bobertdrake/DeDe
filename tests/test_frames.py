"""Parser tests, cross-checked against scapy as an independent implementation."""

import struct

from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Deauth, Dot11Elt, RadioTap

from dede.frames import (
    ST_BEACON,
    ST_DEAUTH,
    T_MGMT,
    freq_to_channel,
    mac_str,
    parse_beacon,
    parse_dot11,
    parse_radiotap,
    parse_rsn,
    reason_code,
    record_from_radiotap,
)
from scenarios import AP, STA, radiotap

DEAUTH = bytes(Dot11(type=0, subtype=12, addr1=STA, addr2=AP, addr3=AP, SC=(1234 << 4) | 2)
               / Dot11Deauth(reason=7))


def test_parse_radiotap_matches_scapy_built_header():
    # scapy takes Rate in Mbps and encodes it in the 500 kbps units radiotap uses
    pkt = bytes(RadioTap(present="Flags+Rate+Channel+dBm_AntSignal", Flags=0, Rate=6,
                         ChannelFrequency=5180, ChannelFlags=0x0140, dBm_AntSignal=-63))
    length, flags, rate, freq, rssi = parse_radiotap(pkt)
    assert (length, flags, rate, freq, rssi) == (len(pkt), 0, 6.0, 5180, -63)


def test_parse_radiotap_aligns_after_tsft():
    # TSFT (8 bytes, aligned to 8) + flags + rate + channel + signal
    present = 0b101111
    body = struct.pack("<QBBHHb", 123456789, 0, 2, 2412, 0x00A0, -40)
    hdr = struct.pack("<BBHI", 0, 0, 8 + len(body), present) + body
    assert parse_radiotap(hdr)[1:] == (0, 1.0, 2412, -40)


def test_parse_radiotap_skips_extended_bitmaps():
    present = (1 << 31) | (1 << 5)
    hdr = struct.pack("<BBHIIb", 0, 0, 13, present, 0, -71)
    assert parse_radiotap(hdr)[4] == -71


def test_record_strips_fcs_and_drops_bad_fcs():
    def rt(flags):
        body = struct.pack("<BBHHb", flags, 2, 2437, 0x00A0, -50)
        return struct.pack("<BBHI", 0, 0, 8 + len(body), 0b101110) + body

    rec = record_from_radiotap(1.0, rt(0x10) + DEAUTH + b"\xde\xad\xbe\xef")
    assert rec.data == DEAUTH
    assert (rec.channel, rec.rssi, rec.rate) == (6, -50, 1.0)
    assert record_from_radiotap(1.0, rt(0x50) + DEAUTH + b"\x00" * 4) is None
    assert record_from_radiotap(1.0, b"\x01garbage") is None


def test_parse_deauth_frame():
    frame = parse_dot11(DEAUTH)
    assert (frame.type, frame.subtype) == (T_MGMT, ST_DEAUTH)
    assert (mac_str(frame.addr1), mac_str(frame.addr2), mac_str(frame.addr3)) == (STA, AP, AP)
    assert (frame.seq, frame.frag) == (1234, 2)
    assert not frame.retry and not frame.protected
    assert reason_code(frame) == 7


def test_protected_deauth_has_no_readable_reason():
    raw = bytearray(DEAUTH)
    raw[1] |= 0x48  # protected + retry
    frame = parse_dot11(bytes(raw))
    assert frame.protected and frame.retry
    assert reason_code(frame) is None


def test_control_and_short_frames_are_ignored():
    ack = bytes([0xD4, 0x00, 0x00, 0x00]) + bytes(6)
    assert parse_dot11(ack) is None
    assert parse_dot11(ack + bytes(20)) is None  # control type even when long enough
    assert parse_dot11(DEAUTH[:20]) is None


def test_parse_beacon_ssid_channel_and_pmf():
    # RSN: v1, CCMP group, 1 pairwise CCMP, 1 AKM SAE(8), caps MFPC|MFPR
    rsn = (b"\x01\x00" + b"\x00\x0f\xac\x04" + b"\x01\x00" + b"\x00\x0f\xac\x04"
           + b"\x01\x00" + b"\x00\x0f\xac\x08" + b"\xc0\x00")
    pkt = bytes(Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=AP, addr3=AP)
                / Dot11Beacon() / Dot11Elt(ID=0, info=b"home") / Dot11Elt(ID=3, info=b"\x0b")
                / Dot11Elt(ID=48, info=rsn))
    frame = parse_dot11(pkt)
    assert frame.subtype == ST_BEACON
    info = parse_beacon(frame.body)
    assert (info.ssid, info.channel) == ("home", 11)
    assert info.rsn.mfp_capable and info.rsn.mfp_required
    assert info.rsn.akms == [0x000FAC08]


def test_parse_rsn_tolerates_truncation():
    rsn = parse_rsn(b"\x01\x00\x00\x0f\xac\x04")
    assert not rsn.mfp_capable and not rsn.mfp_required and rsn.akms == []


def test_freq_to_channel():
    assert [freq_to_channel(f) for f in (2412, 2437, 2472, 2484, 5180, 5825, 5955, 1000)] == [
        1, 6, 13, 14, 36, 165, 1, None]


def test_scenario_radiotap_helper_round_trips():
    assert parse_radiotap(radiotap(rssi=-80, freq=2462, rate_mbps=6))[1:] == (0, 6.0, 2462, -80)
