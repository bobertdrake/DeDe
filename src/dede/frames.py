"""Radiotap and 802.11 header parsing.

Hand-rolled with ``struct`` because this is the hot path of the live sensor.
Only the fields the detectors need are decoded.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

T_MGMT, T_CTRL, T_DATA = 0, 1, 2

ST_ASSOC_REQ = 0
ST_REASSOC_REQ = 2
ST_PROBE_REQ = 4
ST_PROBE_RESP = 5
ST_BEACON = 8
ST_DISASSOC = 10
ST_AUTH = 11
ST_DEAUTH = 12
ST_ACTION = 13

RT_FLAG_FCS_AT_END = 0x10
RT_FLAG_BAD_FCS = 0x40

# (size, alignment) of radiotap fields for present-bits 0..5, in order:
# TSFT, Flags, Rate, Channel, FHSS, dBm antenna signal.
_RT_FIELDS = ((8, 8), (1, 1), (1, 1), (4, 2), (2, 1), (1, 1))


def mac_str(mac: bytes) -> str:
    return ":".join(f"{b:02x}" for b in mac)


def is_group(mac: bytes) -> bool:
    """True for broadcast and multicast destination addresses."""
    return bool(mac[0] & 1)


def freq_to_channel(freq: int) -> int | None:
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5000 <= freq <= 5895:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:
        return (freq - 5950) // 5
    return None


@dataclass(slots=True)
class FrameRecord:
    """One received frame, normalized across sources (live, pcap, remote)."""

    ts: float
    channel: int | None
    rssi: int | None
    rate: float | None  # Mbps, None for HT/VHT/HE frames
    data: bytes  # 802.11 frame without radiotap header or FCS


@dataclass(slots=True)
class Dot11:
    type: int
    subtype: int
    retry: bool
    protected: bool
    addr1: bytes  # receiver
    addr2: bytes  # transmitter (claimed)
    addr3: bytes
    seq: int
    frag: int
    body: bytes


@dataclass(slots=True)
class Rsn:
    mfp_capable: bool = False
    mfp_required: bool = False
    akms: list[int] = field(default_factory=list)


@dataclass(slots=True)
class BeaconInfo:
    ssid: str | None = None
    channel: int | None = None
    rsn: Rsn | None = None


def parse_radiotap(buf: bytes) -> tuple[int, int, float | None, int | None, int | None]:
    """Return (header_len, flags, rate_mbps, freq_mhz, rssi_dbm)."""
    if len(buf) < 8 or buf[0] != 0:
        raise ValueError("not a radiotap header")
    length, present = struct.unpack_from("<HI", buf, 2)
    if length < 8 or length > len(buf):
        raise ValueError("bad radiotap length")
    off = 8
    word = present
    while word & 0x80000000:  # extended presence bitmaps
        if off + 4 > length:
            raise ValueError("truncated radiotap bitmap")
        (word,) = struct.unpack_from("<I", buf, off)
        off += 4
    flags = 0
    rate = freq = rssi = None
    for bit, (size, align) in enumerate(_RT_FIELDS):
        if not present & (1 << bit):
            continue
        off = (off + align - 1) & ~(align - 1)
        if off + size > length:
            break
        if bit == 1:
            flags = buf[off]
        elif bit == 2:
            rate = buf[off] * 0.5
        elif bit == 3:
            (freq,) = struct.unpack_from("<H", buf, off)
        elif bit == 5:
            (rssi,) = struct.unpack_from("<b", buf, off)
        off += size
    return length, flags, rate, freq, rssi


def record_from_radiotap(ts: float, pkt: bytes) -> FrameRecord | None:
    """Build a FrameRecord from a radiotap-prefixed packet.

    Returns None for malformed packets and frames that failed their checksum.
    """
    try:
        hdr_len, flags, rate, freq, rssi = parse_radiotap(pkt)
    except (ValueError, struct.error):
        return None
    if flags & RT_FLAG_BAD_FCS:
        return None
    end = len(pkt) - 4 if flags & RT_FLAG_FCS_AT_END else len(pkt)
    if end <= hdr_len:
        return None
    channel = freq_to_channel(freq) if freq else None
    return FrameRecord(ts, channel, rssi, rate, pkt[hdr_len:end])


def parse_dot11(data: bytes) -> Dot11 | None:
    """Parse a management or data frame header. Control frames return None."""
    if len(data) < 24:
        return None
    fc0, fc1 = data[0], data[1]
    if fc0 & 0x03:  # protocol version must be 0
        return None
    ftype = (fc0 >> 2) & 0x03
    if ftype not in (T_MGMT, T_DATA):
        return None
    (seq_ctrl,) = struct.unpack_from("<H", data, 22)
    body_off = 24
    if ftype == T_MGMT and fc1 & 0x80:  # +HTC: 4-byte HT Control field
        body_off = 28
    return Dot11(
        type=ftype,
        subtype=fc0 >> 4,
        retry=bool(fc1 & 0x08),
        protected=bool(fc1 & 0x40),
        addr1=data[4:10],
        addr2=data[10:16],
        addr3=data[16:22],
        seq=seq_ctrl >> 4,
        frag=seq_ctrl & 0x0F,
        body=data[body_off:],
    )


def reason_code(frame: Dot11) -> int | None:
    """Reason code of a deauth/disassoc frame; None if encrypted or truncated."""
    if frame.protected or len(frame.body) < 2:
        return None
    return struct.unpack_from("<H", frame.body, 0)[0]


def parse_rsn(ie: bytes) -> Rsn:
    """Parse an RSN element body. Trailing fields are optional per the standard."""
    rsn = Rsn()
    off = 2 + 4  # version, group cipher
    if len(ie) < off + 2:
        return rsn
    (n,) = struct.unpack_from("<H", ie, off)
    off += 2 + 4 * n  # pairwise ciphers
    if len(ie) < off + 2:
        return rsn
    (n,) = struct.unpack_from("<H", ie, off)
    off += 2
    for i in range(n):
        if len(ie) < off + 4:
            return rsn
        rsn.akms.append(int.from_bytes(ie[off : off + 4], "big"))
        off += 4
    if len(ie) < off + 2:
        return rsn
    (caps,) = struct.unpack_from("<H", ie, off)
    rsn.mfp_required = bool(caps & 0x0040)
    rsn.mfp_capable = bool(caps & 0x0080)
    return rsn


def parse_beacon(body: bytes) -> BeaconInfo:
    """Parse a beacon or probe-response body (fixed fields + elements)."""
    info = BeaconInfo()
    off = 12  # timestamp(8) + interval(2) + capabilities(2)
    n = len(body)
    while off + 2 <= n:
        eid, elen = body[off], body[off + 1]
        off += 2
        if off + elen > n:
            break
        val = body[off : off + elen]
        if eid == 0:
            info.ssid = val.decode("utf-8", "replace")
        elif eid == 3 and elen == 1:
            info.channel = val[0]
        elif eid == 48:
            info.rsn = parse_rsn(val)
        off += elen
    return info


# pwngrid advertisement elements (pwngrid wifi/defines.go)
PWNGRID_ADDR = bytes.fromhex("deadbeefdead")
_IE_PWN_PAYLOAD = 222
_IE_PWN_COMPRESSED = 223
_IE_PWN_IDENTITY = 224
_PWN_MAX_PAYLOAD = 64 * 1024


def parse_pwngrid(body: bytes) -> dict | None:
    """Decode a pwnagotchi/pwngrid advertisement from a beacon body.

    The JSON payload is split across elements of ID 222 and gzip-compressed
    when element 223 is present. Returns None if it does not decode.
    """
    import json
    import zlib

    chunks = []
    compressed = False
    identity = None
    off = 12
    n = len(body)
    while off + 2 <= n:
        eid, elen = body[off], body[off + 1]
        off += 2
        if off + elen > n:
            break
        if eid == _IE_PWN_PAYLOAD:
            chunks.append(body[off : off + elen])
        elif eid == _IE_PWN_COMPRESSED:
            compressed = True
        elif eid == _IE_PWN_IDENTITY:
            identity = body[off : off + elen].decode("ascii", "replace")
        off += elen
    if not chunks:
        return None
    payload = b"".join(chunks)
    try:
        if compressed:  # bounded, so a hostile beacon cannot balloon memory
            payload = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(payload, _PWN_MAX_PAYLOAD)
        data = json.loads(payload)
    except (ValueError, zlib.error):
        return None
    if not isinstance(data, dict):
        return None
    if identity and not data.get("identity"):
        data["identity"] = identity
    return data
