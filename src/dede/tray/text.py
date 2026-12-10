"""Human-readable text for notifications and the detail pane. No Qt here."""

from __future__ import annotations

from datetime import datetime

# IEEE 802.11 reason codes that show up in practice.
REASONS = {
    1: "unspecified",
    2: "previous authentication no longer valid",
    3: "station is leaving",
    4: "inactivity",
    5: "AP is overloaded",
    6: "class 2 frame from unauthenticated station",
    7: "class 3 frame from unassociated station",
    8: "station is leaving the network",
    15: "4-way handshake timeout",
}

STATE_LABELS = {
    "down": "Sensor not running",
    "watching": "Watching — no attack",
    "suspicious": "Suspicious activity nearby",
    "attack": "Deauth attack in progress",
}


# The tray's mascot: a pwnagotchi-style face, but it is the one on patrol.
STATE_FACES = {
    "down": "(⌐x_x)",  # off duty
    "watching": "(⌐■‿■)",  # on patrol
    "suspicious": "(⌐ಠ_ಠ)",
    "attack": "🚨(⌐■益■)🚨",
}
_CAUGHT = "(⌐■_■)☞ (◕‿‿◕)"  # pointing at a pwnagotchi
REPORT_FACE = "(⌐■_■)✎"
NO_REPORT = ("No report for this one: reports are written for attacks, and this incident "
             "was not judged to be one.")
_ALL_CLEAR = "(⌐■‿■)ゞ"  # salute


def face(event: dict, trigger: str) -> str:
    """The officer's expression for a notification."""
    if trigger == "ended":
        return _ALL_CLEAR
    if event["kind"] == "pwnagotchi":
        # Point at the suspect's own face: units broadcast their current expression.
        theirs = (event.get("face") or "").strip()
        return f"(⌐■_■)☞ {theirs}" if theirs and len(theirs) <= 16 else _CAUGHT
    if event["kind"] == "campaign":
        return "🚨" + _CAUGHT
    return STATE_FACES["attack" if trigger == "attack" else "suspicious"]


def network_name(event: dict) -> str:
    return event["ssid"] or event["bssid"]


def victim(event: dict) -> str:
    return "all devices (broadcast)" if event["broadcast"] else event["client"]


def clock(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def reason_text(code: str) -> str:
    if code == "protected":
        return "encrypted (protected frame)"
    name = REASONS.get(int(code))
    return f"{code} ({name})" if name else code


def duration_text(seconds: int | float | None) -> str:
    if seconds is None:
        return "unknown"
    seconds = int(seconds)
    hours, rest = divmod(seconds, 3600)
    return f"{hours}h {rest // 60}m" if hours else f"{rest // 60}m {rest % 60}s"


def _enabled(flag: bool | None) -> str:
    return "unknown" if flag is None else ("ON" if flag else "off")


def _pwnagotchi_notification(event: dict) -> tuple[str, str]:
    lines = ["An attack device is announcing itself nearby."]
    if event["rssi"]:
        lines.append(f"Signal {event['rssi']['last']} dBm, channel {', '.join(map(str, event['channels'])) or '?'}")
    if event["pwnd_run"] is not None:
        lines.append(f"Handshakes captured: {event['pwnd_run']} this session, {event['pwnd_tot']} total")
    lines.append(f"Deauth attacks: {_enabled(event['deauth_enabled'])}")
    return f"Pwnagotchi in range: {event['name'] or 'unnamed'}", "\n".join(lines)


def _net(net: dict) -> str:
    return net["ssid"] or net["bssid"]


def names(nets: list[dict], limit: int = 4) -> str:
    out = ", ".join(_net(n) for n in nets[:limit])
    return out + (f" and {len(nets) - limit} more" if len(nets) > limit else "")


def _campaign_notification(event: dict, trigger: str) -> tuple[str, str]:
    nets = event["networks"]
    if trigger == "ended":
        return ("Roaming attacker has gone quiet",
                f"{len(nets)} networks were attacked over {duration_text(event['duration'])}: {names(nets)}")
    lines = [f"Under attack: {names(nets)}"]
    where = f", heard at {event['rssi']['avg']:g} dBm" if event["rssi"] else ""
    lines.append(f"Attacker: one unidentified device{where}, "
                 f"channel {', '.join(map(str, event['channels'])) or '?'}")
    lines.append("Typical of a pwnagotchi collecting handshakes")
    return f"One attacker is hitting {len(nets)} networks", "\n".join(lines)


def attacker_line(event: dict) -> str:
    """What is known about who sent a deauth incident's frames: never the
    network or device named in them, which are the victims."""
    rssi = event.get("rssi")
    line = "Attacker: unidentified"
    if rssi:
        line += f", heard at {rssi['avg']:g} dBm"
    delta = event.get("rssi_delta")
    if delta is not None and abs(delta) >= 8:
        line += f" ({abs(delta):g} dB {'stronger' if delta > 0 else 'weaker'} than the device it imitates)"
    return line


def notification(event: dict, trigger: str) -> tuple[str, str]:
    """Title and body for a desktop notification.

    The network and device in a deauth incident are the ones being attacked.
    The wording keeps them on the receiving end and the attacker separate.
    """
    if event["kind"] == "pwnagotchi":
        return _pwnagotchi_notification(event)
    if event["kind"] == "campaign":
        return _campaign_notification(event, trigger)
    net = network_name(event)
    target = "every device on it" if event["broadcast"] else f"device {event['client']}"
    if trigger == "ended":
        return (f"Attack on {net} has stopped",
                f"{event['frames']} forged frames over {event['duration']:g}s were aimed at {target}")
    title = f"{net} is under deauth attack" if trigger == "attack" else f"Possible deauth attack on {net}"
    lines = [f"Being knocked offline: {target}",
             f"{event['frames']} forged frames so far, channel {event['channel']}",
             attacker_line(event)]
    return title, "\n".join(lines)
