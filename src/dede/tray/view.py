"""What the window shows, as text and Qt rich text. No Qt imports here.

One rule runs through all of it: the networks and devices named in deauth
frames are the ones being attacked. They are always called targets, and the
attacker is always described separately, from what is actually known about it.
"""

from __future__ import annotations

import html
import time

from ..intel.profile import Case, Intel, profile
from . import text

BG, PANEL, RAISED, LINE = "#0e131f", "#151c2c", "#1c2538", "#28324a"
FG, MUTE, ACCENT = "#e7ecf6", "#8d99b3", "#6ea0ff"
ATTACK, WARN, OK, IDLE = "#ff6259", "#ffb650", "#3fd08f", "#7a869f"
SEVERITY = {"attack": ATTACK, "suspicious": WARN, "info": IDLE, "ok": OK}
_BARS = "▁▂▃▄▅▆▇█"


def esc(value) -> str:
    return html.escape("" if value is None else str(value))


def clock(ts: float | None) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts)) if ts else "?"


def day(ts: float | None) -> str:
    if not ts:
        return "?"
    today = time.strftime("%Y-%m-%d")
    stamp = time.strftime("%Y-%m-%d", time.localtime(ts))
    return "today" if stamp == today else stamp


def _dbm(value) -> str:
    return "?" if value is None else f"{value:.0f} dBm"


# -- cards -------------------------------------------------------------------

def attack_card(case: Case, intel: Intel) -> dict:
    nets = case.networks()
    actor = intel.actors.get(case.actor)
    first = nets[0]["ssid"] or nets[0]["bssid"]
    title = f"Attack on {first}" + (f" and {len(nets) - 1} more" if len(nets) > 1 else "")
    devices = len({d["client"] for d in case.deauths if d["severity"] != "info" and not d.get("broadcast")}) \
        or sum(n["clients"] for n in nets)
    who = f"{actor.label} ({case.confidence})" if actor and actor.named else "unidentified"
    heard = f" · {len(case.views())} sensors" if len(case.views()) > 1 else ""
    return {"title": title, "severity": case.head["severity"], "open": bool(case.head.get("_open")),
            "when": f"{day(case.first_ts)} {clock(case.first_ts)}",
            "sub": f"{devices} device(s) knocked off · {case.frames} forged frames{heard}",
            "who": f"Attacker: {who}"}


def sighting_card(event: dict) -> dict:
    return {"title": f"Pwnagotchi in range: {event.get('name') or 'unnamed'}", "severity": "suspicious",
            "open": bool(event.get("_open")), "when": f"{day(event['first_ts'])} {clock(event['first_ts'])}",
            "sub": f"{event.get('beacons', 0)} advertisements heard"
                   + (f" · {event['rssi']['last']} dBm" if event.get("rssi") else ""),
            "who": "An attack device announcing itself"}


def normal_banner(head: dict) -> str:
    return (f"<p style='background:{RAISED};color:{MUTE};padding:8px;margin:0 0 12px 0'>Marked as normal traffic. "
            "Kept in the database, and left out of the dashboard, attacker profiles and reports. Use "
            "<b>Restore to dashboard</b> to undo.</p>")


def archived_banner(head: dict) -> str:
    when = head.get("_archived")
    on = f" on {day(when)}" if when else ""
    return (f"<p style='background:{RAISED};color:{MUTE};padding:8px;margin:0 0 12px 0'>Archived{on}. Still counted "
            "in attacker profiles and reports; only left off this list. Use <b>Restore to dashboard</b> to undo.</p>")


def _minor_title(event: dict) -> tuple[str, str]:
    """Title and who-line for an incident that is not an attack."""
    net = event.get("ssid") or event["bssid"]
    if event.get("origin") == "network":
        return f"Unusual disconnects on {net}", "Sent by the network's own equipment"
    if event.get("origin") == "unclear":
        return f"Disconnects on {net}, source unclear", "Could be the network itself or a nearby attacker"
    return f"Possible attack on {net}", "Attacker: unidentified"


def minor_card(event: dict) -> dict:
    title, who = _minor_title(event)
    target = "every device" if event.get("broadcast") else event["client"]
    count = event.get("messages") or event["frames"]
    return {"title": title, "severity": "suspicious", "open": bool(event.get("_open")),
            "when": f"{day(event['first_ts'])} {clock(event['first_ts'])}",
            "sub": f"{count} disconnect message(s) aimed at {target}", "who": who}


def actor_card(p: dict) -> dict:
    kind = "Pwnagotchi" if p["named"] else "Unidentified"
    return {"title": p["label"], "severity": "attack" if p["attacks"] else "suspicious", "open": False,
            "when": f"last seen {day(p['last_ts'])} {clock(p['last_ts'])}",
            "sub": f"{p['attacks']} attack(s) · {len(p['targets'])} network(s) targeted · "
                   f"{p['sightings']} sighting(s)", "who": kind}


# -- detail panes ------------------------------------------------------------

def _h(title: str, colour: str = ACCENT) -> str:
    return (f"<p style='margin:18px 0 6px 0;color:{colour};font-size:11pt;font-weight:600;"
            f"letter-spacing:1px'>{esc(title).upper()}</p>")


def _rows(rows: list[tuple[str, str]]) -> str:
    body = "".join(f"<tr><td style='color:{MUTE};padding:3px 18px 3px 0;white-space:nowrap'>{esc(k)}</td>"
                   f"<td style='padding:3px 0'>{v}</td></tr>" for k, v in rows)
    return f"<table cellspacing='0' cellpadding='0'>{body}</table>"


def _table(head: list[str], rows: list[list[str]]) -> str:
    cell = "padding:4px 14px 4px 0"
    th = "".join(f"<th align='left' style='color:{MUTE};font-weight:normal;{cell}'><nobr>{esc(h)}</nobr></th>"
                 for h in head)
    trs = "".join("<tr>" + "".join(f"<td style='{cell}'><nobr>{c}</nobr></td>" for c in row) + "</tr>"
                  for row in rows)
    return f"<table cellspacing='0' cellpadding='0'><tr>{th}</tr>{trs}</table>"


def _mono(value) -> str:
    return f"<span style='font-family:monospace'>{esc(value)}</span>"


def _badge(severity: str, label: str | None = None) -> str:
    return f"<span style='color:{SEVERITY.get(severity, IDLE)};font-weight:600'>{esc(label or severity).upper()}</span>"


def hours_bar(hours: list[int]) -> str:
    top = max(hours) or 1
    bars = "".join(f"<span style='color:{ACCENT if n else LINE}'>{_BARS[min(7, 7 * n // top)] if n else '▁'}</span>"
                   for n in hours)
    return (f"<span style='font-family:monospace;font-size:15pt'>{bars}</span><br>"
            f"<span style='font-family:monospace;color:{MUTE}'>00&nbsp;&nbsp;&nbsp;&nbsp;06&nbsp;&nbsp;&nbsp;&nbsp;"
            f"12&nbsp;&nbsp;&nbsp;&nbsp;18&nbsp;&nbsp;&nbsp;23</span>")


def _place(pos: dict) -> str:
    return esc(pos["where"]) if pos.get("where") else f"x {pos['x']:g} m, y {pos['y']:g} m on your plan"


def location_html(found: dict | None) -> str:
    if not found:
        return (f"<span style='color:{MUTE}'>One sensor heard this attack. Its signal strength says how near "
                "the attacker was to that sensor, not where. Three sensors in known positions give an area.</span>")
    ranked = ", ".join(f"{esc(name)} {_dbm(rssi)}" for name, rssi in found["sensors"].items())
    out = [f"Heard by {len(found['sensors'])} sensors: {ranked}.",
           f"Nearest to <b>{esc(found['nearest'])}</b>, which heard it {found['lead']:g} dB louder than the next."]
    pos = found["position"]
    if pos:
        where = (f"Estimated at <b>{_place(pos)}</b>, most likely within {pos['radius']:g} m of that point.")
        if pos["outside"]:
            where = (f"Beyond the area your sensors enclose, in the direction of {_place(pos)}. "
                     "Outside the sensors only the direction is reliable.")
        if pos.get("link"):
            where += f" <a href='{esc(pos['link'])}' style='color:{ACCENT}'>Open in OpenStreetMap</a>"
        out.append(where)
        if pos.get("alternative"):
            alt = pos["alternative"]
            out.append(f"<span style='color:{MUTE}'>The same readings also fit {_place(alt)}, "
                       "outside the sensors. The position nearer the sensors is shown.</span>")
        out.append(f"<span style='color:{MUTE}'>From signal strength at {pos['sensors']} sensors; the readings "
                   f"disagree by {pos['misfit']:g} dB. Indoors this narrows it to a room or part of a floor.</span>")
    elif found["why_not"]:
        out.append(f"<span style='color:{MUTE}'>No position: {esc(found['why_not'])}.</span>")
    return "<br>".join(out)


def attack_html(case: Case, intel: Intel) -> str:
    card = attack_card(case, intel)
    actor = intel.actors.get(case.actor)
    nets = case.networks()
    status = "IN PROGRESS" if card["open"] else "ended"
    out = [f"<p style='font-size:17pt;font-weight:600;margin:0'>{esc(card['title'])}</p>",
           f"<p style='margin:4px 0 0 0'>{_badge(case.head['severity'])} &nbsp;<span style='color:{MUTE}'>"
           f"{day(case.first_ts)} {clock(case.first_ts)} to {clock(case.last_ts)} · {status}</span></p>"]

    out.append(_h("Attacker", ATTACK))
    strength = case.strength()
    rows = []
    if actor and actor.named:
        rows.append(("Identity", f"<b>{esc(actor.label)}</b>, a pwnagotchi &nbsp;"
                                 f"<span style='color:{WARN}'>{esc(case.confidence)}</span>"))
    else:
        rows.append(("Identity", "<b>Unidentified.</b> Attack frames carry forged addresses and name nobody."))
    rows.append(("Basis", "<br>".join(esc(b) for b in case.basis) or "none"))
    rows.append(("Signal here", _dbm(strength)))
    rows.append(("Attack shape", esc(case.signature())))
    out.append(_rows(rows))

    out.append(_h("Targets: the networks and devices attacked", OK))
    net_rows = []
    for n in nets:
        diff = "?"
        if n["rssi"] is not None and n["ap_rssi"] is not None:
            d = n["rssi"] - n["ap_rssi"]
            diff = f"<span style='color:{ATTACK if abs(d) >= 8 else MUTE}'>{d:+.0f} dB</span>"
        net_rows.append([f"<b>{esc(n['ssid'] or '(hidden name)')}</b>", _mono(n["bssid"]), esc(n["channel"] or "?"),
                         str(n["clients"]), str(n["frames"]), _dbm(n["ap_rssi"]), _dbm(n["rssi"]), diff])
    out.append(_table(["Target network", "Its access point", "Ch", "Devices", "Forged",
                       "Real AP", "Attacker", "Mismatch"], net_rows))
    devices = [d for d in sorted(case.deauths, key=lambda d: d["first_ts"]) if d["severity"] != "info"]
    if devices:
        out.append(f"<p style='color:{MUTE};margin:12px 0 4px 0'>Devices knocked off their network</p>")
        out.append(_table(["Time", "Targeted device", "On network", "Forged frames", "Posing as AP / as device"],
                          [[clock(d["first_ts"]),
                            "every device (broadcast)" if d.get("broadcast") else _mono(d["client"]),
                            esc(d.get("ssid") or d["bssid"]), str(d["frames"]),
                            f"{d.get('from_ap', 0)} / {d.get('from_client', 0)}"] for d in devices]))

    evidence = list((case.campaign or {}).get("evidence", []))
    for d in devices:
        evidence += [e for e in d.get("evidence", []) if e not in evidence and "frames in" not in e]
    if evidence:
        out.append(_h("How we know the frames are forged"))
        out.append("<br>".join("• " + esc(e) for e in evidence[:8]))

    out.append(_h("Where the attacker is"))
    out.append(location_html(intel.locate(case)))
    return "".join(out)


def sighting_html(event: dict) -> str:
    rssi = event.get("rssi")
    status = "IN RANGE" if event.get("_open") else "no longer heard"
    rows = [
        ("Name", f"<b>{esc(event.get('name') or '(none)')}</b>"),
        ("Identity", _mono(event.get("identity") or "(none)")),
        ("Software", esc(event.get("version") or "unknown")),
        ("Its face", esc(event.get("face") or "")),
        ("Handshakes it claims", f"{event.get('pwnd_run')} this session, {event.get('pwnd_tot')} total"),
        ("Up for", text.duration_text(event.get("uptime"))),
        ("Set to deauth", text._enabled(event.get("deauth_enabled"))),
        ("Set to associate", text._enabled(event.get("associate_enabled")) + " (collects PMKIDs)"),
        ("Advertises from", _mono(event.get("addr")) + f" <span style='color:{MUTE}'>(made up, not its radio)</span>"),
        ("Channels", esc(", ".join(map(str, event.get("channels", []))) or "?")),
        ("Signal", f"{rssi['last']} dBm now, {rssi['avg']:g} average ({rssi['min']} to {rssi['max']})"
                   if rssi else "?"),
        ("Heard", f"{clock(event['first_ts'])} to {clock(event['last_ts'])}, {event.get('beacons', 0)} advertisements"),
    ]
    return (f"<p style='font-size:17pt;font-weight:600;margin:0'>Pwnagotchi: {esc(event.get('name') or 'unnamed')}</p>"
            f"<p style='margin:4px 0 0 0'>{_badge('suspicious', status)}</p>" + _h("Attacker", ATTACK) + _rows(rows)
            + f"<p style='color:{MUTE}'>This is what the device says about itself in its own advertisements, so "
              "unlike the addresses in attack frames it describes the attacker. The name can be changed by its "
              "owner; the identity is its key fingerprint and stays.</p>")


def minor_html(event: dict) -> str:
    net = event.get("ssid") or event["bssid"]
    rows = [
        ("Target network", f"<b>{esc(net)}</b> {_mono(event['bssid'])}"),
        ("Targeted device", "every device (broadcast)" if event.get("broadcast") else _mono(event["client"])),
        ("Deauth frames", f"{event['frames']} ({event.get('from_ap', 0)} posing as the access point, "
                          f"{event.get('from_client', 0)} as the device)"),
        ("Channel", esc(event.get("channel"))),
        ("Sender", "this network's own equipment (heard at its access point's usual strength)"
         if event.get("origin") == "network" else esc(text.attacker_line(event).removeprefix("Attacker: "))),
        ("Reason codes", esc(", ".join(f"{text.reason_text(c)} ×{n}" for c, n in event.get("reasons", {}).items()))),
        ("When", f"{clock(event['first_ts'])} to {clock(event['last_ts'])}"),
    ]
    delta = event.get("origin_delta")
    if event.get("origin") == "network":
        note = (f"These arrived at the strength this network's access point is always heard at ({delta:+g} dB), so "
                "they were sent from where it is: the network disconnecting its own device. Listed only because "
                "there were unusually many.")
    elif event.get("origin") == "unclear":
        note = (f"These arrived {abs(delta):g} dB from this access point's usual strength. Signal strength moves "
                "by several dB on its own, so that is too close to call them forged and too far to call them the "
                "network's own.")
    else:
        note = ("Too few messages to call an attack. A real access point also sends deauth frames, for example to "
                "drop an idle device; signal strength is what tells the two apart, and this network's is not "
                "known well enough yet.")
    if "messages" in event:
        rows.insert(3, ("Distinct messages", f"{event['messages']} (the rest are retransmissions)"))
    return (f"<p style='font-size:17pt;font-weight:600;margin:0'>{esc(_minor_title(event)[0])}</p>"
            f"<p style='margin:4px 0 0 0'>{_badge('suspicious')}</p>" + _h("What was heard") + _rows(rows)
            + "".join(f"<br>• {esc(e)}" for e in event.get("evidence", []))
            + f"<p style='color:{MUTE}'>{note}</p>")


def actor_html(p: dict) -> str:
    out = [f"<p style='font-size:17pt;font-weight:600;margin:0'>{esc(p['label'])}</p>",
           f"<p style='margin:4px 0 0 0;color:{MUTE}'>{'Pwnagotchi' if p['named'] else 'Unidentified attacker'} · "
           f"first seen {day(p['first_ts'])} {clock(p['first_ts'])} · last {day(p['last_ts'])} {clock(p['last_ts'])}</p>"]
    rows = []
    if p["named"]:
        rows += [("Identity", _mono(p["identity"] or "?")), ("Names used", esc(", ".join(p["names"]) or "?")),
                 ("Software", esc(", ".join(p["versions"]) or "?")),
                 ("Advertises from", _mono(", ".join(p["addrs"]) or "?"))]
        if p["handshakes"]:
            rows.append(("Handshakes it claims", str(p["handshakes"][1])))
    elif p["similar_to"]:
        rows.append(("Same attack shape as", esc(", ".join(p["similar_to"]))))
    else:
        rows.append(("Identity", "None. Grouped by attack shape, so this may be more than one device."))
    out.append(_h("Who", ATTACK) + _rows(rows))

    if p["attacks"]:
        d = p["direction"]
        out.append(_h("Fingerprint") + _rows([
            ("Reason codes", esc(", ".join(f"{text.reason_text(c)} ×{n}" for c, n in p["reasons"].items()))),
            ("Sent at", esc(", ".join(f"{r} Mbps ×{n}" for r, n in p["rates"].items()))),
            ("Poses as", f"the access point {100 * d['ap_share']:.0f}% of the time, the device the rest"
                         if d["ap_share"] is not None else "?"),
            ("Frames per device", f"{p['burst_median']:.0f} (median, as heard)" if p["burst_median"] else "?"),
            ("Channels", esc(", ".join(map(str, p["attack_channels"])) or "?")),
        ]))
        vs = "?"
        if p["vs_ap_median"] is not None:
            vs = (f"{p['vs_ap_median']:+.0f} dB against the access points it imitates: "
                  + ("nearer to your sensor than they are" if p["vs_ap_median"] > 0 else "further away than they are"))
        out.append(_h("Signal") + _rows([("Attack strength", _dbm(p["attack_rssi"])), ("Compared", vs)]))
    out.append(_h("Active hours") + hours_bar(p["hours"]))
    if p["targets"]:
        out.append(_h("Targets it has attacked", OK))
        out.append(_table(["Target network", "Access point", "Attacks", "Forged frames", "Last"],
                          [[f"<b>{esc(t['ssid'] or '(hidden name)')}</b>", _mono(t["bssid"]), str(t["times"]),
                            str(t["frames"]), f"{day(t['last_ts'])} {clock(t['last_ts'])}"] for t in p["targets"]]))
    return "".join(out)


def profiles(intel: Intel) -> list[dict]:
    out = [profile(a) for a in intel.actors.values()]
    return sorted(out, key=lambda p: -(p["last_ts"] or 0))
