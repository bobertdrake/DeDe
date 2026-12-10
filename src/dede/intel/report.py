"""Incident reports and the attacker-profile page, as self-contained HTML.

Network names, device names and versions come off the air, written by whoever
is transmitting, so every value is escaped before it reaches the page.
"""

from __future__ import annotations

import html
import json
import os
import time

from .profile import Case, Intel, profile

_CSS = """
:root{color-scheme:light dark;--fg:#1c2024;--mute:#60646c;--line:#d9d9e0;--bg:#fff;--card:#f9f9fb;
--attack:#ce2c31;--warn:#ab6400;--ok:#218358;--bar:#3e63dd}
@media (prefers-color-scheme:dark){:root{--fg:#edeef0;--mute:#b0b4ba;--line:#363a3f;--bg:#111113;
--card:#18191b;--attack:#ff9592;--warn:#ffca16;--ok:#3dd68c;--bar:#9eb1ff}}
*{box-sizing:border-box}body{font:15px/1.5 system-ui,sans-serif;color:var(--fg);background:var(--bg);
max-width:980px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:34px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:15px;margin:18px 0 6px}p{margin:8px 0}.mute{color:var(--mute)}.face{font-size:22px;white-space:nowrap}
.tag{display:inline-block;padding:1px 9px;border-radius:10px;font-size:12px;font-weight:600;border:1px solid currentColor}
.attack{color:var(--attack)}.suspicious{color:var(--warn)}.info{color:var(--mute)}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mute);font-weight:600;white-space:nowrap}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
code,.mono{font-family:ui-monospace,monospace;font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:12px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.stat b{display:block;font-size:19px;font-variant-numeric:tabular-nums}.stat span{color:var(--mute);font-size:13px}
.hours{display:flex;align-items:flex-end;gap:2px;height:70px;margin-top:8px}
.hours div{flex:1;background:var(--bar);min-height:1px;border-radius:2px 2px 0 0}
.hours div.z{background:var(--line)}.axis{display:flex;justify-content:space-between;color:var(--mute);font-size:12px}
ul{margin:6px 0;padding-left:20px}details{margin-top:26px}pre{overflow-x:auto;font-size:12px;background:var(--card);padding:10px;border-radius:8px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:4px 16px 14px;margin:16px 0}
a{color:var(--bar)}
"""

REASONS = {"1": "unspecified", "2": "previous authentication no longer valid", "3": "leaving the network",
           "4": "inactivity", "6": "frame from a device that is not authenticated",
           "7": "frame from a device that is not associated", "8": "leaving the network", "15": "handshake timeout"}


def esc(value) -> str:
    return html.escape("" if value is None else str(value))


def when(ts: float | None, date: bool = True) -> str:
    if ts is None:
        return "?"
    return time.strftime("%Y-%m-%d %H:%M:%S" if date else "%H:%M:%S", time.localtime(ts))


def span(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min {seconds % 60} s"
    return f"{seconds // 3600} h {seconds % 3600 // 60} min"


def _dbm(value) -> str:
    return "?" if value is None else f"{value:.0f} dBm"


def _name(ssid, bssid) -> str:
    return f"{esc(ssid)} <span class='mute mono'>{esc(bssid)}</span>" if ssid else f"<span class='mono'>{esc(bssid)}</span>"


def _counts(counter: dict, labels: dict | None = None, unit: str = "") -> str:
    parts = []
    for key, n in sorted(counter.items(), key=lambda kv: -kv[1]):
        label = f"{key}{unit}"
        if labels and str(key) in labels:
            label += f" ({labels[str(key)]})"
        parts.append(f"{esc(label)}: {n}")
    return ", ".join(parts) or "?"


def _page(title: str, body: str) -> str:
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{esc(title)}</title><style>{_CSS}</style></head><body>{body}</body></html>")


def _stat(value, label: str) -> str:
    return f"<div class='stat'><b>{value}</b><span>{esc(label)}</span></div>"


def _hours(hours: list[int]) -> str:
    top = max(hours) or 1
    bars = "".join(f"<div class='{'z' if not n else ''}' style='height:{max(2, 100 * n // top) if n else 2}%' "
                   f"title='{h:02d}:00, active {n} time(s)'></div>" for h, n in enumerate(hours))
    return (f"<div class='hours'>{bars}</div><div class='axis'><span>00</span><span>06</span>"
            f"<span>12</span><span>18</span><span>23</span></div>")


def _profile_block(p: dict, heading: bool = True) -> str:
    out = []
    if heading:
        out.append(f"<h3>{esc(p['label'])}</h3>")
    rows = []
    if p["named"]:
        rows.append(("Identity", f"<span class='mono'>{esc(p['identity'] or '?')}</span>"))
        rows.append(("Names used", esc(", ".join(p["names"]) or "?")))
        rows.append(("Advertises from", f"<span class='mono'>{esc(', '.join(p['addrs']) or '?')}</span> "
                                        "<span class='mute'>(a made-up address, not its radio's)</span>"))
        rows.append(("Software", esc(", ".join(p["versions"]) or "?")))
        policy = [name for name, on in (("deauth", p["deauth_enabled"]), ("associate", p["associate_enabled"])) if on]
        rows.append(("Says it will", esc(" and ".join(policy) or "not attack")))
        if p["handshakes"]:
            first, last = p["handshakes"]
            gained = f" (+{last - first} while watched)" if last > first else ""
            rows.append(("Handshakes it claims", f"{last}{gained}"))
        if p["advert_rssi"]:
            rows.append(("Advert strength", f"{p['advert_rssi']['min']} to {p['advert_rssi']['max']} dBm on "
                                            f"channels {esc(', '.join(map(str, p['advert_channels'])))}"))
    elif p["similar_to"]:
        rows.append(("Same attack shape as", esc(", ".join(p["similar_to"])) +
                     " <span class='mute'>(every unit on the same software looks like this)</span>"))
    rows.append(("First / last seen", f"{when(p['first_ts'])} / {when(p['last_ts'])}"))
    rows.append(("Seen", f"{p['attacks']} attack(s), {p['sightings']} advert sighting(s), "
                         f"on {len(p['days'])} day(s)"))
    if p["attacks"]:
        if p["named"]:
            rows.append(("Attacks tied to it", esc(", ".join(f"{n} {c}" for c, n in p["attribution"].items()))))
        rows.append(("Deauth reason codes", _counts(p["reasons"], REASONS)))
        rows.append(("Sent at", _counts(p["rates"], unit=" Mbps")))
        d = p["direction"]
        if d["ap_share"] is not None:
            rows.append(("Directions forged", f"{d['from_ap']} as the access point, {d['from_client']} as the device "
                                              f"({100 * d['ap_share']:.0f}% / {100 - 100 * d['ap_share']:.0f}%)"))
        if p["burst_median"] is not None:
            rows.append(("Frames per device, as heard", f"{p['burst_median']:.0f} (median)"))
        if p["retry_share"] is not None:
            rows.append(("Marked as retries", f"{100 * p['retry_share']:.0f}%"))
        rows.append(("Attack channels", esc(", ".join(map(str, p["attack_channels"])) or "?")))
        rows.append(("Attack strength here", _dbm(p["attack_rssi"])))
        if p["vs_ap_median"] is not None:
            rows.append(("Against the real access points", f"{p['vs_ap_median']:+.0f} dB (median): "
                         + ("closer to this sensor than the networks it imitates" if p["vs_ap_median"] > 0
                            else "further from this sensor than the networks it imitates")))
    out.append("<div class='wrap'><table>" + "".join(f"<tr><th>{esc(k)}</th><td>{v}</td></tr>" for k, v in rows)
               + "</table></div>")
    out.append("<p class='mute' style='margin-top:14px'>Hours of the day it has been active (local time)</p>"
               + _hours(p["hours"]))
    if p["targets"]:
        body = "".join(
            f"<tr><td>{_name(t['ssid'], t['bssid'])}</td><td class='n'>{t['times']}</td><td class='n'>{t['frames']}</td>"
            f"<td class='n'>{t['clients']}</td><td>{when(t['last_ts'])}</td></tr>" for t in p["targets"])
        out.append("<p class='mute' style='margin-top:14px'>Networks it has attacked</p><div class='wrap'><table><tr>"
                   "<th>Network</th><th class='n'>Attacks</th><th class='n'>Frames</th><th class='n'>Devices</th>"
                   f"<th>Last</th></tr>{body}</table></div>")
    return "".join(out)


def _where(pos: dict) -> str:
    """A position as written in a report: on the map in use, or in plain metres."""
    if pos.get("where"):
        text = esc(pos["where"])
        if pos.get("link"):
            text += f" (<a href='{esc(pos['link'])}'>open in OpenStreetMap</a>)"
        return text
    return f"x {pos['x']:g} m, y {pos['y']:g} m on the site plan"


def _location(found: dict | None, sensors: dict, site=None) -> str:
    if not found:
        return ("<p>One sensor heard this attack. Its signal strength says how near the attacker was to that "
                "sensor, not where. The same attack heard by three sensors in known positions gives an area.</p>")
    rows = "".join(f"<tr><td>{esc(name)}</td><td class='n'>{_dbm(rssi)}</td></tr>"
                   for name, rssi in found["sensors"].items())
    out = [f"<div class='wrap'><table><tr><th>Sensor</th><th class='n'>Heard the attacker at</th></tr>{rows}</table></div>",
           f"<p>Nearest to <b>{esc(found['nearest'])}</b>, which heard it {found['lead']:g} dB louder than the next.</p>"]
    pos = found["position"]
    if not pos:
        out.append(f"<p class='mute'>No position: {esc(found['why_not'])}.</p>")
        return "".join(out)
    if pos["outside"]:
        out.append(f"<p>The attacker was beyond the area the sensors enclose, in the direction of {_where(pos)}. "
                   "Outside the sensors only the direction is reliable.</p>")
    else:
        out.append(f"<p>Estimated at <b>{_where(pos)}</b>, most likely within {pos['radius']:g} m of that point.</p>")
    if pos.get("alternative"):
        alt = pos["alternative"]
        out.append(f"<p class='mute'>The same readings also fit {_where(alt)}, outside the "
                   "sensors: strength alone cannot tell a position from its mirror image beyond them. The one nearer "
                   "the sensors is shown.</p>")
    picture = _on_picture(found, site)
    out.append(picture or _plan(found, sensors))
    out.append(f"<p class='mute'>From signal strength at {pos['sensors']} sensors, assuming strength falls with "
               f"distance at a path-loss exponent of {pos['exponent']:g}. The readings disagree by {pos['misfit']:g} dB "
               "at the best position. Indoors this narrows it to a room or part of a floor, not a point.</p>")
    return "".join(out)


_MAX_EMBED = 8 << 20  # bytes of floor plan picture worth putting inside a report


def _on_picture(found: dict, site) -> str | None:
    """The estimate drawn on the floor plan in use, with the picture inside
    the report so that it stays readable on its own. None when the map in use
    is not a picture."""
    import base64
    import mimetypes

    pos = found["position"]
    info = getattr(site, "map", None) or {}
    if info.get("kind") != "image" or not pos.get("map") or not site.frame:
        return None
    path = info.get("path") or ""
    try:
        if os.path.getsize(path) > _MAX_EMBED:
            return None
        with open(path, "rb") as fh:
            data = base64.b64encode(fh.read()).decode()
    except OSError:
        return None
    try:
        from PyQt6.QtGui import QImageReader  # only for the picture's size; reads the header, needs no display
    except ImportError:
        return None  # without Qt the plain scale drawing is used instead
    size = QImageReader(path).size()
    w, h = size.width(), size.height()
    if w <= 0 or h <= 0:
        return None
    mime = mimetypes.guess_type(path)[0] or "image/png"
    px = 1 / site.frame.scale  # picture pixels per metre
    cx, cy = pos["map"]
    stroke = max(w, h) / 400
    parts = [f"<svg viewBox='0 0 {w} {h}' role='img' aria-label='The floor plan, the sensors and the estimated "
             f"position of the attacker' style='width:100%;border:1px solid var(--line);border-radius:8px'>",
             f"<image href='data:{mime};base64,{data}' width='{w}' height='{h}'/>",
             f"<circle cx='{cx:.1f}' cy='{cy:.1f}' r='{pos['radius'] * px:.1f}' fill='#e5484d' fill-opacity='.18' "
             f"stroke='#e5484d' stroke-width='{stroke:.1f}' stroke-dasharray='{4 * stroke:.1f} {3 * stroke:.1f}'/>",
             f"<circle cx='{cx:.1f}' cy='{cy:.1f}' r='{3 * stroke:.1f}' fill='#e5484d'/>"]
    font = max(w, h) / 50
    for name, (a, b) in site.placements.items():
        heard = f" {found['sensors'][name]:.0f} dBm" if name in found["sensors"] else ""
        parts.append(f"<circle cx='{a:.1f}' cy='{b:.1f}' r='{3 * stroke:.1f}' fill='#6e9bff' stroke='white' "
                     f"stroke-width='{stroke:.1f}'/>" + _svg_label(a, b + font / 3, f"{name}{heard}", w, stroke, font,
                                                                    "#111"))
    parts.append(_svg_label(cx, cy - 3 * stroke, "attacker", w, stroke, font, "#e5484d"))
    return "".join(parts) + "</svg>"


def _svg_label(x: float, y: float, text: str, width: float, stroke: float, font: float, colour: str) -> str:
    """A label beside a point, on whichever side keeps it inside the picture."""
    left = x > width * 0.75
    at = x - 5 * stroke if left else x + 5 * stroke
    anchor = " text-anchor='end'" if left else ""  # (no backslashes inside f-strings before Python 3.12)
    return (f"<text x='{at:.1f}' y='{y:.1f}' font-size='{font:.1f}' fill='{colour}' stroke='white' "
            f"stroke-width='{stroke / 2:.1f}' paint-order='stroke'{anchor}>{esc(text)}</text>")


def _plan(found: dict, sensors: dict) -> str:
    """The sensors and the estimate, drawn to scale."""
    pos = found["position"]
    placed = {n: s for n, s in sensors.items() if s.get("x") is not None and s.get("y") is not None}
    xs = [s["x"] for s in placed.values()] + [pos["x"]]
    ys = [s["y"] for s in placed.values()] + [pos["y"]]
    pad = max(3.0, pos["radius"])
    x0, x1, y0, y1 = min(xs) - pad, max(xs) + pad, min(ys) - pad, max(ys) + pad
    width = 640
    scale = width / (x1 - x0)
    height = max(160, int((y1 - y0) * scale))

    def at(x: float, y: float) -> tuple[float, float]:  # y grows upward on a plan
        return round((x - x0) * scale, 1), round(height - (y - y0) * (height / (y1 - y0)), 1)

    cx, cy = at(pos["x"], pos["y"])
    parts = [f"<svg viewBox='0 0 {width} {height}' role='img' aria-label='Sensors and the estimated position of "
             f"the attacker' style='width:100%;max-width:{width}px;background:var(--card);border:1px solid var(--line);"
             f"border-radius:8px'>",
             f"<circle cx='{cx}' cy='{cy}' r='{round(pos['radius'] * scale, 1)}' fill='var(--attack)' "
             f"fill-opacity='.15' stroke='var(--attack)' stroke-dasharray='5 4'/>",
             f"<circle cx='{cx}' cy='{cy}' r='5' fill='var(--attack)'/>",
             f"<text x='{cx + 9}' y='{cy - 8}' fill='var(--attack)' font-size='13'>attacker</text>"]
    for name, s in placed.items():
        x, y = at(s["x"], s["y"])
        heard = f" {found['sensors'][name]:.0f} dBm" if name in found["sensors"] else ""
        parts.append(f"<circle cx='{x}' cy='{y}' r='6' fill='var(--bar)'/>"
                     f"<text x='{x + 10}' y='{y + 4}' fill='var(--fg)' font-size='13'>{esc(name)}{heard}</text>")
    return "".join(parts) + "</svg>"


def render_case(case: Case, intel: Intel) -> str:
    head = case.head
    actor = intel.actors.get(case.actor)
    prof = profile(actor) if actor else None
    nets = case.networks()
    hit = [d for d in case.deauths if d["severity"] != "info"]
    severity = head["severity"]
    ongoing = head.get("_open")
    who = actor.label if actor else "unknown"
    title = (f"Deauth attack on {len(nets)} network(s)" if case.campaign
             else f"Deauth attack on {nets[0]['ssid'] or nets[0]['bssid']}")
    face = "(⌐■_■)☞ " + (who if actor and actor.named else "?")

    out = [f"<p class='face'>{esc(face)}</p><h1>{esc(title)}</h1>",
           f"<p><span class='tag {esc(severity)}'>{esc(severity)}</span> "
           f"<span class='mute'>{when(case.first_ts)} to {when(case.last_ts, date=False)} "
           f"({span(case.last_ts - case.first_ts)}){', still going when this was written' if ongoing else ''} "
           f"· sensor {esc(head.get('_sensor', 'local'))}</span></p>"]

    names = ", ".join(n["ssid"] or n["bssid"] for n in nets)
    devices = len({d["client"] for d in hit if not d.get("broadcast")}) or sum(n["clients"] for n in nets)
    out.append(f"<p>One transmitter sent {case.frames} forged deauthentication frames at {devices} device(s) on "
               f"{esc(names)}. Each burst knocks a device off its Wi-Fi so that its reconnection can be recorded "
               f"and the network's password attacked offline.</p>")
    rssi = (case.campaign or {}).get("rssi") or head.get("rssi")
    out.append("<div class='grid'>" + _stat(len(nets), "networks attacked") + _stat(devices, "devices knocked off")
               + _stat(case.frames, "forged frames heard")
               + _stat(_dbm(rssi["avg"]) if rssi else "?", "attacker strength here") + "</div>")

    out.append("<h2>The attacker</h2>")
    if actor and actor.named:
        out.append(f"<p><b>{esc(case.confidence.capitalize())}: {esc(actor.label)}</b>, a pwnagotchi.</p>")
    else:
        out.append("<p><b>Not identified.</b> Deauth frames carry forged addresses, so the attack itself names nobody.</p>")
    out.append("<ul>" + "".join(f"<li>{esc(b)}</li>" for b in case.basis) + "</ul>")
    if prof and not prof["named"] and prof["similar_to"]:
        out.append(f"<p>The attack has the same shape as attacks tied to {esc(', '.join(prof['similar_to']))}.</p>")

    out.append("<h2>Targets: the networks attacked</h2><p class='mute'>These networks and their devices are the "
               "victims. Their names and addresses appear in the attack frames because the attacker forged them.</p>"
               "<div class='wrap'><table><tr><th>Target network</th><th class='n'>Channel</th>"
               "<th class='n'>Devices hit</th><th class='n'>Forged frames</th><th class='n'>Attacker heard at</th>"
               "<th class='n'>Its real access point</th><th class='n'>Mismatch</th></tr>")
    for n in nets:
        diff = f"{n['rssi'] - n['ap_rssi']:+.0f} dB" if n["rssi"] is not None and n["ap_rssi"] is not None else "?"
        out.append(f"<tr><td>{_name(n['ssid'], n['bssid'])}</td><td class='n'>{esc(n['channel'] or '?')}</td>"
                   f"<td class='n'>{n['clients']}</td><td class='n'>{n['frames']}</td><td class='n'>{_dbm(n['rssi'])}</td>"
                   f"<td class='n'>{_dbm(n['ap_rssi'])}</td><td class='n'>{diff}</td></tr>")
    out.append("</table></div><p class='mute'>The difference is how much stronger (+) or weaker (−) the forged frames "
               "arrive than the access point they claim to be from. A genuine frame would be near 0.</p>")

    if case.deauths:
        out.append("<h2>Targets: the devices knocked offline</h2><div class='wrap'><table><tr><th>Time</th>"
                   "<th>Targeted device</th><th>On network</th>"
                   "<th class='n'>Forged frames</th><th class='n'>Posing as AP / as device</th><th>Reason</th><th class='n'>Rate</th>"
                   "<th class='n'>Heard at</th><th>Verdict</th></tr>")
        for d in sorted(case.deauths, key=lambda d: d["first_ts"]):
            target = "every device (broadcast)" if d.get("broadcast") else d["client"]
            out.append(
                f"<tr><td>{when(d['first_ts'], date=False)}</td><td class='mono'>{esc(target)}</td>"
                f"<td>{esc(d.get('ssid') or d['bssid'])}</td><td class='n'>{d['frames']}</td>"
                f"<td class='n'>{d.get('from_ap', 0)} / {d.get('from_client', 0)}</td>"
                f"<td>{_counts(d.get('reasons', {}))}</td><td class='n'>{_counts(d.get('rates', {}), unit=' Mbps')}</td>"
                f"<td class='n'>{_dbm(d['rssi']['avg']) if d.get('rssi') else '?'}</td>"
                f"<td><span class='tag {esc(d['severity'])}'>{esc(d['severity'])}</span></td></tr>")
        out.append("</table></div>")
        if any(d["severity"] == "info" for d in case.deauths):
            out.append("<p class='mute'>Rows marked info look genuine (right strength, a frame or two) and are listed "
                       "only because they fell inside the attack.</p>")

    evidence = list((case.campaign or {}).get("evidence", []))
    for d in hit:
        evidence += [e for e in d.get("evidence", []) if e not in evidence and "frames in" not in e]
    if evidence:
        out.append("<h2>Why this is judged an attack</h2><ul>" + "".join(f"<li>{esc(e)}</li>" for e in evidence) + "</ul>")

    out.append("<h2>Where the attacker was</h2>" + _location(intel.locate(case), intel.sensors, intel.site))

    if prof:
        out.append(f"<h2>Attacker profile so far</h2><div class='card'>{_profile_block(prof)}</div>")

    out.append("<h2>What to do</h2><ul>"
               "<li>If one of these networks is yours: assume its handshake was captured. A long random passphrase "
               "makes a captured handshake useless; a short or guessable one should be changed.</li>"
               "<li>Turn on protected management frames (802.11w, required by WPA3). Devices that use it ignore "
               "forged deauth frames, which stops this attack outright.</li>"
               "<li>To find the transmitter, watch the attacker's signal strength while moving the sensor: it rises "
               "as you approach.</li></ul>")
    out.append("<h2>Limits of this report</h2><ul>"
               "<li>One sensor hops between channels, so it hears a fraction of what was sent. Frame counts are "
               "minimums.</li><li>Signal strength is as heard at the sensor. It gives distance from the sensor, "
               "not a position; a position needs the same frames heard by several sensors in known places.</li>"
               "<li>Addresses in attack frames are forged and identify the victims, not the attacker.</li></ul>")
    raw = {"case": head, "deauths": case.deauths}
    out.append(f"<details><summary class='mute'>Raw records</summary><pre>{esc(json.dumps(raw, indent=1))}</pre></details>")
    out.append(f"<p class='mute'>Written {when(time.time())} by DeDe.</p>")
    return _page(title, "".join(out))


def render_profiles(intel: Intel) -> str:
    actors = sorted(intel.actors.values(), key=lambda a: (not a.named, -len(a.cases), a.label))
    out = ["<h1>Attacker profiles</h1>",
           f"<p class='mute'>{len(actors)} profile(s) from {len(intel.cases)} attack(s). Written {when(time.time())}.</p>"]
    if not actors:
        out.append("<p>Nothing recorded yet.</p>")
    for actor in actors:
        out.append(f"<div class='card'>{_profile_block(profile(actor))}</div>")
    return _page("DeDe attacker profiles", "".join(out))


def reports_dir() -> str:
    from .store import data_dir
    return os.environ.get("DEDE_REPORTS") or os.path.join(data_dir(), "reports")


def case_filename(case: Case) -> str:
    head = case.head
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(case.first_ts))
    return f"{stamp}-{head['kind']}-{head.get('_sensor', 'local')}-{head['incident']}.html"


def write(path: str, page: str) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(page)
    os.replace(tmp, path)
    return path
