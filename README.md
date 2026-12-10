# (⌐■_■) DeDe: Deauth Detector

A Wi-Fi deauthentication attack detector for Linux. It listens, never transmits, and tells you three things kept strictly apart:

- **what is being attacked**: your networks and the devices being knocked off them;
- **what is known about the attacker**: signal strength, attack shape, and a name when the device announces one (pwnagotchis do);
- **where the attacker is**, when several sensors hear the same attack.

![The Attacks tab: one attack, its attacker, its targets and where it was heard](docs/images/attacks.png)

## Why the wording matters

A deauth frame claims to come from your access point or from your own device. Both addresses are forged. A detector that lists "sender: your router" makes the victim look like the culprit. DeDe never presents an address from an attack frame as the attacker. Networks and devices named in an attack are shown as **targets**; the attacker is described only by what cannot be forged: how strongly it was heard, how its frames are shaped, and anything it broadcasts about itself.

## What it does

- Detects deauthentication and disassociation floods against a device or a whole network, and tells them from the disconnects networks send themselves (see below).
- Recognises one attacker working through several networks as a single roaming attack.
- Decodes pwnagotchi advertisements (name, identity, version, handshake counts) and links an attack to a named unit only when timing and signal strength support it, stating the confidence.
- Records every incident in SQLite and builds a profile per attacker: active hours, attack shape, signal relative to the real access points, networks targeted.
- Writes a self-contained HTML report for each attack.
- With three or more sensors in known positions, estimates where the attacker was.
- Shows all of it in a tray application with desktop notifications.

![The Sensors and map tab: four sensors on a street map and the estimated position of an attacker](docs/images/sensors.png)

## Lawful use

DeDe is receive-only. It contains no code that transmits, deauthenticates, jams or injects, and none will be accepted. Interfering with radio communications is illegal in most countries, including against an attacker.

It reads management frames, which every Wi-Fi device broadcasts in the clear. It does not capture or store the contents of anyone's traffic. Monitoring rules differ by country and workplace; check what applies to you before deploying it somewhere you do not control.

## Requirements

- Linux, Python 3.11 or later.
- A Wi-Fi adapter that supports monitor mode, dedicated to listening while the sensor runs.
- `iw`. PyQt6 for the tray application.

The sensor has no Python dependencies beyond the standard library.

## Install

```bash
git clone https://github.com/bobertdrake/DeDe.git
```

```bash
cd DeDe && pip install ".[tray]"
```

## Run

One command starts the sensor and the dashboard. Run it as yourself, not with sudo:

```bash
dede --iface wlan0 --name office
```

From a clone without installing, use the script in the top folder:

```bash
./dede --iface wlan0 --name office
```

It asks for your password once (in the terminal, or in a desktop password window when started from a menu), runs only the sensor as root, and opens the dashboard as you. The sensor puts the adapter into monitor mode, checks that it is really hearing traffic, and hops channels on 2.4 and 5 GHz. Quitting the dashboard from its tray menu stops the sensor and hands the adapter back to NetworkManager. Any sensor option (`--trust`, `--position`, `--band`, `-v`, and the rest in `dede-sensor --help`) can be given to `dede`. The sensor's output is also written to `~/.local/state/dede/sensor.log`.

The two halves can still be run separately, for example with the sensor as a service:

```bash
sudo dede-sensor --iface wlan0 --socket /tmp/dede.sock -v
```

```bash
dede-tray --socket /tmp/dede.sock --show
```

Without a window, record and report from the command line:

```bash
dede-intel --help
```

`dede-replay FILE.pcap` runs the detectors over a recording.

`packaging/` has a desktop entry that runs `dede --hide` (it asks for the password in a window at each start), and, for running the sensor as a service instead, a systemd unit and a NetworkManager rule that leaves the adapter alone.

Incidents are kept in `~/.local/share/dede/dede.db` and reports in `~/.local/share/dede/reports/`. Set `DEDE_DB` and `DEDE_REPORTS` to move them.

## A network's own disconnects

Access points send deauth frames all the time: to drop an idle device, refuse one that is not connected, or move one to another band. Mesh and band-steering systems send them on a device's behalf too. DeDe tells these from attacks in two ways:

- **It counts messages, not frames.** A frame nobody acknowledges is resent with the same sequence number, so twenty copies of one message count once.
- **It compares signal strength with the access point's.** The sensor learns how strongly, and how steadily, it hears every access point. Disconnects arriving at that strength were sent from where the access point is, and are routine. Forged frames from an attacker elsewhere arrive at a clearly different strength.

| Average difference from the access point's usual strength | Verdict |
|---|---|
| Within 8 dB, or 3 times that access point's own variation if larger | The network's own; recorded, never notified. An unusually heavy burst (50 messages in 10 s) is listed for a look |
| More than 15 dB | Forged; judged as an attack |
| In between | Listed as "source unclear", never notified |

Until the sensor has heard a network's beacons, only the message count applies.

To silence a network you know is fine, start the sensor with `--trust NAME` (a network name or access point address; repeatable). Forged frames against a trusted network are still reported.

### Marking something as normal

Select one or more items in the Attacks tab (Ctrl or Shift for several) and press **Mark as normal**, or right-click them. They leave the dashboard, attacker profiles and reports, and nothing is deleted: tick **Show hidden** to see them again, and **Restore to dashboard** to undo. Marking a live attack as normal also silences its later updates.

### Archiving old attacks

**Archive** takes attacks off the Attacks list without saying they were not attacks: archived attacks stay in the database, in attacker profiles and in reports. Archive the selected items, or everything older than a day, a week or a month, from the **Archive** menu or by right-clicking. Attacks still in progress are not archived. Archived items show under **Show hidden**, and **Restore to dashboard** brings them back.

Incidents recorded before this check existed can be judged again:

```bash
dede-intel reassess
```

## Several sensors

One sensor says how near an attacker is to itself. Several, heard together, say where. Give each sensor a name and have it serve its events on the network:

```bash
sudo dede-sensor --iface wlan0 --name lobby --listen 0.0.0.0:47110
```

Point one tray application (or `dede-intel record`) at all of them:

```bash
dede-tray --socket tcp://10.0.0.11:47110 --socket tcp://10.0.0.12:47110 --socket tcp://10.0.0.13:47110
```

Then put the sensors on a map, on the **Sensors and map** tab:

- **Street map** (the default). Find your site with the search box (drag to move the map, scroll to zoom), select a sensor in the list, press **Place**, and click where it is. Drag a sensor to move it; right-click it to take it off the map.
- **Your own floor plan.** Press **Add floor plan…** and pick a picture (PNG, JPEG and the like; export a PDF to PNG first). DeDe keeps a copy. Then set its scale: click both ends of something whose length you know, such as a wall, and type the length in metres. One line is enough, as long as the picture is not stretched more one way than the other. Place the sensors as on the street map.

Each map keeps its own sensor positions, and the one chosen in the list is the one used. Estimates are shown on it as an area, and given as latitude and longitude with a link to OpenStreetMap, or as a point on the floor plan. Reports draw the estimate on the floor plan itself.

Without a map, `--position X,Y` still works: each sensor's position in metres on a plan of your own (any origin, any orientation, as long as all sensors use the same one). Once any sensor is placed on the map in use, `--position` is ignored, so the two are never mixed.

The same attack heard by several sensors within 30 seconds is shown as one attack. What you get depends on how many placed sensors heard it:

| Sensors | Result |
|---|---|
| 1 | Signal strength at that sensor |
| 2 | Which sensor the attacker was nearer to, and by how much |
| 3 or more, not in a line | An estimated position and the radius it most likely lies within |

Things to know:

- **The street map comes from OpenStreetMap.** Tiles are fetched only for what is on screen and kept for a week in `~/.cache/dede/tiles`, so the tile server learns which area you look at. The place search sends what you type to OpenStreetMap's Nominatim; typed coordinates go nowhere. Set `DEDE_TILE_URL` to another tile server (a URL with `{z}`, `{x}` and `{y}`), or to `off` to fetch nothing. Floor plans never leave the computer.
- **The feed is unauthenticated and unencrypted.** Use `--listen` only on a network you trust, such as a management VLAN or a VPN. Authenticated transport is on the roadmap.
- **Accuracy is room-level, not point-level.** Position comes from signal strength alone, which walls and people distort. In simulation with 4 dB of noise per reading, four sensors on a 20 m by 15 m rectangle place a transmitter inside them within about 2 to 4 m.
- **Sensors should surround the area.** Beyond them only the direction is reliable, and strength alone cannot always tell a position from its mirror image on the far side; when that happens the alternative is shown.
- Sensors hop channels independently, so each catches a different part of a burst. Their clocks should agree to within a few seconds (NTP is enough).

[docs/ROADMAP.md](docs/ROADMAP.md) lists what is built and what is next.

## Limits

- An adapter hears one channel at a time. A short attack on a channel the sensor is not on is missed; when it sees something suspicious it stays on that channel.
- An attacker that never advertises cannot be named. It is tracked by the shape of its attacks, which other devices running the same software share. Reports say so.
- Networks that require protected management frames (PMF, mandatory in WPA3) ignore forged deauths. That, not detection, is the fix.

## Troubleshooting: no unicast frames (mt7921u)

MediaTek MT7921AU adapters (`mt7921u` driver) can enter a state in which a monitor interface receives broadcast frames only. Beacons arrive, so everything looks alive, but targeted attacks are invisible. The sensor checks for this at start, reloads the driver if needed, and reports `unicast_frames` in its status. To do it by hand:

```bash
sudo modprobe -r mt7921u && sudo modprobe mt7921u
```

## Development

```bash
pip install -e ".[test]" && pytest
```

The tests build their own traffic with scapy; no radio is needed. Design notes are in [docs/design.md](docs/design.md).

## Licence

Created by Robert Drake. MIT licensed; see [LICENSE](LICENSE).
