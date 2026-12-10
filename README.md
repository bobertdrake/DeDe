# (⌐■_■) DeDe: Deauth Detector

A Wi-Fi deauthentication attack detector for Linux. It listens, never transmits, and tells you three things kept strictly apart:

- **what is being attacked**: your networks and the devices being knocked off them;
- **what is known about the attacker**: signal strength, attack shape, and a name when the device announces one (pwnagotchis do);
- **where the attacker is**, when several sensors hear the same attack.

![The Attacks tab: one attack, its attacker, its targets and where it was heard](docs/images/attacks.png)

## Why the wording matters

A deauth frame claims to come from your access point or from your own device. Both addresses are forged. A detector that lists "sender: your router" makes the victim look like the culprit. DeDe never presents an address from an attack frame as the attacker. Networks and devices named in an attack are shown as **targets**; the attacker is described only by what cannot be forged: how strongly it was heard, how its frames are shaped, and anything it broadcasts about itself.

## What it does

- Detects deauthentication and disassociation floods against a device or a whole network, and tells them from ordinary disconnects.
- Recognises one attacker working through several networks as a single roaming attack.
- Decodes pwnagotchi advertisements (name, identity, version, handshake counts) and links an attack to a named unit only when timing and signal strength support it, stating the confidence.
- Records every incident in SQLite and builds a profile per attacker: active hours, attack shape, signal relative to the real access points, networks targeted.
- Writes a self-contained HTML report for each attack.
- With three or more sensors in known positions, estimates where the attacker was.
- Shows all of it in a tray application with desktop notifications.

![The Sensors tab: four sensors and the estimated position of an attacker](docs/images/sensors.png)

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

Start the sensor as root. It puts the adapter into monitor mode, checks that it is really hearing traffic, and hops channels on 2.4 and 5 GHz:

```bash
sudo dede-sensor --iface wlan0 --socket /tmp/dede.sock -v
```

Start the tray application as yourself:

```bash
dede-tray --socket /tmp/dede.sock --show
```

Without a window, record and report from the command line:

```bash
dede-intel --help
```

`dede-replay FILE.pcap` runs the detectors over a recording.

To run the sensor as a service, see `packaging/`: a systemd unit, a NetworkManager rule that leaves the adapter alone, and an autostart entry for the tray.

Incidents are kept in `~/.local/share/dede/dede.db` and reports in `~/.local/share/dede/reports/`. Set `DEDE_DB` and `DEDE_REPORTS` to move them.

## Several sensors

One sensor says how near an attacker is to itself. Several, heard together, say where. Give each sensor a name and its position in metres on a plan of your own (any origin, any orientation, as long as all sensors use the same one), and have it serve its events on the network:

```bash
sudo dede-sensor --iface wlan0 --name lobby --position 0,0 --listen 0.0.0.0:47110
```

Point one tray application (or `dede-intel record`) at all of them:

```bash
dede-tray --socket tcp://10.0.0.11:47110 --socket tcp://10.0.0.12:47110 --socket tcp://10.0.0.13:47110
```

The same attack heard by several sensors within 30 seconds is shown as one attack. What you get depends on how many placed sensors heard it:

| Sensors | Result |
|---|---|
| 1 | Signal strength at that sensor |
| 2 | Which sensor the attacker was nearer to, and by how much |
| 3 or more, not in a line | An estimated position and the radius it most likely lies within |

Things to know:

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
