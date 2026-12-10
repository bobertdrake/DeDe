# Design

## Shape

Sniffing needs root and a desktop application should not run as root, so there are two programs joined by a feed.

```
monitor adapter -> dede-sensor (root)              dede-tray (user)
                   capture, parse, detect  -- events -> record, profile, report,
                   channel scheduler          feed      notify, show
                                                |
                                                +-----> dede-intel record (headless)
```

The feed is JSON lines over a Unix socket, optionally also TCP. A new client first receives `{"kind":"backlog","count":N}` and then the last N events, so it can show recent history without announcing it as news. Event kinds: `deauth`, `campaign`, `pwnagotchi`, `status`. Every event carries the name of the sensor that produced it.

## Layout

```
src/dede/
  frames.py        radiotap and 802.11 header parsing (struct, no scapy)
  sources/         live.py (AF_PACKET), pcap.py (replay)
  iface.py         iw / NetworkManager / driver handling
  capture.py       bring-up strategies and the check that capture really works
  channels.py      channel scheduler: hop, hold on suspicion
  tables.py        what each access point normally looks like
  detectors/       flood.py, campaign.py, pwnagotchi.py
  engine.py        runs detectors over frames
  publish.py       the event feed
  sensor.py        the sensor program
  intel/           store.py (SQLite), profile.py (cases, attribution),
                   locate.py, report.py (HTML), recorder.py
  tray/            app.py (window, tray), view.py (cards, detail pages),
                   text.py (notifications), model.py, client.py
tests/             scapy scenario generators and assertions
```

## Capture has to be proven, not assumed

Monitor mode fails quietly. An interface can be up, on the right channel and delivering thousands of beacons while dropping every unicast frame, which is exactly the traffic a targeted attack consists of. So the sensor tries each bring-up strategy, counts unicast frames from each, reloads the adapter's driver if none delivers any, and reports the count in every status event. The tray says so when a sensor is hearing no unicast frames.

## Targets and attackers are different things

Addresses in a deauth frame are forged by definition. The data model keeps them apart:

- A **case** is one attack: a campaign across networks, or the incidents of a sweep through one network, plus the same attack as heard by other sensors.
- Its **targets** are the networks and devices named in the frames.
- Its **actor** is whoever sent them, known only by evidence that cannot be forged.

Evidence that frames are forged: their signal strength against the learned strength of the access point they claim to be from, both directions of a conversation arriving at one strength, burst shape, and retry flags.

## Attribution

A pwnagotchi advertises itself in beacons. An attack is attributed to an advertising unit only by proximity in time and signal:

| Advertisement heard | Strength within 10 dB of the attack | Result |
|---|---|---|
| within 5 minutes | yes | likely |
| within 30 minutes | either | possible |
| otherwise | | unnamed, keyed by attack shape |

Attack shape (reason code, directions forged) is shared by every device running the same software, so unnamed actors are groupings, and the interface says they may be more than one device.

## Location

Each sensor's reading is modelled as `rssi = P - 10 n log10(d)`, with n = 3.0. For each candidate position on a grid, the transmit power P that best fits all readings is computed (limited to what Wi-Fi devices emit) and the position with the least disagreement wins. Three points are worth knowing:

- Sensors on a common circle (any three; a rectangle of four) leave two candidates, one inside the circle and one outside. The one nearer the sensors is reported and the other is given as an alternative.
- The radius is found by re-solving with 4 dB of noise added to each reading and taking the distance that covers four in five of the answers.
- Outside the sensors' bounding box only the direction is meaningful, and the result is marked.

### Maps

The solver works in metres on a flat plane. A map only supplies the conversion:

- **Street map:** positions are stored as latitude and longitude. They are projected onto a local tangent plane around their centroid (metres east and north, an equirectangular approximation that is accurate to well under 1% over a few kilometres), solved there, and the answer converted back. Drawing uses Web Mercator at OpenStreetMap's tile zoom levels; a radius in metres becomes pixels through the Mercator scale at the map's latitude.
- **Floor plan:** positions are stored as picture pixels. The scale line gives metres per pixel; y is flipped so that north is up as on the street map. The scale is the same in both directions, so a picture stretched unevenly gives distorted distances.

Positions placed on the active map replace `--position` values entirely, rather than mixing two coordinate systems.

## Non-goals

- Transmitting anything.
- Capturing data payloads.
- Reaching into other people's devices, including attack devices that expose an open interface.
