# Roadmap

## Multi-sensor monitoring and location

### Built

- Sensors carry a name and an optional position (`--name`, `--position X,Y`) and tag every event with them.
- A sensor can serve its event feed over TCP (`--listen`); the tray and `dede-intel record` follow any number of local or remote sensors.
- Incidents from different sensors that overlap in time and share a target network are merged into one attack, with each sensor's signal reading kept.
- Location from signal strength: a log-distance path-loss model, solved for position and transmit power together over a grid. The reported radius comes from re-solving with simulated noise, so it reflects the sensor layout. Mirror-image ambiguity and positions outside the sensors are flagged.
- A Sensors and map tab: OpenStreetMap street map by default, or any floor plan picture with a scale set by one line of known length. Sensors are placed by clicking and moved by dragging; each map keeps its own positions. The latest estimate is drawn as an area, given as latitude and longitude (with an OpenStreetMap link) or as a point on the floor plan, and drawn on the floor plan in reports.
- A feed client that falls behind is caught up instead of dropped.

### Next

1. **Authenticated, encrypted transport.** Today the TCP feed is open to anyone who can reach the port. Plan: TLS with a pre-shared key or mutual certificates, and a `--listen` that refuses non-loopback addresses without one.
2. **Per-site calibration.** The path-loss exponent is fixed at 3.0. Sensors already hear each other's surroundings: access points at known positions give ground truth from which to fit the exponent per site, and per sensor pair where walls differ.
3. **Coordinated channel pursuit.** Sensors hop independently, so they catch different slices of a burst. When one sensor sees an attack, the collector should tell the others which channel to hold.
4. **Per-burst matching.** Readings are averaged per incident. Matching individual frames across sensors by sequence number and time would remove the effect of an attacker who moves during an attack and allow tracking a path.
5. **A floor plan under the map.** Load an image, set its scale, and place sensors by clicking instead of typing coordinates.
6. **Small sensors.** A Raspberry Pi Zero 2 W image, and an ESP32 firmware that reports management frames over serial or Wi-Fi to a host running the engine. Frame sources are already pluggable.
7. **Sensor health in the open.** Alert when a sensor goes offline or stops hearing unicast frames, and show clock offset between sensors.
8. **Three dimensions.** Multi-floor sites need a z coordinate and a floor-attenuation term.

### Not planned

- Time-difference-of-arrival location. It needs nanosecond-synchronised radios, which commodity Wi-Fi adapters do not offer.
- Anything that transmits.

## Detection

- **Association-sweep detector.** One transmitter sending association requests to many access points in a short time is harvesting PMKIDs. Unlike deauth frames these come from the attacker's real radio address.
- **Outcome tracking.** Watch for the handshake that follows an attack and say whether one was likely captured.
- **Exposure audit.** Read protected-management-frame and WPA3 status off the air and list which of your networks and devices can still be deauthenticated, with the fix.
- **More attack-tool fingerprints**, each measured from a capture of the real tool.
- **Faster recovery** when the adapter's driver stops delivering unicast frames mid-run.

## Application

- Response hook: run a command or call a webhook on an attack.
- A live signal meter for walking toward an advertising unit.
- Light theme and Wayland-native window activation.
- Distribution packages.
