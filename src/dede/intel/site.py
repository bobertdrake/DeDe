"""The site: which map is in use, and where the sensors are on it, in metres.

Positions for locating an attacker come from one place, in this order:

1. Sensors placed on the map in use (by clicking in the dashboard). On a
   street map these are latitudes and longitudes; on a picture, pixels, which
   need the picture's scale line before they mean anything in metres.
2. If no sensor is placed on that map: the ``--position X,Y`` each sensor was
   started with, already in metres on a plan of the user's own.

The two are never mixed: metres from ``--position`` are in a frame of the
user's choosing, unrelated to any map.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import geo


@dataclass
class Site:
    map: dict | None = None  # the map in use: {"id", "kind", "name", "path", "scale", "line"}
    placements: dict = field(default_factory=dict)  # sensor -> (a, b) on that map
    frame: object | None = None  # geo.StreetFrame or geo.ImageFrame; None when positions are plain metres
    why_not: str | None = None  # why placements on this map cannot be used yet

    @property
    def on_map(self) -> bool:
        """Positions come from the map (not from --position)."""
        return self.frame is not None

    def positions(self) -> dict[str, dict]:
        """Placed sensors, in metres."""
        if self.frame is None:
            return {}
        out = {}
        for name, (a, b) in self.placements.items():
            x, y = self.frame.to_m(a, b)
            out[name] = {"x": x, "y": y}
        return out

    def to_map(self, x: float, y: float) -> tuple[float, float] | None:
        """A point in metres back on the map (latitude and longitude, or pixels)."""
        return self.frame.from_m(x, y) if self.frame is not None else None

    def describe(self, x: float, y: float) -> str:
        """A point, as a person would want it written."""
        point = self.to_map(x, y)
        if point is None:
            return f"x {x:g} m, y {y:g} m on your plan"
        if self.frame.kind == "street":
            return f"{point[0]:.6f}, {point[1]:.6f}"
        return f"pixel {point[0]:.0f}, {point[1]:.0f} of {self.map['name']}"

    def link(self, x: float, y: float) -> str | None:
        """A web link to the point on OpenStreetMap, for a street map."""
        point = self.to_map(x, y)
        if point is None or self.frame.kind != "street":
            return None
        return f"https://www.openstreetmap.org/?mlat={point[0]:.6f}&mlon={point[1]:.6f}#map=19/{point[0]:.6f}/{point[1]:.6f}"


def load(store) -> Site:
    """The site as the store describes it."""
    map_id = store.active_map()
    info = store.map(map_id)
    placements = store.placements(map_id)
    site = Site(map=info, placements=placements)
    if not placements:
        return site
    if info["kind"] == "street":
        site.frame = geo.StreetFrame.around(list(placements.values()))
    elif info.get("scale"):
        site.frame = geo.ImageFrame(info["scale"])
    else:
        site.why_not = f"draw a scale line on {info['name']} so its distances are known"
    return site


def sensor_positions(sensors: dict[str, dict], site: Site) -> dict[str, dict]:
    """The sensors table with x, y in metres taken from the site when its map
    has placed sensors, and from --position otherwise."""
    out = {name: dict(s) for name, s in sensors.items()}
    if not site.placements:
        return out
    placed = site.positions()  # empty when the picture has no scale yet
    for name in set(out) | set(placed):
        entry = out.setdefault(name, {"name": name})
        where = placed.get(name)
        entry["x"], entry["y"] = (where["x"], where["y"]) if where else (None, None)
    return out
