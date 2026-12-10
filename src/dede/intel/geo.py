"""Coordinates: maps on one side, metres on the other.

The location solver works in metres on a flat plane. Sensors are placed on a
map, which is either

* a street map, where a place is a latitude and longitude, drawn in the Web
  Mercator projection that OpenStreetMap tiles use; or
* a picture (a floor plan or any custom map), where a place is a pixel of the
  picture, and the user draws one line between two points a known distance
  apart, which gives metres per pixel.

Each map gets a frame that turns its coordinates into metres and back.

For a street map the frame is a local tangent plane around the sensors: east
and north of an origin, in metres. Over the size of a building or a campus
(a few kilometres) the error of treating the Earth as flat there is far below
a metre, much smaller than anything signal strength can resolve. Web Mercator
pixels are not used for distances: their scale changes with latitude.

For a picture the frame is a uniform scale. Distances are what the solver
needs, so the picture's orientation does not matter, and y is flipped only so
that "up" on the plan is "north" in the numbers.
"""

from __future__ import annotations

import math

EARTH_RADIUS = 6378137.0  # metres, WGS 84 equatorial: the radius Web Mercator uses
TILE_SIZE = 256  # pixels per map tile
MAX_LAT = 85.05112878  # Web Mercator stops here: the square world map's edge


def clamp_lat(lat: float) -> float:
    return max(-MAX_LAT, min(MAX_LAT, lat))


def world_size(zoom: float) -> float:
    """Width of the whole world in pixels at a zoom level."""
    return TILE_SIZE * 2.0 ** zoom


def to_world(lat: float, lon: float, zoom: float) -> tuple[float, float]:
    """Latitude and longitude to Web Mercator pixels at a zoom level (0, 0 is
    the north-west corner of the world)."""
    size = world_size(zoom)
    phi = math.radians(clamp_lat(lat))
    x = (lon + 180.0) / 360.0 * size
    y = (1.0 - math.log(math.tan(phi) + 1.0 / math.cos(phi)) / math.pi) / 2.0 * size
    return x, y


def from_world(x: float, y: float, zoom: float) -> tuple[float, float]:
    """Web Mercator pixels at a zoom level back to latitude and longitude."""
    size = world_size(zoom)
    lon = x / size * 360.0 - 180.0
    lat = math.degrees(math.atan(math.sinh(math.pi * (1.0 - 2.0 * y / size))))
    return lat, lon


def metres_per_pixel(lat: float, zoom: float) -> float:
    """Ground distance one Web Mercator pixel covers, at a latitude."""
    return 2 * math.pi * EARTH_RADIUS * math.cos(math.radians(clamp_lat(lat))) / world_size(zoom)


def distance(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in metres (haversine)."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_RADIUS * math.asin(math.sqrt(h))


class StreetFrame:
    """Metres east and north of an origin, for places given as latitude and longitude."""

    kind = "street"

    def __init__(self, lat0: float, lon0: float) -> None:
        self.lat0, self.lon0 = lat0, lon0
        self._east = EARTH_RADIUS * math.cos(math.radians(lat0)) * math.pi / 180.0  # metres per degree east
        self._north = EARTH_RADIUS * math.pi / 180.0  # metres per degree north

    @classmethod
    def around(cls, places: list[tuple[float, float]]) -> StreetFrame:
        """A frame centred on some places, where the flat-Earth error is least."""
        return cls(sum(p[0] for p in places) / len(places), sum(p[1] for p in places) / len(places))

    def to_m(self, lat: float, lon: float) -> tuple[float, float]:
        return (lon - self.lon0) * self._east, (lat - self.lat0) * self._north

    def from_m(self, x: float, y: float) -> tuple[float, float]:
        return self.lat0 + y / self._north, self.lon0 + x / self._east


class ImageFrame:
    """Metres for places given as pixels of a picture with a known scale."""

    kind = "image"

    def __init__(self, scale: float) -> None:
        if not scale or scale <= 0:
            raise ValueError("a picture needs a positive scale (metres per pixel)")
        self.scale = scale

    def to_m(self, px: float, py: float) -> tuple[float, float]:
        return px * self.scale, -py * self.scale  # pictures count y downwards

    def from_m(self, x: float, y: float) -> tuple[float, float]:
        return x / self.scale, -y / self.scale


def scale_from_line(ax: float, ay: float, bx: float, by: float, metres: float) -> float:
    """Metres per pixel, from a line drawn on a picture and its real length."""
    pixels = math.hypot(bx - ax, by - ay)
    if pixels < 5:
        raise ValueError("the two points are too close together; pick points further apart")
    if not metres or metres <= 0:
        raise ValueError("the distance must be more than 0 metres")
    return metres / pixels


def parse_latlon(text: str) -> tuple[float, float] | None:
    """"51.5007, -0.1246" (or with a space, or a semicolon) as a place, or None."""
    parts = text.replace(";", ",").replace(",", " ").split()
    if len(parts) != 2:
        return None
    try:
        lat, lon = float(parts[0]), float(parts[1])
    except ValueError:
        return None
    if -90 <= lat <= 90 and -180 <= lon <= 180:
        return lat, lon
    return None
