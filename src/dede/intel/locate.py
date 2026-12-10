"""Where a transmitter is, from how strongly several sensors heard it.

Signal strength falls with distance, roughly by ``10 * n * log10(d)`` dB,
where ``n`` (the path-loss exponent) is about 2 in open air and 3 to 4 through
walls. Each sensor's reading therefore puts the transmitter on a rough circle
around that sensor; with three or more sensors in known places the circles
meet in an area.

The transmit power is not known, so it is solved for together with the
position: for each candidate position, the power that best explains all the
readings is computed, and the position whose readings fit best wins.

What this can and cannot do, indoors, with ordinary radios: tell which room
or which part of a floor a transmitter is in. It cannot give a point. Walls,
people and reflections move readings by 5 to 10 dB, and the answer is given
as an area for that reason.
"""

from __future__ import annotations

import math
import random

EXPONENT = 3.0  # path-loss exponent assumed when none is calibrated for the site
POWER_MIN, POWER_MAX = -50.0, -20.0  # dBm at 1 m: the range Wi-Fi transmitters fall in
_GRID = 60  # candidate positions per axis
_TIE = 0.5  # dB within which two positions fit equally well
_NOISE = 4.0  # dB a reading is typically off by indoors (walls, people, reflections)
_TRIALS = 24  # noisy re-runs used to size the area


def _misfit(x: float, y: float, readings: list[tuple[float, float, float]], n: float) -> tuple[float, float]:
    """(RMS error in dB, implied power at 1 m) if the transmitter were at x, y."""
    terms = []
    for sx, sy, rssi in readings:
        d = max(1.0, math.hypot(x - sx, y - sy))
        terms.append(rssi + 10 * n * math.log10(d))
    # Without a limit on power, a distant transmitter is indistinguishable from
    # a feeble one in the middle of the sensors: both are heard about equally
    # everywhere. Real Wi-Fi devices fall in a known range, which settles it.
    power = min(POWER_MAX, max(POWER_MIN, sum(terms) / len(terms)))
    return math.sqrt(sum((t - power) ** 2 for t in terms) / len(terms)), power


def estimate(readings: dict[str, dict], exponent: float = EXPONENT) -> dict | None:
    """Estimate a transmitter's position.

    ``readings`` maps sensor name to ``{"x", "y", "rssi"}``; sensors without a
    position still count towards "which sensor heard it loudest". Returns None
    with fewer than two sensors. With two, or with three or more in a line,
    there is no position, only which sensor it is nearer to.
    """
    if len(readings) < 2:
        return None
    ranked = sorted(readings.items(), key=lambda kv: -kv[1]["rssi"])
    out = {
        "sensors": {name: r["rssi"] for name, r in ranked},
        "nearest": ranked[0][0],
        "lead": round(ranked[0][1]["rssi"] - ranked[1][1]["rssi"], 1),  # dB over the runner-up
        "position": None,
        "why_not": None,
    }
    placed = [(r["x"], r["y"], r["rssi"]) for r in readings.values() if r.get("x") is not None and r.get("y") is not None]
    if len(placed) < 3:
        out["why_not"] = (f"{len(placed)} of the sensors that heard it have a known position; "
                          "a position needs three")
        return out
    xs, ys = [p[0] for p in placed], [p[1] for p in placed]
    span = max(max(xs) - min(xs), max(ys) - min(ys))
    if span <= 0 or _collinear(placed):
        out["why_not"] = "the sensors that heard it are in a line, which leaves two possible sides"
        return out

    err, bx, by, mirror = _solve(placed, exponent, _GRID)
    # How far the answer moves when the readings are off by as much as indoor
    # readings are: solve again with noise added, many times, and take the
    # distance that covers most of the answers.
    rng = random.Random(0)  # fixed: the same readings always give the same area
    moved = []
    for _ in range(_TRIALS):
        noisy = [(x, y, rssi + rng.gauss(0.0, _NOISE)) for x, y, rssi in placed]
        _, nx, ny, _ = _solve(noisy, exponent, _GRID // 2)
        moved.append(math.hypot(nx - bx, ny - by))
    moved.sort()
    radius = max(moved[int(0.8 * (_TRIALS - 1))], 2 * span / _GRID)
    slack = 0.1 * span
    outside = not (min(xs) - slack <= bx <= max(xs) + slack and min(ys) - slack <= by <= max(ys) + slack)
    out["position"] = {
        "x": round(bx, 1), "y": round(by, 1),
        "radius": round(radius, 1),  # metres within which it most likely is (4 in 5 noisy re-runs)
        "misfit": round(err, 1),  # dB the readings disagree by at the best position
        "alternative": {"x": round(mirror[0], 1), "y": round(mirror[1], 1)} if mirror else None,
        "outside": outside,  # beyond the sensors, where only the direction is reliable
        "exponent": exponent,
        "sensors": len(placed),
    }
    return out


def _solve(placed: list[tuple[float, float, float]], exponent: float, grid: int):
    """Best position for these readings: (misfit, x, y, mirror position or None)."""
    xs, ys = [p[0] for p in placed], [p[1] for p in placed]
    span = max(max(xs) - min(xs), max(ys) - min(ys))
    margin = span  # look well beyond the sensors, to recognise a transmitter outside them
    x0, x1, y0, y1 = min(xs) - margin, max(xs) + margin, min(ys) - margin, max(ys) + margin
    cells = []
    for i in range(grid + 1):
        for j in range(grid + 1):
            x, y = x0 + (x1 - x0) * i / grid, y0 + (y1 - y0) * j / grid
            cells.append((_misfit(x, y, placed, exponent)[0], x, y))
    best = min(cells)[0]
    # Strength ratios alone leave two candidate positions whenever the sensors
    # lie on a common circle, which three sensors always do and a rectangle of
    # four does: a point inside the circle and its mirror image outside. The
    # power limits rule one out when the two are far apart; otherwise the one
    # nearer the sensors is taken, on the grounds that they were placed around
    # what is being watched, and the other is reported as an alternative.
    cx, cy = sum(xs) / len(xs), sum(ys) / len(ys)
    good = [c for c in cells if c[0] <= best + _TIE]
    err, bx, by = min(good, key=lambda c: math.hypot(c[1] - cx, c[2] - cy))
    far = max(good, key=lambda c: math.hypot(c[1] - bx, c[2] - by))
    mirror = (far[1], far[2]) if math.hypot(far[1] - bx, far[2] - by) > span else None
    return err, bx, by, mirror


def _collinear(points: list[tuple[float, float, float]]) -> bool:
    (ax, ay, _), rest = points[0], points[1:]
    bx, by, _ = max(rest, key=lambda p: math.hypot(p[0] - ax, p[1] - ay))
    length = math.hypot(bx - ax, by - ay)
    if length == 0:
        return True
    off = max(abs((bx - ax) * (ay - py) - (ax - px) * (by - ay)) / length for px, py, _ in points)
    return off < 0.05 * length
