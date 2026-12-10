"""Event wire format: one JSON object per line.

Events are plain dicts so the sensor, replay CLI and tray share one schema
without a conversion layer. See ``detectors/flood.py`` for the deauth fields.
"""

from __future__ import annotations

import json

SEVERITIES = ("info", "suspicious", "attack")


def encode(event: dict) -> str:
    return json.dumps(event, separators=(",", ":"))


def decode(line: str) -> dict:
    return json.loads(line)


def at_least(event: dict, minimum: str) -> bool:
    return SEVERITIES.index(event["severity"]) >= SEVERITIES.index(minimum)
