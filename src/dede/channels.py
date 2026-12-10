"""Channel scheduler: decides which frequency the radio should be on.

Pure logic with injected time, so it is testable without a radio. Hops
through a list with a fixed dwell; ``pursue`` holds the current frequency
while an incident is active there so the rest of it is not missed.
"""

from __future__ import annotations


class Scheduler:
    def __init__(self, freqs: list[int], dwell: float = 0.25, hold: float = 10.0) -> None:
        if not freqs:
            raise ValueError("no frequencies to scan")
        self.freqs = list(freqs)
        self.dwell = dwell
        self.hold = hold
        self._idx = -1
        self._next_at = 0.0
        self._hold_until = 0.0

    def tick(self, now: float) -> int | None:
        """Return the frequency to tune to now, or None to stay put."""
        if now < self._hold_until or now < self._next_at:
            return None
        self._idx = (self._idx + 1) % len(self.freqs)
        self._next_at = now + self.dwell
        return self.freqs[self._idx]

    def settled(self, now: float) -> None:
        """The radio finished retuning at ``now``; the dwell starts here.

        Retuning can take a large part of a dwell period, so without this the
        radio would spend most of its time switching rather than listening.
        """
        self._next_at = now + self.dwell

    def pursue(self, now: float) -> None:
        """Stay on the current frequency for ``hold`` seconds from now."""
        self._hold_until = now + self.hold

    def holding(self, now: float) -> bool:
        return now < self._hold_until

    def remove(self, freq: int) -> None:
        """Drop a frequency the radio refused. The last one is never removed."""
        if freq in self.freqs and len(self.freqs) > 1:
            pos = self.freqs.index(freq)
            self.freqs.remove(freq)
            if pos <= self._idx:
                self._idx -= 1
