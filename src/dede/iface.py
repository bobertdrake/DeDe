"""Wireless interface control through the ``iw`` and ``ip`` tools."""

from __future__ import annotations

import os
import re
import subprocess
import time

_FREQ_RE = re.compile(r"\*\s+(\d+)(?:\.\d+)?\s+MHz\s+\[\d+\](.*)")


class IfaceError(RuntimeError):
    pass


def _run(*cmd: str) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise IfaceError(f"{' '.join(cmd)}: {exc}") from exc
    if proc.returncode != 0:
        raise IfaceError(f"{' '.join(cmd)}: {proc.stderr.strip() or 'failed'}")
    return proc.stdout


def parse_iw_dev(output: str) -> list[dict]:
    """Parse ``iw dev`` into [{"phy", "iface", "type"}, ...]."""
    found: list[dict] = []
    phy = None
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("phy#"):
            phy = "phy" + line[4:]
        elif line.startswith("Interface "):
            found.append({"phy": phy, "iface": line.split()[1], "type": None})
        elif line.startswith("type ") and found:
            found[-1]["type"] = line.split()[1]
    return found


def parse_frequencies(phy_info: str) -> list[int]:
    """Usable frequencies (MHz) from ``iw phy <phy> info``.

    Channels marked "no IR" or "radar detection" are kept: those limits apply
    to transmitting, and the sensor only listens.
    """
    freqs = []
    for line in phy_info.splitlines():
        match = _FREQ_RE.search(line)
        if match and "disabled" not in match.group(2):
            freqs.append(int(match.group(1)))
    return sorted(set(freqs))


def list_interfaces() -> list[dict]:
    return parse_iw_dev(_run("iw", "dev"))


def supported_frequencies(phy: str) -> list[int]:
    return parse_frequencies(_run("iw", "phy", phy, "info"))


def set_nm_managed(iface: str, managed: bool) -> bool:
    """Tell NetworkManager to release (or take back) an interface.

    Without this NetworkManager pulls the adapter back out of monitor mode to
    reconnect it. Returns False when NetworkManager is absent or refuses; the
    setting is runtime-only and does not survive a reboot.
    """
    try:
        _run("nmcli", "device", "set", iface, "managed", "yes" if managed else "no")
    except IfaceError:
        return False
    return True


def nm_connect(iface: str, wait: int = 15) -> bool:
    """Ask NetworkManager to connect a device with whatever profile it has for
    it. Returns whether it connected within ``wait`` seconds.

    NetworkManager refuses while the device is still "unavailable" (it has just
    been handed back and wpa_supplicant is not attached yet), so wait for that.
    """
    for _ in range(20):
        if (nm_state(iface) or 0) >= 30:
            break
        time.sleep(0.5)
    try:
        subprocess.run(("nmcli", "-w", str(wait), "device", "connect", iface),
                       capture_output=True, text=True, timeout=wait + 5)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return nm_state(iface) == 100


def nm_state(iface: str) -> int | None:
    """NetworkManager's state number for a device: 30 disconnected, 40-90
    connecting, 100 connected. None when it cannot be read."""
    try:
        out = _run("nmcli", "-t", "-f", "GENERAL.STATE", "device", "show", iface)
    except IfaceError:
        return None
    match = re.search(r"GENERAL\.STATE:(\d+)", out)
    return int(match.group(1)) if match else None


def set_monitor(iface: str, flags: tuple[str, ...] = ("otherbss",), tune: int | None = None,
                cycles: int = 1) -> bool:
    """Put an interface into monitor mode. Returns whether the driver accepted
    the monitor flags.

    The interface is brought up and taken down ``cycles`` times, tuned to
    ``tune`` MHz each time, before the flags are set and it comes up for good.
    That looks redundant and is not: measured on mt7921u with kernel 7.2
    (tools/unicast_probe.py), a single bring-up leaves the driver delivering
    nothing, while tuning during two warm-up cycles gets it delivering both
    broadcast and unicast frames.
    """
    _run("ip", "link", "set", iface, "down")
    _run("iw", "dev", iface, "set", "type", "monitor")
    for _ in range(cycles):
        _run("ip", "link", "set", iface, "up")
        if tune is not None:
            _run("iw", "dev", iface, "set", "freq", str(tune))
            time.sleep(0.5)
        _run("ip", "link", "set", iface, "down")
    accepted = True
    try:
        _run("iw", "dev", iface, "set", "monitor", *flags)
    except IfaceError:
        accepted = False  # drivers that don't take the flags generally don't need them
    _run("ip", "link", "set", iface, "up")
    return accepted


def add_monitor_vif(iface: str, phy: str, mon: str, flags: tuple[str, ...] = ()) -> None:
    """Park ``iface`` as a downed managed interface and capture on a second,
    monitor-only interface ``mon`` instead."""
    _run("ip", "link", "set", iface, "down")
    _run("iw", "dev", iface, "set", "type", "managed")
    extra = ("flags", *flags) if flags else ()
    _run("iw", "phy", phy, "interface", "add", mon, "type", "monitor", *extra)
    _run("ip", "link", "set", mon, "up")


def reload_driver(iface: str, wait: float = 15.0) -> tuple[str, str]:
    """Unload and reload the kernel driver behind an interface.

    Returns the (interface, phy) names the adapter comes back with; the phy
    number always changes. This resets the driver's state completely, which on
    mt7921u is the only thing found to restore capture of unicast frames once
    it has stopped. Every adapter using the same driver is reset with it.
    """
    device = os.path.realpath(f"/sys/class/net/{iface}/device")
    module = os.path.basename(os.path.realpath(os.path.join(device, "driver", "module")))
    if not module or module == "module":
        raise IfaceError(f"cannot tell which driver {iface} uses")
    _run("modprobe", "-r", module)
    _run("modprobe", module)
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            names = sorted(os.listdir(os.path.join(device, "net")))
        except OSError:
            names = []
        for name in names:
            try:
                with open(f"/sys/class/net/{name}/phy80211/name") as fh:
                    return name, fh.read().strip()
            except OSError:
                continue
        time.sleep(0.5)
    raise IfaceError(f"{iface} did not come back after reloading {module}")


def cycle(iface: str) -> None:
    """Take an interface down and bring it straight back up."""
    _run("ip", "link", "set", iface, "down")
    _run("ip", "link", "set", iface, "up")


def del_interface(iface: str) -> None:
    _run("iw", "dev", iface, "del")


def set_managed(iface: str) -> None:
    _run("ip", "link", "set", iface, "down")
    _run("iw", "dev", iface, "set", "type", "managed")


def rx_packets(iface: str) -> int:
    """The driver's own count of frames received on an interface."""
    try:
        with open(f"/sys/class/net/{iface}/statistics/rx_packets") as fh:
            return int(fh.read())
    except (OSError, ValueError) as exc:
        raise IfaceError(f"cannot read receive counter of {iface}: {exc}") from exc


def claim(iface: str):
    """Take exclusive use of an adapter for this process, or raise.

    Two programs reconfiguring one adapter undo each other's work, and the one
    that exits first hands the adapter back to NetworkManager under the other.
    The returned file must be kept open; the claim ends when the process does.
    """
    import fcntl

    path = f"/run/lock/dede-{iface}.lock"
    try:
        handle = open(path, "w")
    except OSError as exc:
        raise IfaceError(f"cannot create {path}: {exc}") from exc
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        raise IfaceError(f"{iface} is already in use by another dede sensor or probe; "
                         f"stop that one first") from None
    return handle


def set_frequency(iface: str, freq: int) -> None:
    _run("iw", "dev", iface, "set", "freq", str(freq))


def band_of(freq: int) -> str:
    if freq < 3000:
        return "2.4"
    return "5" if freq < 5950 else "6"
