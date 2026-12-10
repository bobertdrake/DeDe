"""Start DeDe with one command: the sensor and the dashboard.

    dede [--iface wlan0] [--name office] [--trust NETWORK] ...

Run it as yourself, not with sudo. The sensor needs root to listen on the
adapter, so DeDe asks for your password once (in the terminal, or in a
desktop password window when there is no terminal) and runs only the sensor
as root. The dashboard runs as you. Quitting the dashboard stops the sensor,
which hands the adapter back to NetworkManager.

Every option not listed below is passed to the sensor; see dede-sensor --help.
"""

from __future__ import annotations

import argparse
import collections
import os
import shutil
import subprocess
import sys
import threading
import time

_STOP_WAIT = 20.0  # seconds to let the sensor hand the adapter back


def run_dir() -> str:
    """A private directory for this user's socket and stop file."""
    base = os.environ.get("XDG_RUNTIME_DIR")
    path = os.path.join(base, "dede") if base and os.path.isdir(base) else f"/tmp/dede-{os.getuid()}"
    os.makedirs(path, mode=0o700, exist_ok=True)
    if os.stat(path).st_uid != os.getuid():
        raise RuntimeError(f"{path} belongs to someone else; refusing to use it")
    return path


def log_path() -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    os.makedirs(os.path.join(base, "dede"), exist_ok=True)
    return os.path.join(base, "dede", "sensor.log")


def elevation(choice: str, interactive: bool, which=shutil.which) -> str:
    """How to get root for the sensor: sudo in a terminal, a desktop password
    window (pkexec) without one."""
    if choice != "auto":
        return choice
    if not interactive and which("pkexec"):
        return "pkexec"
    return "sudo"


def sensor_command(how: str, sensor_args: list[str], sock: str, stop_file: str, parent: int,
                   python: str = sys.executable, which=shutil.which) -> list[str]:
    """The command line that starts the sensor as root."""
    package_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    inner = [which("env") or "/usr/bin/env", f"PYTHONPATH={package_root}", "PYTHONUNBUFFERED=1", python, "-m", "dede.sensor",
             "--socket", sock, "--parent", str(parent), "--stop-file", stop_file, *sensor_args]
    return [how, *inner]


class SensorProcess:
    """The root sensor, its output, and asking it to stop."""

    def __init__(self, command: list[str], stop_file: str, log_file: str) -> None:
        self.stop_file = stop_file
        self.lines: collections.deque[str] = collections.deque(maxlen=20)
        self._log = open(log_file, "a", encoding="utf-8")  # noqa: SIM115 - closed in wait()
        self._log.write(f"\n--- {time.strftime('%Y-%m-%d %H:%M:%S')} {' '.join(command)}\n")
        # No terminal for the sensor: given the terminal as its input or output,
        # sudo (with use_pty, the default since 1.9.14) runs it in a pty of its
        # own and puts the terminal in raw mode, which stops Ctrl+C from
        # working and garbles the lines printed. A password, if sudo still
        # needs one, is read from /dev/tty regardless.
        self.proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        for line in self.proc.stdout:
            line = line.rstrip("\n")
            self.lines.append(line)
            try:
                print(line, file=sys.stderr, flush=True)
            except (OSError, ValueError):
                pass
            self._log.write(line + "\n")
            self._log.flush()

    @property
    def running(self) -> bool:
        return self.proc.poll() is None

    @property
    def listening(self) -> bool:
        return any("listening on" in line for line in self.lines)

    def last_problem(self) -> str:
        for line in reversed(self.lines):
            if line.strip():
                return line.removeprefix("dede-sensor: ")
        return f"it exited with code {self.proc.returncode}"

    def stop(self, wait: float = _STOP_WAIT) -> None:
        """Ask the sensor to stop and wait while it gives the adapter back."""
        if self.running:
            with open(self.stop_file, "w"):
                pass
            try:
                self.proc.wait(wait)
            except subprocess.TimeoutExpired:
                pass  # it also stops by itself once this process has exited
        self._reader.join(timeout=2)
        self._log.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dede", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    parser.add_argument("--hide", action="store_true", help="start in the tray without opening the window")
    parser.add_argument("--no-record", action="store_true",
                        help="keep nothing between runs: no incident database, profiles or reports")
    parser.add_argument("--elevate", choices=("auto", "sudo", "pkexec"), default="auto",
                        help="how to get root for the sensor (default: sudo in a terminal, "
                             "a password window otherwise)")
    args, sensor_args = parser.parse_known_args(argv)
    if "--socket" in sensor_args:
        parser.error("--socket is chosen by dede; run dede-sensor and dede-tray separately to pick one")

    if os.geteuid() == 0:
        print("dede: run this as yourself, without sudo. It asks for the password for the sensor only; "
              "the dashboard should not run as root.", file=sys.stderr)
        return 2

    here = run_dir()
    sock = os.path.join(here, "events.sock")
    stop_file = os.path.join(here, "stop")
    if os.path.exists(stop_file):
        os.unlink(stop_file)
    how = elevation(args.elevate, sys.stdin.isatty())
    if how == "sudo":
        print("dede: the sensor needs root to listen on the adapter.", file=sys.stderr)
        if subprocess.run(["sudo", "-v"]).returncode != 0:
            print("dede: could not get root; nothing started", file=sys.stderr)
            return 1
    elif not shutil.which(how):
        print(f"dede: {how} is not installed; try --elevate sudo from a terminal", file=sys.stderr)
        return 1

    sensor = SensorProcess(sensor_command(how, sensor_args, sock, stop_file, os.getpid()), stop_file, log_path())
    try:
        return _dashboard(sensor, sock, args)
    finally:
        sensor.stop()


def _dashboard(sensor: SensorProcess, sock: str, args) -> int:
    import signal

    from PyQt6.QtCore import QTimer
    from PyQt6.QtWidgets import QApplication, QSystemTrayIcon

    from .intel.recorder import Recorder
    from .intel.store import Store
    from .tray.app import TrayApp

    app = QApplication(sys.argv[:1])
    app.setApplicationName("DeDe")
    app.setQuitOnLastWindowClosed(False)
    # Ctrl+C in the terminal reaches the sensor too, which then stops itself.
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    recorder = None
    if not args.no_record:
        try:
            recorder = Recorder(Store())
        except Exception as exc:  # noqa: BLE001 - run without history rather than not at all
            print(f"dede: not keeping incidents between runs: {exc}", file=sys.stderr)
    tray = TrayApp([sock], recorder)
    tray.waiting = "Starting the sensor: checking that the adapter can hear (5 to 40 seconds)."
    tray._refresh_state()

    reported = []

    def check() -> None:
        if sensor.running or reported:
            return
        reported.append(True)
        problem = sensor.last_problem()
        tray.waiting = f"The sensor stopped: {problem}"
        tray.window.note.setText(f"Sensor log: {log_path()}")
        tray._refresh_state()
        tray.tray.showMessage("DeDe: the sensor stopped", problem, QSystemTrayIcon.MessageIcon.Warning, 10_000)

    timer = QTimer()
    timer.setInterval(1000)
    timer.timeout.connect(check)
    timer.start()
    if not args.hide or not QSystemTrayIcon.isSystemTrayAvailable():
        tray.show_window()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
