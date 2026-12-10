"""The one-command launcher, without starting anything as root."""

import os
import subprocess
import sys
import time
import types

from dede import launch
from dede.sensor import watch


def test_sensor_options_pass_through_and_the_launcher_picks_the_socket():
    which = {"env": "/usr/bin/env"}.get
    cmd = launch.sensor_command("sudo", ["--iface", "wlan0", "--name", "office", "--trust", "home"],
                                "/run/user/1000/dede/events.sock", "/run/user/1000/dede/stop", 4242,
                                python="/usr/bin/python3", which=which)
    assert cmd[:2] == ["sudo", "/usr/bin/env"] and cmd[2].startswith("PYTHONPATH=")
    assert os.path.isdir(os.path.join(cmd[2].split("=", 1)[1], "dede"))  # where this package lives
    assert cmd[3:7] == ["PYTHONUNBUFFERED=1", "/usr/bin/python3", "-m", "dede.sensor"]
    assert cmd[7:13] == ["--socket", "/run/user/1000/dede/events.sock", "--parent", "4242",
                         "--stop-file", "/run/user/1000/dede/stop"]
    assert cmd[13:] == ["--iface", "wlan0", "--name", "office", "--trust", "home"]


def test_password_in_the_terminal_or_a_desktop_window():
    has = {"pkexec": "/usr/bin/pkexec"}.get
    assert launch.elevation("auto", interactive=True, which=has) == "sudo"
    assert launch.elevation("auto", interactive=False, which=has) == "pkexec"
    assert launch.elevation("auto", interactive=False, which=lambda _n: None) == "sudo"
    assert launch.elevation("pkexec", interactive=True, which=has) == "pkexec"


def test_run_dir_is_private(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    path = launch.run_dir()
    assert path == str(tmp_path / "dede") and oct(os.stat(path).st_mode & 0o777) == "0o700"


def test_launcher_refuses_to_pick_the_socket_twice():
    out = subprocess.run([sys.executable, "-m", "dede", "--socket", "/tmp/x"], capture_output=True, text=True,
                         env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)})
    assert out.returncode == 2 and "--socket is chosen by dede" in out.stderr


def test_sensor_stops_when_its_launcher_exits_or_asks(tmp_path):
    parent = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])
    sensor = types.SimpleNamespace(stop=False)
    start = time.monotonic()
    watch(sensor, parent.pid, None, poll=0.05)
    parent.wait()
    assert sensor.stop and time.monotonic() - start < 3

    stop_file = tmp_path / "stop"
    sensor = types.SimpleNamespace(stop=False)
    import threading
    threading.Timer(0.2, stop_file.touch).start()
    watch(sensor, os.getpid(), str(stop_file), poll=0.05)  # this process stays alive: only the file stops it
    assert sensor.stop


def test_gone_parent_stops_at_once():
    sensor = types.SimpleNamespace(stop=False)
    watch(sensor, 2 ** 22 + 12345, None, poll=0.05)  # no such process
    assert sensor.stop


def test_sensor_gets_no_terminal_so_sudo_leaves_it_alone(tmp_path):
    """Given the terminal, sudo runs the sensor in a pty and puts the terminal
    in raw mode (Ctrl+C stops working). The sensor must get no terminal at all,
    and both its output streams must still reach the log."""
    code = ("import os, sys; print('stdin', os.readlink('/proc/self/fd/0')); "
            "print('stdout tty', os.isatty(1)); print('problem', file=sys.stderr)")
    sensor = launch.SensorProcess([sys.executable, "-c", code], str(tmp_path / "stop"), str(tmp_path / "log"))
    sensor.proc.wait(timeout=10)
    sensor._reader.join(timeout=5)
    assert sorted(sensor.lines) == ["problem", "stdin /dev/null", "stdout tty False"]
    assert "problem" in (tmp_path / "log").read_text()
