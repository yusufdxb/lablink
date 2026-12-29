#!/usr/bin/env python3
"""ROS Connect in the desktop app, used like a person would, against a
private lablinkd and a simulated robot (see isolated.py). Controls are found
by their accessible names (scripts/gui-tour.py). What happened is read from
`lablink ros status`, never from the screen alone.

  xvfb-run -a -s '-noreset -screen 0 1400x1000x24' dbus-run-session -- \\
    python3 tests/ros-harness/gui.py --bin target/debug --out /tmp/ros-gui
"""
import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from isolated import HostWorld  # noqa: E402
from run import CYC, sh  # noqa: E402

spec = importlib.util.spec_from_file_location("tour", HERE.parents[1] / "scripts/gui-tour.py")
tour = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tour)


def drive(binary, env, out, clicks):
    """Open the app and click `name@x,y[+seconds]` steps, one shot each."""
    from PIL import ImageGrab
    env = dict(env, DISPLAY=os.environ["DISPLAY"], LIBGL_ALWAYS_SOFTWARE="1", WINIT_UNIX_BACKEND="x11")
    env.pop("WAYLAND_DISPLAY", None)
    g = subprocess.Popen([binary], env=env, stdout=open(out / "gui.log", "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(60):
            win = subprocess.run(["xdotool", "search", "--name", "LabLink"], capture_output=True, text=True).stdout.split()
            if win:
                break
            time.sleep(0.5)
        sh("xdotool", "windowmove", win[-1], "0", "0"); sh("xdotool", "windowsize", win[-1], "1280", "900"); time.sleep(2)

        def shot(n):
            time.sleep(0.8); ImageGrab.grab(xdisplay=os.environ["DISPLAY"]).save(out / f"{n}.png")
        shot("00-start")
        for step in filter(None, (clicks or "").split(";")):
            n, pos = step.split("@"); wait = 0
            if "+" in pos:
                pos, wait = pos.split("+")
            if pos != "-":
                x, y = pos.split(",")
                sh("xdotool", "mousemove", x, y); time.sleep(0.3); sh("xdotool", "click", "1")
            time.sleep(0.8 + float(wait)); shot(n)
    finally:
        g.terminate(); g.wait(10)


def main():
    a = argparse.ArgumentParser(); a.add_argument("--bin", required=True); a.add_argument("--out", required=True)
    a.add_argument("--robot", default="humble")
    a = a.parse_args(); out = Path(a.out).resolve(); out.mkdir(parents=True, exist_ok=True)
    b = str(Path(a.bin).resolve())
    with tempfile.TemporaryDirectory(prefix="llros-") as t, HostWorld(a.robot, b, t) as w:
        pid = w.node(f"ROS_DOMAIN_ID={w.domain} RMW_IMPLEMENTATION={CYC}")
        status = lambda: next(iter(w.ros("status")["connections"]), None)
        w.dir, w.env = Path(t), dict(w.env, LIBGL_ALWAYS_SOFTWARE="1")
        w.env.pop("WAYLAND_DISPLAY", None)
        (w.dir / "bin").mkdir(mode=0o700)
        for name in ("lablink", "lablink-gui"):
            shutil.copy(f"{b}/{name}", w.dir / "bin" / name)
        g = tour.Gui(w, out)
        try:
            g.key("ctrl+3")
            g.see("Connection mode")
            g.see("Automatic", 40)
            g.until(lambda: g.enabled("Connect"), 40, "a robot that can be connected")
            assert status() is None, "connected before anybody asked"
            g.click("Connect")
            g.until(lambda: any(x in n for _, n in g.names() for x in ("Connected", "Needs your approval", "Could not")), 90, "a result")
            s = status()
            print("automatic:", s["state"], s["transport"], [n for n in s["needs"]])
            g.shot("ros-1-automatic")
            assert s["state"] in ("connected", "limited"), s
            g.see("Available topics", 20)
            g.see("/chatter", 60)
            print("topics shown:", sorted({n for _, n in g.names() if n.startswith("/")})[:12])
            g.shot("ros-2-topics")
            # A relay is not used until the person allows it.
            g.see("Not limited")
            g.click("Limit\u2026")
            g.click("Use the secure relay")
            g.see("Use a secure relay?", 90)
            s = status()
            assert not s["transport"]["bridge_active"] and not s["send"], s
            g.shot("ros-3-authorize")
            g.click("Allow for 8 hours")
            g.see("Secure relay over SSH", 90)
            s = status()
            print("relay:", s["state"], s["transport"]["effective"], "to the robot:", s["send"])
            assert s["transport"]["effective"] == "relay" and s["send"] == [], s
            g.see("/chatter", 60)
            g.shot("ros-4-relay")
            # One topic is allowed to the robot, by name and with a confirmation.
            g.click("Allow\u2026")
            g.click("Topics to the robot")
            g.type("/from_ws")
            g.click("I know what these topics do, and it is safe for the robot to act on them.")
            g.click("Allow and connect")
            g.until(lambda: (status() or {}).get("send") == ["/from_ws"] and status()["transport"]["commands"] == "named-topics", 90, "the named topic")
            g.see("The relay carries one topic: /from_ws", 60)
            g.shot("ros-6-named")
            # A direct connection cannot keep that: it is a decision of its own.
            g.click("Advanced connection settings")
            for answer in ("Keep the limit", "Connect without limit"):
                g.click("Direct network only")
                g.scroll(-60)
                g.click("Connect with this mode")
                g.see("Give up the limit on commands?")
                s = status()
                assert s["transport"]["effective"] == "relay" and s["send"] == ["/from_ws"], s
                g.click(answer)
            g.until(lambda: (status() or {}).get("transport", {}).get("commands") == "not-limited", 90, "a direct connection")
            s = status()
            print("direct again:", s["transport"]["effective"], "to the robot:", s["send"], "relay:", s["transport"]["bridge_active"])
            assert s["send"] == [] and not s["transport"]["bridge_active"], s
            g.see("Not limited", 60)
            g.scroll(-60)
            g.click("Disconnect")
            g.see("Disconnect ROS?")
            g.click("Disconnect", 1)
            g.until(lambda: status() is None, 60, "the end of the connection")
            g.shot("ros-5-disconnected")
        finally:
            g.close()
        assert w.pid() == pid, "the robot's node was restarted"
        left = sh("bash", "-c", f"grep -lz '^HOME={t}$' /proc/[0-9]*/environ 2>/dev/null | cut -d/ -f3 | xargs -r ps -o args= -p | grep ros2 || true").stdout
        assert not left, f"left behind: {left}"
        print("robot node untouched; nothing left behind; disconnected; passed")


if __name__ == "__main__":
    main()
