#!/usr/bin/env python3
"""Use the installed desktop app in the clean-room machine like a person:
controls are found by their accessible names (scripts/gui-tour.py), so a
change of the layout does not matter and a control without a name fails.

  gui.py start                 open the app and wait for its window
  gui.py STEP [STEP ...]       with the app that is running:
      click=NAME[#N]           the N-th control of that name (from 0)
      near=TEXT|NAME           the control NAME in the row that shows TEXT
      see=TEXT[@SECONDS]       wait for the text
      type=TEXT   key=KEY      shot=FILE.png is left to the caller
"""
import importlib.util
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tour", str(Path(__file__).with_name("gui-tour.py")))
tour = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tour)


class Installed(tour.Gui):
    """The app as it was installed, started here and used from many calls."""

    def __init__(self):
        import gi
        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi
        self.A, self.height = Atspi, 820
        pid = subprocess.run(["pgrep", "-u", str(os.getuid()), "-x", "lablink-gui"], capture_output=True, text=True).stdout.split()
        self.p = SimpleNamespace(pid=int(pid[0]))
        self.win = subprocess.run(["xdotool", "search", "--name", "^LabLink$"], capture_output=True, text=True).stdout.split()[-1]
        subprocess.run(["xdotool", "windowfocus", "--sync", self.win], check=True)

    def shot(self, name, park=True):
        """Pictures are taken from outside."""

    def near(self, text, name):
        def hit():
            row = self.find(text, exact=False)
            all_ = [self.find(name, i) for i in range(8)]
            all_ = [e for e in all_ if e]
            if not row or not all_:
                return None
            e = min(all_, key=lambda e: abs(e.y + e.height / 2 - row.y - row.height / 2))
            return e if abs(e.y - row.y) < 60 else None
        e = self.until(hit, 20, f"'{name}' beside '{text}'; there are {sorted({t for _, t in self.names() if t})}")
        self.x("mousemove", e.x + e.width // 2, e.y + e.height // 2)
        time.sleep(0.1)
        self.x("click", 1)
        time.sleep(0.6)


def start():
    subprocess.run(["gdbus", "call", "--session", "--dest", "org.a11y.Bus", "--object-path", "/org/a11y/bus", "--method",
                    "org.freedesktop.DBus.Properties.Set", "org.a11y.Status", "IsEnabled", "<true>"], check=True, stdout=subprocess.DEVNULL)
    subprocess.Popen(["lablink-gui"], env=dict(os.environ, LIBGL_ALWAYS_SOFTWARE="1"), stdin=subprocess.DEVNULL,
                     stdout=open("/tmp/gui.log", "w"), stderr=subprocess.STDOUT, start_new_session=True)
    end = time.time() + 40
    while time.time() < end:
        w = subprocess.run(["xdotool", "search", "--name", "^LabLink$"], capture_output=True, text=True).stdout.split()
        if w:
            subprocess.run(["xdotool", "windowmove", w[-1], "0", "0"], check=True)
            subprocess.run(["xdotool", "windowsize", w[-1], "1160", "820"], check=True)
            time.sleep(1.5)
            return
        time.sleep(0.5)
    sys.exit("no window: " + Path("/tmp/gui.log").read_text()[-800:])


if sys.argv[1:] == ["start"]:
    start()
else:
    g = Installed()
    for step in sys.argv[1:]:
        what, _, arg = step.partition("=")
        if what == "click":
            name, _, n = arg.partition("#")
            g.click(name, int(n or 0), seconds=25)
        elif what == "near":
            g.near(*arg.split("|"))
        elif what == "see":
            text, _, s = arg.partition("@")
            g.see(text, float(s or 20))
        elif what == "type":
            g.type(arg)
        elif what == "key":
            g.key(arg)
        else:
            sys.exit(f"unknown step {step}")
