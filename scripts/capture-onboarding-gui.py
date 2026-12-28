#!/usr/bin/env python3
"""Exercise the actual development GUI against disposable localhost fixtures.
No production daemon/config, lab device, password or terminal keystroke capture.
Run: xvfb-run -a -s '-noreset -screen 0 1280x900x24' dbus-run-session -- \
  python3 scripts/capture-onboarding-gui.py
Requires Pillow, xdotool and python3-gi with Atspi. Saves actual screenshots under docs/onboarding.
"""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
import time
from PIL import ImageGrab

spec = importlib.util.spec_from_file_location("terminal_fixtures", Path(__file__).with_name("test-onboarding-terminal.py"))
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
ROOT = Path(__file__).resolve().parents[1]
OUT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "docs/onboarding/screenshots"
OUT.mkdir(parents=True, exist_ok=True)
# The fixture daemon reports this build's version, so the GUI does not refuse
# commands as it would for an outdated daemon.
VERSION = next(l.split('"')[1] for l in (ROOT / "Cargo.toml").read_text().splitlines() if l.startswith("version ="))


class GuiFixture(fixtures.Fixture):
    def __init__(self):
        self.device = None
        self.confirmed = False
        super().__init__()
        authorized = self.real_server()
        with authorized.open("a") as f:
            f.write(self.key.with_suffix(".pub").read_text())
        self.env.update(LABLINK_CONFIG=str(self.dir / "config.yaml"),
                        LABLINK_STATE_DIR=str(self.dir / "state"))
        fixtures.write(self.dir / "config.yaml", "sites:\n  - id: home\n    name: Home\n  - id: lab\n    name: Lab\n")

    def sites(self):
        return [dict(id=i, name=n, state=s, confidence="high" if s == "active" else "none",
                     selected_by="auto", auto_detect=True, evidence=[], networks=[], devices=dict(total=0, green=0, yellow=0, red=0, gray=0))
                for i, n, s in [("home", "Home", "active"), ("lab", "Lab", "away")]]

    def host_record(self):
        return dict(ip="127.0.0.1", site="home", mac=None, hostname="Local test fixture", network_name="Disposable localhost",
                    interface="lo", sources=["test fixture"], ssh_port="open", fingerprints=[],
                    matched_device=self.device["id"] if self.device else None, note="No lab hardware", first_seen_ms_ago=0, last_seen_ms_ago=0)

    def serve(self):
        while not self.stop:
            try:
                conn, _ = self.listener.accept()
            except fixtures.socket.timeout:
                continue
            except OSError:
                break
            with conn:
                f = conn.makefile("rwb")
                try:
                    req = json.loads(f.readline())
                    self.calls.append(req)
                    result = self.response(req)
                    f.write((json.dumps(dict(ok=True, result=result)) + "\n").encode())
                    f.flush()
                except (BrokenPipeError, OSError):
                    pass

    def response(self, req):
        method, p = req["method"], req.get("params", {})
        if method == "ping":
            return dict(protocol_version=1, version=VERSION, pid=os.getpid(), uptime_s=1)
        if method == "status":
            return dict(schema_version=1, daemon=dict(version=VERSION, pid=os.getpid(), uptime_s=1),
                        devices=[self.device] if self.device else [], sites=self.sites(), site_mode=dict(mode="auto"))
        if method == "sites":
            return dict(schema_version=1, mode=dict(mode="auto"), sites=self.sites(), signals=dict(attached=[], gateways=[], ssids=[]))
        if method == "discovered":
            return dict(discovered=[self.host_record()])
        if method == "adopt":
            self.device = dict(name=p["name"], id=f"home/{p['name']}", site="home", site_name="Home", site_state="active",
                               color="yellow", ip="127.0.0.1", discovery="located", network="online", ssh_port="open", ssh_auth="unknown",
                               identity="unverified", latency_ms=1, last_seen_ms=1, username=p["username"], interface="lo", network_name="Fixture",
                               monitoring=True, reasons=[], services=[])
            self.resolve.update(id=self.device["id"], name=p["name"], ssh_host=p["name"], username=p["username"])
            return self.device
        if method == "trust":
            self.confirmed = bool(p.get("confirm")) or self.confirmed
            k = dict(key_type="ssh-ed25519", fingerprint=self.plan["fingerprints"][0], source="test fixture")
            return dict(schema_version=1, device=p["device"], ip="127.0.0.1", action="pinned" if p.get("confirm") else "preview",
                        scanned=[k], pinned_before=[], pinned_now=[k] if self.confirmed else [])
        if method == "resolve":
            return self.resolve
        if method == "set":
            c = p["changes"]
            if self.device:
                if c.get("username"):
                    self.device["username"] = c["username"]
                if c.get("identity_file"):
                    self.device.update(identity="verified", ssh_auth="ok", color="green")
                if c.get("label"):
                    self.device["label"] = c["label"]
            return self.device or {}
        return {}


def action(*args):
    subprocess.run(["xdotool", *map(str, args)], check=True)
    time.sleep(0.25)


def click(x, y):
    action("mousemove", x, y, "click", 1)


def shot(name):
    time.sleep(0.8)
    # Only the LabLink window, not the empty root window around it.
    g = dict(kv.split("=", 1) for kv in subprocess.check_output(
        ["xdotool", "getwindowgeometry", "--shell", window], text=True).split())
    x, y, w, h = (int(g[k]) for k in ("X", "Y", "WIDTH", "HEIGHT"))
    ImageGrab.grab(bbox=(x, y, x + w, y + h), xdisplay=os.environ["DISPLAY"]).save(OUT / name)
    print(OUT / name, flush=True)


spec = importlib.util.spec_from_file_location("tour", ROOT / "scripts/gui-tour.py")
tour = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tour)
import shutil

f = GuiFixture()
for name in ("lablink", "lablink-gui"):
    shutil.copy(Path(os.environ.get("LABLINK_BIN_DIR", ROOT / "target/debug")) / name, f.bin / name)
f.env.pop("WAYLAND_DISPLAY", None)
f.env["TERMINAL"] = "gnome-terminal"
g = tour.Gui(f, OUT)
try:
    # Controls are found by their accessible names (see gui-tour.py).
    g.key("ctrl+2")
    g.see("Local test fixture")
    g.shot("01-discovered")
    g.click("Connect")
    g.see("Connect a device")
    g.shot("02-details")  # before the login name of whoever runs this is in it
    g.click("SSH username")
    g.type(f.plan["username"])
    g.click("Continue")
    # The fingerprint comes independently from the fixture's local
    # ssh-keygen result, rather than the daemon's displayed claim.
    g.see(f.plan["fingerprints"][0])
    g.shot("03-identity")
    assert not f.confirmed
    g.click("I compared every fingerprint above with the device itself.")
    g.click("Trust this device")
    fixtures.wait_for(lambda: f.confirmed)
    g.see("Set up your login")
    g.click("Use my existing key")
    if not g.find("Private key"):
        g.click("Use another key file")
    g.click("Private key")
    g.key("ctrl+a")
    g.type(str(f.key))
    g.shot("04-authentication")
    g.click("Open terminal")
    fixtures.wait_for(lambda: f.device and f.device["identity"] == "verified", seconds=60)
    g.see("The login works", 30)
    g.x("windowfocus", g.win)
    g.click("Name", 1)
    g.type("Home test workstation")
    g.shot("05-name")
    g.click("Save device")
    fixtures.wait_for(lambda: f.device.get("label") == "Home test workstation")
    g.see("Home test workstation is connected")
    g.shot("06-connected")
    g.click("Done")
    g.key("ctrl+1")
    g.see("Open Home test workstation")
    g.shot("07-device")
    assert f.device["site"] == "home"
    assert f.device["identity"] == "verified"
    assert f.device["ssh_auth"] == "ok"
    assert all(r.get("params", {}).get("device", "home/").startswith("home/")
               for r in f.calls if r["method"] in ("trust", "resolve", "set"))
    print("GUI flow passed; screenshots use isolated fixture data.", flush=True)
finally:
    g.close()
    f.close()
