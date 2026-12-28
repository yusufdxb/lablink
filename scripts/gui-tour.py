#!/usr/bin/env python3
"""Walk through every screen of the real desktop app and save screenshots.

The app talks to a fake daemon (Unix socket) with made-up devices. Controls
are found by their accessible name over AT-SPI and clicked with the mouse, so
a control without a name fails the tour. Nothing real is touched: HOME, the
configuration, the state and XDG_RUNTIME_DIR are temporary, and `systemctl`,
`lablink` and `ssh` are stubs in a temporary directory.

  cargo build -p lablink-gui -p lablink-cli
  python3 scripts/gui-tour.py OUT [scenario ...]      # all scenarios in parallel
  python3 scripts/gui-tour.py --palette OUT           # only the approved colors
  python3 scripts/gui-tour.py --docs OUT              # its pictures into docs/screenshots

LABLINK_TOUR_GUI=/path/to/lablink-gui walks through that program, for example
the one of a release package, instead of target/debug.

Needs Xvfb, dbus-run-session, xdotool, python3-gi with Atspi, Pillow.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
VERSION = next(l.split('"')[1] for l in (ROOT / "Cargo.toml").read_text().splitlines() if l.startswith("version ="))
GUI = Path(os.environ.get("LABLINK_TOUR_GUI", ROOT / "target/debug/lablink-gui"))


def build():
    """The commit the app names. The fake daemon must be of the same build, or
    the app rightly warns and does not use it."""
    out = subprocess.run([str(GUI), "--version"], capture_output=True, text=True).stdout
    return out.split("(commit ")[1].split(")")[0] if "(commit " in out else None


FP = "SHA256:" + "AbCdEfGh12" * 4 + "xyz"
FP2 = "SHA256:" + "ZyXwVuTs98" * 4 + "abc"
NOW = lambda: int(time.time() * 1000)


def device(name, profile, ip, color="green", site="lab", **kw):
    up = color == "green"
    d = dict(name=name, id=f"{site}/{name}", site=site, site_name="Robotics Lab" if site == "lab" else "Field Station",
             site_state="active" if site == "lab" else "away", color=color, ip=ip, discovery="located",
             network="online", ssh_port="open", ssh_auth="ok" if up else "unknown", identity="verified",
             latency_ms=2, last_seen_ms=900, username="ops", interface="eth0", network_name="bench-lan",
             monitoring=True, reasons=[], services=[], profile=profile, capabilities=["network", "ssh"], label=None)
    d.update(kw)
    return d


HEALTHY = [
    device("orin", "jetson", "10.9.0.11", label="Bench Orin"),
    device("workstation", "gpu_workstation", "10.9.0.12", label="GPU Workstation",
           services=[dict(name="training", state="ok", detail="idle", checked_ms_ago=900)]),
    device("mobile-base", "ros2_host", "10.9.0.13", label="Mobile Base", color="gray", network="offline",
           ssh_port="unknown", ssh_auth="unknown", latency_ms=None, last_seen_ms=3_600_000, reasons=["no answer"]),
]
PROBLEMS = [
    device("orin", "jetson", "10.9.0.11", label="Bench Orin"),
    device("new-jetson", "jetson", "10.9.0.21", color="yellow", identity="unverified", reasons=["host key not pinned"]),
    device("lab-pc", "generic_linux", "10.9.0.22", color="yellow", ssh_auth="failed", reasons=["login refused"]),
    device("old-server", "gpu_workstation", "10.9.0.23", color="red", identity="mismatch",
           reasons=["host key changed"]),
    device("arm", "ros2_host", "10.9.0.24", color="red", network="offline", ssh_port="unknown", ssh_auth="unknown",
           latency_ms=None, last_seen_ms=7_200_000, reasons=["no answer to ping"]),
]


def host(ip, name=None, matched=None, ssh="open", seen=0):
    return dict(ip=ip, site="lab", mac="02:00:00:00:00:" + ip.split(".")[-1], hostname=name, network_name="bench-lan",
                interface="eth0", sources=["neighbor", "scan"], ssh_port=ssh, fingerprints=[FP] if ssh == "open" else [],
                matched_device=matched, note=None, first_seen_ms_ago=60_000, last_seen_ms_ago=seen)


FAKE_SSH = r'''#!/usr/bin/env python3
import os, re, subprocess, sys, threading, time
args = sys.argv[1:]
if args and args[-1] == "sftp":
    root = os.environ["FIXTURE_REMOTE_ROOT"]
    os.chdir(root)
    p = subprocess.Popen(["/usr/lib/openssh/sftp-server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         env=dict(os.environ, HOME=root))
    def pump(src, dst):
        while True:
            b = src.read1(65536)
            if not b: break
            time.sleep(len(b) / 6e6)
            dst.write(b); dst.flush()
        try: dst.close()
        except Exception: pass
    threading.Thread(target=pump, args=(sys.stdin.buffer, p.stdin), daemon=True).start()
    pump(p.stdout, sys.stdout.buffer)
    sys.exit(0)
CANNED = {
    "disk": "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/nvme0n1p1 490000000 431200000 58800000 88% /",
    "jetson_gpu": "# R36 (release), REVISION: 4.3, GCID: 0, BOARD: generic, EABI: aarch64\ngpu_node=yes",
    "nvidia_gpu": "NVIDIA RTX A4000, 3, 41, 812, 16376",
    "thermal": "cpu-thermal 47000\ngpu-thermal 45500",
    "ros2": "humble setup=yes ros2=yes",
}
found = re.findall(r"echo @@lablink:(\d+):(\w+)@@", args[-1])
if not found:
    print("Linux bench 6.8.0 aarch64 GNU/Linux"); sys.exit(0)
print("LC_ALL=C")
for n, k in found:
    print(f"@@lablink:{n}:{k}@@\n{CANNED.get(k, '')}\n@@rc:0@@")
print("@@lablink:end@@")
'''
FAKE_LABLINK = r'''#!/bin/sh
echo "$@" >> "$FIXTURE_DIR/lablink.log"
case "$1 $2" in
  "update --check") [ -e "$FIXTURE_DIR/held" ] && echo "Note: updates are held on this machine (x)."; echo "LabLink 9.9.9 is available (this is ''' + VERSION + r'''). Run it."; exit 10 ;;
  "update --hold") touch "$FIXTURE_DIR/held" ;;
  "update --unhold") rm -f "$FIXTURE_DIR/held" ;;
  "ros exec") printf '%s\n' /camera/color/image_raw /camera/depth/points /cmd_vel /goal_pose /imu/data /joint_states /map /odom /parameter_events /rosout /scan /tf /tf_static ;;
esac
'''
FAKE_SYSTEMCTL = r'''#!/bin/sh
echo "$@" >> "$FIXTURE_DIR/systemctl.log"
case "$*" in
  *is-active*) echo active ;;
  *is-enabled*) echo enabled ;;
  *show-environment*) echo "HOME=$HOME" ;;
  *show*) printf 'ActiveState=active\nSubState=running\nNRestarts=0\nMainPID=4242\n' ;;
esac
'''


class World:
    """The fake daemon and the temporary home of one run."""

    def __init__(self, configured=True, devices=(), found=()):
        self.tmp = tempfile.TemporaryDirectory(prefix="lablink-tour-")
        self.dir = Path(self.tmp.name)
        self.devices, self.found = [dict(d) for d in devices], list(found)
        self.calls, self.down, self.stop, self.discover_s = [], False, False, 0.5
        for d in ("home", "state", "run", "bin", "remote"):
            (self.dir / d).mkdir(mode=0o700)
        for d in ("projects", "datasets", "calibration"):
            (self.dir / "home" / d).mkdir()
        for d in ("logs", "maps", "models"):
            (self.dir / "remote" / d).mkdir()
        (self.dir / "home/notes.txt").write_text("notes\n")
        (self.dir / "home/run-0412.log").write_text("log\n" * 400)
        with open(self.dir / "home/bench-capture.bag", "wb") as f:
            f.truncate(45 * 1024 * 1024)
        (self.dir / "remote/config.yaml").write_text("fixture: true\n")
        (self.dir / "remote/notes.txt").write_text("other notes\n")
        # The app looks for `lablink` beside itself first.
        self.sha = build()
        shutil.copy(GUI, self.dir / "bin/lablink-gui")
        for name, text in (("ssh-fixture", FAKE_SSH), ("lablink", FAKE_LABLINK), ("systemctl", FAKE_SYSTEMCTL),
                           ("lablinkd", "#!/bin/sh\nexit 0\n"),
                           ("xterm", "#!/bin/sh\necho \"$@\" >> \"$FIXTURE_DIR/terminal.log\"\nsleep 3\n")):
            p = self.dir / "bin" / name
            p.write_text(text)
            p.chmod(0o755)
        self.config = self.dir / "config.yaml"
        if configured:
            self.config.write_text(
                "sites:\n  - id: lab\n    name: Robotics Lab\n    networks:\n"
                "      - {name: bench-lan, cidr: 10.9.0.0/24, active_scan: false, interface: eth0}\n"
                "      - {name: robots-wifi, cidr: 10.9.4.0/24, active_scan: true, interface: wlan0, ssid: Robots}\n"
                "    devices:\n      - {name: orin, profile: jetson}\n      - {name: workstation, profile: gpu_workstation}\n"
                "      - {name: mobile-base, profile: ros2_host, availability: on_demand}\n"
                "  - id: field\n    name: Field Station\n    networks:\n      - {name: field-lan, cidr: 10.20.0.0/24, active_scan: false}\n")
            self.config.chmod(0o600)
        self.sock = self.dir / "run/d.sock"
        self.listen()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("LABLINK", "XDG_", "WAYLAND", "SSH_"))}
        self.env.update(HOME=str(self.dir / "home"), PATH=f"{self.dir}/bin:/usr/bin:/bin", FIXTURE_DIR=str(self.dir),
                        XDG_RUNTIME_DIR=str(self.dir / "run"), LABLINK_SOCKET=str(self.sock),
                        LABLINK_CONFIG=str(self.config), LABLINK_STATE_DIR=str(self.dir / "state"), TERMINAL="xterm",
                        FIXTURE_REMOTE_ROOT=str(self.dir / "remote"), LIBGL_ALWAYS_SOFTWARE="1")

    def listen(self):
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(self.sock))
        self.sock.chmod(0o600)
        self.listener.listen(32)
        self.listener.settimeout(0.2)
        threading.Thread(target=self.serve, args=(self.listener,), daemon=True).start()

    def hang_up(self):
        self.listener.close()
        self.sock.unlink()

    def serve(self, listener):
        while not self.stop:
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self.answer, args=(conn,), daemon=True).start()

    def answer(self, conn):
        with conn:
            f = conn.makefile("rwb")
            try:
                req = json.loads(f.readline())
                self.calls.append(req)
                r = self.response(req["method"], req.get("params") or {})
                body = r if isinstance(r, dict) and r.get("ok") is False else dict(ok=True, result=r)
                f.write((json.dumps(body) + "\n").encode())
                f.flush()
            except (OSError, ValueError):
                pass

    def sites(self):
        n = lambda c, s: sum(d["color"] == c and d["site"] == s for d in self.devices)
        counts = lambda s: dict(total=sum(d["site"] == s for d in self.devices), **{c: n(c, s) for c in ("green", "yellow", "red", "gray")})
        net = lambda name, cidr, scan, att: dict(name=name, cidr=cidr, active_scan=scan, attached=att)
        base = dict(selected_by="auto", auto_detect=True)
        return [dict(base, id="lab", name="Robotics Lab", state="active", confidence="high", scan=None, devices=counts("lab"),
                     evidence=[dict(strength="strong", kind="subnet", detail="connected to 10.9.0.0/24")],
                     networks=[net("bench-lan", "10.9.0.0/24", False, True), net("robots-wifi", "10.9.4.0/24", True, True)]),
                dict(base, id="field", name="Field Station", state="away", confidence="none", scan=None, evidence=[],
                     devices=dict(counts("field"), total=2), networks=[net("field-lan", "10.20.0.0/24", False, False)])]

    def response(self, m, p):
        dev = next((d for d in self.devices if d["id"] == p.get("device")), None)
        if m == "ping":
            return dict(protocol_version=1, version=VERSION, pid=os.getpid(), uptime_s=8100, files_protocol_version=1, git_sha=self.sha)
        if m == "status":
            return dict(schema_version=1, daemon=dict(version=VERSION, pid=1, uptime_s=8100), devices=self.devices,
                        sites=self.sites(), site_mode=dict(mode="auto"))
        if m in ("sites", "set_site_mode"):
            return dict(schema_version=1, mode=dict(mode="auto"), sites=self.sites(),
                        signals=dict(attached=["eth0 10.9.0.2/24"], gateways=["10.9.0.1"], ssids=["Robots"]))
        if m == "discovered":
            return dict(discovered=self.found)
        if m == "discover":
            time.sleep(self.discover_s)
            return dict(schema_version=1, probed_hosts=254, responsive_hosts=3, devices=self.devices, discovered=self.found,
                        stages=[dict(stage="neighbors", result="ok", detail="3 known", duration_ms=4),
                                dict(stage="active_scan", result="skipped", detail="off for these networks", duration_ms=0)])
        if m == "inspect" and dev:
            key = dict(key_type="ssh-ed25519", fingerprint=FP, source="pinned")
            return dict(schema_version=1, status=dev, configured=True, aliases=[], usernames=["ops"], active_username="ops",
                        ssh_host=dev["name"], ssh_port=22, hostnames=[dev["name"]], learned_hostnames=[], mdns_names=[],
                        macs=["02:00:00:00:00:11"], pinned_keys=[key], observed_keys=[key], expected_ips=[],
                        addresses=[dict(ip=dev["ip"], current=True, network_name="bench-lan", interface="eth0", mac=None,
                                        source="neighbor", first_seen_ms_ago=9_000_000, last_seen_ms_ago=900)],
                        identity_signal=None, consecutive_failures=0, last_error=None, notes=None, recent_events=[])
        if m == "history":
            return dict(events=[dict(ts_ms=NOW() - 600_000 * i, device=p.get("device"), kind=k, message=t) for i, (k, t) in
                                enumerate([("identity", "identity verified"), ("network", "answers at 10.9.0.11")])])
        if m == "adopt":
            d = device(p["name"], p.get("profile") or "jetson", p["ip"], color="yellow", identity="unverified",
                       username=p.get("username"))
            self.devices.append(d)
            for h in self.found:
                if h["ip"] == p["ip"]:
                    h["matched_device"] = d["id"]
            return d
        if m == "trust" and dev:
            k = lambda f: dict(key_type="ssh-ed25519", fingerprint=f, source=None)
            before = [k(FP2)] if dev["identity"] == "mismatch" else []
            if p.get("confirm"):
                assert p["confirm"] == [FP], p
                dev.update(identity="verified", color="green", ssh_auth="ok", reasons=[])
            return dict(schema_version=1, device=dev["id"], ip=dev["ip"], action="pinned" if p.get("confirm") else "preview",
                        scanned=[k(FP)], pinned_before=before, pinned_now=[k(FP)] if p.get("confirm") else [])
        if m == "set" and dev:
            for k, v in p["changes"].items():
                if k in dev and v is not None:
                    dev[k] = v
            return dev
        if m in ("resolve", "resolve_files") and dev:
            if dev["network"] != "online":
                return dict(ok=False, error=dict(code="unreachable", message="no answer"))
            return dict(schema_version=1, name=dev["name"], id=dev["id"], site_name=dev["site_name"], shared_name=False,
                        site_away=False, ip=dev["ip"], port=22, ssh_host=dev["name"], username="ops", identity="verified",
                        color="green", network="online", host_key_alias=f"lablink.{dev['name']}", known_hosts_file="/dev/null",
                        ssh_binary=str(self.dir / "bin/ssh-fixture"), connect_timeout_s=2, ssh_options={}, proxy_command=None)
        return {}

    def ros_profile(self, name, **kw):
        d = self.dir / "state/ros" / f"lab+{name}"
        for x in (d.parent, d):
            x.mkdir(mode=0o700, exist_ok=True)
        ends = dict(here=dict(distro="humble", rmw="rmw_cyclonedds_cpp", nodes=0, isolated=False),
                    robot=dict(distro="humble", rmw="rmw_cyclonedds_cpp", nodes=14, isolated=False), domain=0,
                    path=dict(kind="lan", here_interface="eth0", here_address="10.9.0.2", robot_interface="eth0",
                              robot_address="10.9.0.11", wireless=False))
        p = dict(schema_version=1, device=f"lab/{name}", state="connected", summary="messages went both ways",
                 checked_ms=NOW() - 40_000, ends=ends, mode="auto",
                 checks=[dict(id="ssh", title="SSH", verdict="pass", summary="verified login"),
                         dict(id="dds", title="Messages", verdict="pass", summary="both ways, 1.8 ms")],
                 history=[dict(at_ms=NOW() - 40_000, event="connect", state="connected", detail="native DDS")])
        p.update(kw)
        (d / "profile.json").write_text(json.dumps(p))
        (d / "profile.json").chmod(0o600)

    def close(self):
        self.stop = True
        self.listener.close()
        self.tmp.cleanup()


class Gui:
    """The app under test, driven like a person would."""

    def __init__(self, world, out, size=(1160, 820)):
        import gi
        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi
        self.A, self.w, self.out, self.height = Atspi, world, out, size[1]
        subprocess.run(["gdbus", "call", "--session", "--dest", "org.a11y.Bus", "--object-path", "/org/a11y/bus", "--method",
                        "org.freedesktop.DBus.Properties.Set", "org.a11y.Status", "IsEnabled", "<true>"],
                       check=True, stdout=subprocess.DEVNULL)
        self.log = open(world.dir / "gui.log", "w+")
        self.p = subprocess.Popen([str(world.dir / "bin/lablink-gui")], env=world.env, stdout=self.log, stderr=self.log)
        self.win = self.until(lambda: subprocess.run(["xdotool", "search", "--name", "^LabLink$"], capture_output=True,
                                                     text=True).stdout.split())[-1]
        self.x("windowmove", self.win, 0, 0)
        self.x("windowsize", self.win, *size)
        self.until(lambda: subprocess.run(["xdotool", "windowfocus", self.win], capture_output=True).returncode == 0, what="focus")
        time.sleep(1.2)

    @staticmethod
    def x(*a):
        subprocess.run(["xdotool", *map(str, a)], check=True)

    def until(self, f, s=20, what="condition"):
        what = str(what)[:900]
        end = time.time() + s
        while time.time() < end:
            if self_ := f():
                return self_
            time.sleep(0.15)
        if hasattr(self, "win"):
            self.shot("FAILED-" + (sys.argv[3] if len(sys.argv) > 3 else "step"))
        raise AssertionError(f"timed out: {what}")

    def nodes(self):
        out = []

        def walk(n, depth):
            if n is None or depth > 60:
                return
            out.append(n)
            for i in range(min(n.get_child_count(), 400)):
                walk(n.get_child_at_index(i), depth + 1)
        desk = self.A.get_desktop(0)
        for i in range(desk.get_child_count()):
            a = desk.get_child_at_index(i)
            if a is not None and a.get_process_id() == self.p.pid:
                walk(a, 0)
        return out

    def names(self):
        r = []
        for n in self.nodes():
            try:
                t = n.get_name() or ""
                i = n.get_text_iface() if not t else None
                r.append((n.get_role_name(), t or (i.get_text(0, i.get_character_count()) if i else "")))
            except Exception:
                pass
        return r

    def find(self, name, nth=0, exact=True):
        hits = []
        for n in self.nodes():
            try:
                t = n.get_name() or ""
                if (t == name if exact else name in t):
                    e = n.get_component_iface().get_extents(self.A.CoordType.WINDOW)
                    if e.width > 0:
                        hits.append(e)
            except Exception:
                pass
        # A control and the text in it may share a name: the last is innermost.
        hits.sort(key=lambda e: (e.y, e.x))
        uniq = []
        for e in hits:
            if not any(abs(e.y - u.y) < 12 and abs(e.x - u.x) < 60 for u in uniq):
                uniq.append(e)
        return uniq[nth] if len(uniq) > nth else None

    def enabled(self, name):
        return any(n.get_name() == name and n.get_state_set().contains(self.A.StateType.ENABLED) for n in self.nodes())

    def click(self, name, nth=0, wait=0.45, exact=True, seconds=12):
        e = self.until(lambda: self.find(name, nth, exact), seconds, f"control '{name}'; there are {sorted({t for _, t in self.names() if t})}")
        for _ in range(12):  # what is below the fold is scrolled to
            y = e.y + e.height // 2
            if 8 < y < self.height - 8:
                break
            self.scroll(4 if y > 0 else -4)
            e = self.find(name, nth, exact) or e
        self.x("mousemove", e.x + e.width // 2, e.y + e.height // 2)
        time.sleep(0.08)
        self.x("click", 1)
        time.sleep(wait)

    def see(self, text, s=12):
        self.until(lambda: any(text in t for _, t in self.names()), s, f"text '{text}'")

    def gone(self, text, s=8):
        self.until(lambda: not any(text in t for _, t in self.names()), s, f"'{text}' to go")

    def type(self, text):
        self.x("type", "--clearmodifiers", "--delay", 8, text)
        time.sleep(0.3)

    def key(self, *k):
        self.x("key", *k)
        time.sleep(0.45)

    def scroll(self, n, at=(640, 500)):
        self.x("mousemove", *at)
        for _ in range(abs(n)):
            self.x("click", 5 if n > 0 else 4)
        time.sleep(0.5)

    def shot(self, name, park=True):
        from PIL import ImageGrab
        if park:
            self.x("mousemove", 2, 2)
        time.sleep(0.5)
        g = dict(kv.split("=", 1) for kv in subprocess.check_output(["xdotool", "getwindowgeometry", "--shell", self.win], text=True).split())
        box = (int(g["X"]), int(g["Y"]), int(g["X"]) + int(g["WIDTH"]), int(g["Y"]) + int(g["HEIGHT"]))
        ImageGrab.grab(bbox=box, xdisplay=os.environ["DISPLAY"]).save(self.out / f"{name}.png")

    def close(self):
        self.p.terminate()
        self.p.wait(10)
        self.log.seek(0)
        text = self.log.read()
        assert "panicked" not in text, text


NATIVE = dict(env=dict(distro="humble", domain=0, rmw="rmw_cyclonedds_cpp", localhost_only=False, range=None, static_peers=None,
                       discovery_server=None, transports=None, cyclone_uri=None, fastdds_profile=None, overlays=[]),
              at_ms=1, interface="eth0", address="10.9.0.2")
FLOW = dict(at_ms=1, found_robot=True, found_here=True, to_here=True, to_robot=True, large=True, rtt_us=1840)


def devices(out):
    w = World(devices=HEALTHY, found=[])
    g = Gui(w, out)
    try:
        g.see("Bench Orin")
        g.shot("01-devices")
        g.click("Open Bench Orin")
        g.see("Wake and sleep")
        g.shot("02-device")
        g.click("More device actions")
        g.shot("02-device-menu", park=False)
        g.click("Test SSH login")
        g.see("The SSH login works")
        g.scroll(30)
        g.click("Run a command")
        g.scroll(30)
        g.click("Command")
        g.type("uname -a")
        g.key("Return")
        g.see("Finished with exit code 0")
        g.click("Activity")
        g.see("identity verified")
        g.click("Technical details")
        g.see("Observed keys")
        g.shot("02-device-advanced")
        g.scroll(-60)
        g.click("Check now")
        g.scroll(6)
        g.shot("02-device-health")
        g.scroll(-60)
        g.click("Open terminal")
        g.until(lambda: (w.dir / "terminal.log").exists(), what="terminal")
        assert "ssh lab/orin" in (w.dir / "terminal.log").read_text()
        g.click("More device actions")
        g.click("Remove device\u2026")
        g.see("Nothing on the device itself changes")
        g.shot("03-remove")
        g.key("Escape")
        g.gone("Nothing on the device itself changes")
        assert not any(c["method"] == "forget" for c in w.calls)
        g.click("Devices", 1)
        g.click("Open Mobile Base")
        g.see("Asleep or off")
        g.shot("02-device-asleep")
    finally:
        g.close(); w.close()


def problems(out):
    w = World(devices=PROBLEMS)
    g = Gui(w, out)
    try:
        g.see("old-server")
        g.shot("04-devices-attention")
        g.click("Open old-server")
        g.see("Review changed identity")
        g.shot("04-identity-changed")
        g.click("Review changed identity")
        g.see("Security stop")
        g.scroll(8)
        g.shot("04-identity-review")
        g.click("Replace trusted identity")
        time.sleep(0.6)
        assert not any(c["method"] == "trust" and c["params"].get("confirm") for c in w.calls), "pinned without confirmation"
        g.key("ctrl+1")
        g.click("Open new-jetson")
        g.click("Verify identity", 1)  # the first is the state of the device
        g.see(FP)
        g.shot("04-verify-identity")
        g.click("Trust this device")
        time.sleep(0.6)
        assert not any(c["method"] == "trust" and c["params"].get("confirm") for c in w.calls), "pinned without confirmation"
        g.click("I compared every fingerprint above with the device itself.")
        g.click("Trust this device")
        g.see("Verified. LabLink trusts this device")
        assert [c["params"]["confirm"] for c in w.calls if c["method"] == "trust" and c["params"].get("confirm")] == [[FP]]
        g.key("ctrl+1")
        g.click("Open lab-pc")
        g.click("Set up SSH login")
        g.see("Connect a device")
        g.shot("05-onboarding-device")
        g.click("Continue")
        g.see("Is this really your device?")
        g.shot("05-onboarding-identity")
        g.click("I compared every fingerprint above with the device itself.")
        g.click("Trust this device")
        g.see("Set up your login")
        g.click("Create a new key")
        g.shot("05-onboarding-login")
        g.click("Later")
        g.gone("Set up your login")
    finally:
        g.close(); w.close()


def discover(out):
    found = [host("10.9.0.31", "nano-02.local"), host("10.9.0.32"), host("10.9.0.33", "printer.local", ssh="closed"),
             host("10.9.0.11", "orin.local", matched="lab/orin")]
    w = World(devices=HEALTHY, found=found)
    g = Gui(w, out)
    try:
        g.key("ctrl+2")
        g.see("nano-02.local")
        w.discover_s = 3
        g.click("Discover devices")
        g.shot("06-discovering")
        g.see("Found (3)")
        g.gone("Looking for devices")
        g.shot("06-discover")
        g.click("More options for this device")
        g.click("Track without SSH\u2026")
        g.see("Track this device")
        g.click("Name")
        g.type("spare")
        g.until(lambda: g.enabled("Add device"), what="a complete form")
        g.shot("06-track")
        g.click("Cancel")
        g.scroll(20)
        g.click("Scan once\u2026")
        g.see("This happens once")
        g.shot("06-scan-once")
        g.click("Cancel")
        assert not any(c["method"] == "discover" and (c.get("params") or {}).get("scan_cidr") for c in w.calls), "scanned without consent"
        g.scroll(-40)
        g.click("Connect", 0)
        g.see("Connect a device")
        g.shot("06-connect")
        g.click("Cancel")
        w.found = []
        g.click("Discover devices")
        g.see("No new devices")
        g.shot("06-discover-empty")
    finally:
        g.close(); w.close()


def ros(out):
    w = World(devices=HEALTHY[:2])
    g = Gui(w, out)
    try:
        g.click("ROS Connect", 0)
        g.see("Connection mode")
        g.see("Automatic")
        # Which path it will be is not known yet, so nothing is promised.
        g.see("Depends on path")
        g.shot("07-ros")
        g.click("Advanced connection settings")
        g.see("Secure relay only")
        g.shot("07-ros-advanced")
        g.click("Advanced connection settings")
        w.ros_profile("orin", state="action-required", summary="no direct path to the robot", checks=[], history=[],
                      needs=[dict(permission="relay", what="there is no direct network path between the two; a relay through SSH works here")])
        g.see("Use a secure relay?")
        g.shot("07-ros-authorize")
        w.ros_profile("orin", native=dict(NATIVE, at_ms=NOW()), flow=FLOW)
        g.see("Available topics")
        g.see("/camera/color/image_raw")
        g.see("Not limited")
        g.shot("07-ros-connected")
        profile = w.dir / "state/ros/lab+orin/profile.json"
        before = profile.read_text()
        g.click("Limit\u2026")
        g.see("LabLink then uses only its secure relay")
        g.shot("07-ros-limit")
        g.click("Cancel")
        g.gone("Limit commands to the robot?")
        assert profile.read_text() == before
        assert "ros exec lab/orin -- ros2 topic list" in (w.dir / "lablink.log").read_text()
        assert not any("/rosout" in t for _, t in g.names())
        g.scroll(20)
        g.click("Diagnostics")
        g.scroll(8)
        g.shot("07-ros-diagnostics")
        g.scroll(-60)
        g.click("Disconnect")
        g.see("Disconnect ROS?")
        g.shot("07-ros-disconnect")
        g.click("Cancel")
        # A relay may be watched without being allowed to send.
        w.ros_profile("orin", state="unreachable", summary="the relay is not running", mode="relay", checks=[], history=[])
        g.key("ctrl+1")
        g.click("Open GPU Workstation")
        g.key("ctrl+3")
        g.see("Send commands")
        g.click("Allow\u2026")
        g.see("Allow commands to the robot?")
        g.click("Topics to the robot")
        g.type("/goal_pose")
        g.shot("07-ros-commands")
        before = (w.dir / "state/ros/lab+orin/profile.json").read_text()
        g.click("Allow and connect")
        time.sleep(0.5)
        g.see("Allow commands to the robot?")
        assert (w.dir / "state/ros/lab+orin/profile.json").read_text() == before, "commands allowed without confirmation"
        g.click("Cancel")
        # A limit on commands is not lost by choosing a direct connection.
        w.ros_profile("orin", state="unreachable", summary="the relay is not running", mode="relay", send=["/goal_pose"], checks=[], history=[])
        g.see("The relay carries one topic: /goal_pose")
        g.click("Advanced connection settings")
        g.click("Direct network only")
        g.scroll(-60)
        before = profile.read_text()
        g.click("Connect with this mode")
        g.see("Give up the limit on commands?")
        g.shot("07-ros-unlimited")
        g.click("Keep the limit")
        g.gone("Give up the limit on commands?")
        assert profile.read_text() == before, "the limit was given up without a decision"
        w.ros_profile("orin", state="identity-mismatch", summary="the host key changed", checks=[], history=[])
        w.devices[0].update(identity="mismatch", color="red")
        time.sleep(3)
        g.see("Review identity")
        g.shot("07-ros-identity-changed")
    finally:
        g.close(); w.close()


def files(out):
    w = World(devices=HEALTHY)
    g = Gui(w, out)
    try:
        g.key("ctrl+4")
        g.see("Open files of Bench Orin")
        g.shot("08-files-choose")
        g.click("Open files of Bench Orin")
        g.see("bench-capture.bag")
        g.see("maps")
        g.click("bench-capture.bag")
        g.shot("08-files")
        g.click("Upload")
        g.see("Transfers")
        time.sleep(1)
        g.shot("08-files-transfer")
        g.click("notes.txt", 0)
        g.click("Upload")
        g.see("This file already exists", 40)
        g.shot("08-files-conflict")
        g.click("Skip")
        g.until(lambda: (w.dir / "remote/bench-capture.bag").exists(), 60, "the uploaded file")
        assert (w.dir / "remote/notes.txt").read_text() == "other notes\n", "a file was overwritten"
        g.click("More actions here")
        g.click("New folder\u2026")
        g.see("On this computer")
        g.type("results")
        g.shot("08-files-new-folder")
        g.key("Return")
        g.until(lambda: (w.dir / "home/results").is_dir(), what="new folder")
    finally:
        g.close(); w.close()


def health(out):
    w = World(devices=HEALTHY)
    g = Gui(w, out)
    try:
        g.key("ctrl+5")
        g.see("Check all devices")
        g.shot("09-health")
        g.click("Check all devices")
        g.see("Disk", 40)
        g.shot("09-health-results")
    finally:
        g.close(); w.close()


def settings(out):
    w = World(devices=HEALTHY)
    g = Gui(w, out)
    try:
        g.key("ctrl+6")
        g.see("You are here")
        g.shot("10-sites")
        g.click("Add a network")
        g.see("Network to add")
        # It lists the networks of the computer this runs on: not for a picture.
        g.click("Add a network")
        g.click("Name and detection")
        g.shot("10-sites-edit")
        g.key("ctrl+7")
        g.see("Check devices every")
        g.shot("11-settings")
        stored = lambda: json.loads((w.dir / "state/ros/transport.json").read_text())["global"]
        g.click("Connection mode for all robots")
        g.click("Secure relay only")
        g.until(lambda: (w.dir / "state/ros/transport.json").exists() and stored() == "relay", what="the mode for all robots")
        g.click("Connection mode for all robots")
        g.click("Automatic")
        g.until(lambda: stored() is None, what="automatic again")
        g.scroll(8)
        g.click("Check for updates")
        g.see("LabLink 9.9.9 is available")
        g.shot("11-updates")
        g.click("Stay on this version", 1)
        g.until(lambda: (w.dir / "held").exists(), what="the hold")
        g.gone("Install update")
        g.scroll(-40)
        g.click("Light")
        g.shot("12-light-settings")
        g.key("ctrl+1")
        g.shot("12-light-devices")
        assert json.loads((w.dir / "state/files-preferences.json").read_text())["appearance"] == "Light"
        text = w.config.read_text()
        g.key("ctrl+7")
        g.click("Dark")
        g.scroll(60)
        g.click("Open setup")
        g.see("Welcome to LabLink")
        g.click("Get started")
        g.see("No new devices yet")
        g.click("Skip setup")
        g.see("Bench Orin")
        assert w.config.read_text() == text, "opening the setup again changed the configuration"
    finally:
        g.close(); w.close()


def states(out):
    """No device, no service, narrow and short windows."""
    w = World()
    g = Gui(w, out)
    try:
        g.see("Add your first device")
        g.shot("13-no-devices")
        w.hang_up()
        g.see("The LabLink service is not running")
        g.shot("13-service-down")
        w.devices = [dict(d) for d in HEALTHY]
        w.listen()
        g.see("Bench Orin")
        for name, (width, height) in {"narrow": (560, 700), "short": (900, 440)}.items():
            g.x("windowsize", g.win, width, height)
            time.sleep(0.8)
            g.shot(f"14-{name}-devices")
            for k, page in ((3, "ros"), (4, "files"), (7, "settings")):
                g.key(f"ctrl+{k}")
                g.shot(f"14-{name}-{page}")
            g.key("ctrl+1")
    finally:
        g.close(); w.close()


def first_launch(out):
    w = World(configured=False, found=[host("10.9.0.31", "nano-02.local"), host("10.9.0.32", "tower.local")])
    g = Gui(w, out)
    try:
        g.see("Welcome to LabLink")
        g.shot("20-welcome")
        g.click("Get started")
        g.see("Where do you work?")
        g.click("Name of this place")
        g.type("Robotics Lab")
        assert not w.config.exists(), "written before the person continued"
        g.click("Continue without a network")
        g.see("Devices found", 40)
        assert not any((c.get("params") or {}).get("scan_cidr") for c in w.calls), "scanned without consent"
        g.shot("22-found")
        g.click("Continue")
        g.see("Add your devices")
        g.click("Add", 0)
        g.click("SSH username on the device")
        g.type("ops")
        g.shot("23-add")
        g.click("Add device")
        g.see("Added")
        g.shot("23-added")
        g.click("Continue")
        g.click("Verify")
        g.see(FP)
        g.shot("24-verify")
        g.click("Trust this device")
        time.sleep(0.5)
        assert not any(c["method"] == "trust" and c["params"].get("confirm") for c in w.calls), "pinned without confirmation"
        g.click("I compared every fingerprint above with the device itself.")
        g.click("Trust this device")
        g.see("Trusted")
        g.click("Continue")
        g.see("Ways to connect")
        g.shot("25-connect")
        g.click("Continue")
        g.see("LabLink is ready")
        g.shot("26-done")
        g.click("Open LabLink")
        g.see("nano-02")
        g.until(lambda: "onboarding_seen" in (w.dir / "state/files-preferences.json").read_text(), what="saved")
    finally:
        g.close()
    g = Gui(w, out)
    try:
        g.see("nano-02")
        assert not any("Welcome to LabLink" in t for _, t in g.names()), "the setup came back"
    finally:
        g.close(); w.close()


def place(out):
    """The page that lists this computer's networks, in a private network."""
    w = World(configured=False)
    g = Gui(w, out)
    try:
        g.click("Get started")
        g.click("Name of this place")
        g.type("Robotics Lab")
        g.see("10.9.0.0/24")
        g.shot("21-place")
    finally:
        g.close(); w.close()


def skipped(out):
    """Skipping writes no configuration and stays skipped."""
    w = World(configured=False)
    g = Gui(w, out)
    try:
        g.click("Skip setup")
        g.gone("Welcome to LabLink")
        g.until(lambda: (w.dir / "state/files-preferences.json").exists(), what="saved")
        time.sleep(0.5)
        assert not w.config.exists()
    finally:
        g.close()
    g = Gui(w, out)
    try:
        time.sleep(1)
        assert not any("Welcome to LabLink" in t for _, t in g.names())
    finally:
        g.close(); w.close()


def existing_user(out):
    """An existing user sees no setup, and nothing they stored changes."""
    w = World(devices=HEALTHY)
    old = dict(appearance="Light", ros_workspace=False, devices={"lab/orin": dict(local="/tmp", remote="/data", local_favorites=[], remote_favorites=["/data"])})
    prefs = w.dir / "state/files-preferences.json"
    prefs.write_text(json.dumps(old)); prefs.chmod(0o600)
    (w.dir / "state/known_hosts").write_text("lablink.orin ssh-ed25519 AAAA\n")
    before = {p: p.read_bytes() for p in (w.config, prefs, w.dir / "state/known_hosts")}
    g = Gui(w, out)
    try:
        g.see("Bench Orin")
        names = [t for _, t in g.names()]
        assert "Welcome to LabLink" not in names
        assert "ROS Connect" not in names, "the person had turned ROS off"
        for k in (2, 4, 5, 6, 7, 1):
            g.key(f"ctrl+{k}")
        g.shot("15-existing-user-light")
        assert {p: p.read_bytes() for p in before} == before, "stored data changed"
        assert not {c["method"] for c in w.calls} & {"adopt", "trust", "set", "forget", "set_site_mode", "discover"}
    finally:
        g.close(); w.close()


ALL = [devices, problems, discover, ros, files, health, settings, states, first_launch, place, skipped, existing_user]


def palette(out):
    """Every dark screenshot is made of the approved colors. State colors and
    the edges of text are what may differ, and nothing is blue or purple."""
    from PIL import Image
    exact = {(0x09, 0x09, 0x0B), (0x14, 0x14, 0x17), (0x20, 0x20, 0x24), (0x27, 0x27, 0x2A), (0x30, 0x30, 0x34),
             (0xFA, 0xFA, 0xFA), (0xA1, 0xA1, 0xAA), (0x4A, 0xDE, 0x80)}
    worst, seen, blue = (1.0, ""), set(), []
    files = [p for p in sorted(out.glob("[0-9]*.png")) if "light" not in p.name]
    for p in files:
        im = Image.open(p).convert("RGB")
        count = {c: n for n, c in im.getcolors(1 << 24)}
        seen |= exact & set(count)
        # Clearly blue or purple: far more blue than green.
        blue += [f"{p.name} {c}" for c, n in count.items() if c[2] - c[1] > 40 and n > 30]
        # A dialog darkens the page behind it: measured are the others.
        if im.getpixel((3, 3)) in exact:
            worst = min(worst, (sum(count.get(c, 0) for c in exact) / (im.width * im.height), p.name))
    print(f"palette: {len(files)} dark screenshots, at least {worst[0]:.1%} exact colors ({worst[1]}), {len(seen)} of {len(exact)} used")
    assert seen == exact, exact - seen
    assert not blue, blue[:5]


DOCS = {"01-devices": "devices", "02-device": "device", "24-verify": "setup-verify", "07-ros": "ros", "08-files-transfer": "files",
        "09-health-results": "health", "10-sites": "sites", "11-settings": "settings", "06-discover": "discover",
        "04-identity-changed": "identity-changed"}


def docs(out):
    """The documentation's pictures are the tour's own, never made by hand."""
    for src, dst in DOCS.items():
        shutil.copy(out / f"{src}.png", ROOT / f"docs/screenshots/{dst}.png")
    print(f"{len(DOCS)} pictures copied")


def main():
    if sys.argv[1] == "--docs":
        return docs(Path(sys.argv[2]))
    if sys.argv[1] == "--palette":
        return palette(Path(sys.argv[2]))
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if len(sys.argv) > 3 and sys.argv[2] == "--inside":
        return next(f for f in ALL if f.__name__ == sys.argv[3])(out)
    want = sys.argv[2:] or [f.__name__ for f in ALL]
    t0 = time.time()
    # -noreset: otherwise the screen starts anew when its first client leaves,
    # the helper for accessibility, and may refuse the app in that moment.
    # `place` gets its own network with one made-up card: the setup lists the
    # networks of the computer it runs on, which belong in no screenshot.
    # (Not for all: in such a namespace LabLink rightly runs no program.)
    net = ("ip link set lo up; ip link add eth0 type dummy; ip addr add 10.9.0.2/24 dev eth0; ip link set eth0 up; "
           "ip route add default via 10.9.0.1; exec \"$@\"")
    alone = ["unshare", "-Un", "--map-current-user", "--keep-caps", "sh", "-ec", net, "sh"]
    runs = {n: subprocess.Popen([*(alone if n == "place" else []), "timeout", "-k", "5", "200", "xvfb-run", "-n", str(int(os.environ.get("LABLINK_TOUR_DISPLAY", 150)) + i), "-s", "-noreset -screen 0 1400x1000x24", "dbus-run-session", "--",
                                 sys.executable, __file__, str(out), "--inside", n],
                                stdout=open(out / f"{n}.log", "w"), stderr=subprocess.STDOUT) for i, n in enumerate(want)}
    bad = 0
    for n, p in runs.items():
        ok = p.wait() == 0
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {n}", flush=True)
        if not ok:
            print("     " + "\n     ".join((out / f"{n}.log").read_text().strip().splitlines()[-6:])[:1800])
    print(f"{len(want) - bad} of {len(want)} scenarios passed in {time.time() - t0:.0f} s")
    sys.exit(bad > 0)


if __name__ == "__main__":
    main()
