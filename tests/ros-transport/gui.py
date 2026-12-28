#!/usr/bin/env python3
"""The app's transport controls with real clicks under Xvfb, against a
simulated robot; saves screenshots. The result is read from `ros status`.

  xvfb-run -a -s '-screen 0 1280x900x24' dbus-run-session -- python3 tests/ros-transport/gui.py --bin DIR --out DIR [--clicks 'name@x,y[+s];...']
"""
import argparse, json, sys, tempfile
from pathlib import Path

HARNESS = Path(__file__).resolve().parent.parent / "ros-harness"
sys.path.insert(0, str(HARNESS))
from gui import drive  # noqa: E402
from isolated import HostWorld  # noqa: E402

a = argparse.ArgumentParser(); a.add_argument("--bin", required=True); a.add_argument("--out", type=Path, required=True); a.add_argument("--clicks", default=""); a.add_argument("--mode", default="dds")
a = a.parse_args(); a.out.mkdir(parents=True, exist_ok=True); b = str(Path(a.bin).resolve())
with tempfile.TemporaryDirectory(prefix="llros-") as t, HostWorld("humble", b, t) as w:
    pid = w.node(f"ROS_DOMAIN_ID={w.domain} RMW_IMPLEMENTATION=rmw_cyclonedds_cpp")
    p = Path(t) / ".local/state/lablink/files-preferences.json"; p.write_text(json.dumps({"ros_workspace": True})); p.chmod(0o600)
    v = w.ros("connect", "robot", "--mode", a.mode); print(v["state"], v["transport"])
    drive(f"{b}/lablink-gui", w.env, a.out, a.clicks)
    for c in w.ros("status")["connections"]:
        print(json.dumps(c["transport"])); print(c["state"], c["summary"][:300])
    print("robot node untouched:", w.pid() == pid)
