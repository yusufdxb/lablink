#!/usr/bin/env python3
"""An explicit `dds` or `direct` never leads to a relay: not after a rollback,
a restart, a crash or a reconnection, and not from what an earlier relay left
behind. The relay is permitted all the time, so only the mode forbids it.
Processes are looked for every 0.1 s on both machines (World.relays), besides
what LabLink says about itself.

  never_relay.py --bin DIR [--json FILE] [--jobs 4] [scenario ...]
"""
import argparse, concurrent.futures as cf, json, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run as T  # noqa: E402
from run import CYC, D, FAST  # noqa: E402

T.SCEN.clear()
# Nothing is named to be sent: a named topic would rule DDS out by itself
# (run.py, a_limit_on_commands_is_kept).
RELAY = ("--mode", "relay", "--allow", "relay")


def quiet(w, c, what, seconds=0.0):
    """No relay since the last call, nor in the next `seconds`."""
    time.sleep(seconds); n = w.relays(); w.relays(forget=True)
    c.ok(f"no relay: {what}", n == 0, n)


def kill(w):
    """The daemon and its helpers die at once, as in a crash."""
    w.on(w.ws, "pkill -9 lablinkd; sleep 0.3; rm -f ~/run/*.sock", check=False); w.daemon()


def udp(w, on):
    for x, peer in ((w.ws, 3), (w.rb, 2)):
        w.on(x, f"iptables -{'A' if on else 'D'} INPUT -p udp -s {w.sub}.{peer} -j DROP", root=True)


def path(w, on):
    for x in (w.ws, w.rb):
        w.on(x, f"iptables -{'I' if on else 'D'} INPUT ! -i lo -j DROP", root=True)


def barred(w, c, what):
    """A rollback that would lead to a relay is refused, and changes nothing."""
    w.relays(forget=True); r = w.ll("ros", "rollback", "robot", "--json", check=False)
    c.ok(f"no rollback to a relay: {what}", r.returncode == 7 and "--mode relay" in r.stdout, (r.returncode, r.stdout[-400:])); quiet(w, c, f"refused rollback, {what}", 12)


def relay(w, c):
    v = w.ros("connect", "robot", *RELAY); c.used(w, v, "relay", bridge=True)
    c.ok("the watcher sees a relay when there is one", w.relays() > 0)


def explicit(w, c, mode, rmw, used):
    pid = w.node(D(w, rmw)); w.own(rmw); relay(w, c)
    v = w.ros("connect", "robot", "--mode", mode); c.state(v, "connected"); c.used(w, v, used)
    w.relays(forget=True); quiet(w, c, "after the change from a relay", 5); c.works(w)

    w.daemon(); time.sleep(12); quiet(w, c, "restart of LabLink")
    v = w.ros("check", "robot"); c.used(w, v, used); quiet(w, c, "check after the restart")
    kill(w); time.sleep(12); quiet(w, c, "crash of LabLink")
    v = w.ros("connect", "robot"); c.used(w, v, used); quiet(w, c, "connected again after the crash"); c.works(w)

    path(w, True); time.sleep(20); quiet(w, c, "20 s without any path"); path(w, False)
    time.sleep(20); quiet(w, c, "the path is back"); v = w.ros("connect", "robot"); c.used(w, v, used); c.works(w)

    # Only DDS is blocked, SSH works: where a fallback would be tempting.
    udp(w, True); v = w.ros("check", "robot"); c.ok("the check fails", v["_rc"] not in (0, 10), v["state"]); quiet(w, c, "check while DDS is blocked")
    v = w.ros("connect", "robot"); c.used(w, v, None); quiet(w, c, "connect while DDS is blocked", 3)
    w.daemon(); time.sleep(15); quiet(w, c, "restart while DDS is blocked"); kill(w); time.sleep(15); quiet(w, c, "crash while DDS is blocked")
    v = w.ros("connect", "robot", "--mode", mode, "--allow", "relay"); c.used(w, v, None); quiet(w, c, "connect with a permitted relay", 3)
    udp(w, False); v = w.ros("connect", "robot"); c.used(w, v, used); c.works(w); quiet(w, c, "DDS is back", 3)
    w.ros("disconnect", "robot"); quiet(w, c, "disconnected", 3); c.clean(w, pid)


@T.scenario()
def dds_native(w, c):
    explicit(w, c, "dds", FAST, "native-dds")


@T.scenario()
def direct_only(w, c):
    explicit(w, c, "direct", CYC, "direct")


@T.scenario()
def dds_managed(w, c):
    w.no_multicast(); explicit(w, c, "dds", CYC, "managed-dds")


@T.scenario()
def after_rollback(w, c):
    """Back to `dds` and `direct` from a running relay, then restart, crash
    and reconnection; and back to a connection made before the last."""
    w.no_multicast(); pid = w.node(D(w, FAST)); w.own(FAST)
    for m, used in (("dds", "managed-dds"), ("direct", "direct")):
        v = w.ros("connect", "robot", "--mode", m); c.used(w, v, used); relay(w, c)
        v = w.ros("rollback", "robot"); t = v["connection"]["transport"]
        c.ok(f"rollback asks for {m} again", t["requested"] == m, t)
        # Nothing follows the end of the relay here, so look after the return, not before.
        back = time.time(); time.sleep(2); last = w.seen("relay", 0)[-1] - back
        print(f"  rollback to {m}: the last relay process was seen {last:+.2f} s from its return", flush=True)
        c.ok("no relay process is left when rollback returns", last < 0.05, last)
        w.relays(forget=True); quiet(w, c, f"rollback to {m}", 6)
        w.daemon(); time.sleep(12); quiet(w, c, f"restart after a rollback to {m}"); kill(w); time.sleep(12); quiet(w, c, f"crash after a rollback to {m}")
        path(w, True); time.sleep(15); path(w, False); time.sleep(15); quiet(w, c, f"no path for 15 s after a rollback to {m}")
        v = w.ros("connect", "robot"); c.used(w, v, used); quiet(w, c, f"reconnection after a rollback to {m}", 3); c.works(w)
        udp(w, True); v = w.ros("connect", "robot"); c.used(w, v, None); quiet(w, c, f"DDS blocked after a rollback to {m}", 3); udp(w, False)
        w.ros("connect", "robot", "--mode", m)
    c.clean(w, pid)


@T.scenario()
def rollback_after_a_failed_switch(w, c):
    """The relay was left for DDS; a switch to the other kind of DDS fails.
    Going back is to the connection that is still there, not to the relay."""
    pid = w.node(D(w, FAST)); w.own(FAST)
    for good, other in (("direct", "dds"), ("dds", "direct")):
        relay(w, c); v = w.ros("connect", "robot", "--mode", good); c.state(v, "connected"); used = v["transport"]["effective"]
        udp(w, True); v = w.ros("connect", "robot", "--mode", other); c.used(w, v, None); udp(w, False)
        w.relays(forget=True); v = w.ros("rollback", "robot"); t = (v.get("connection") or {}).get("transport") or v
        c.ok(f"back to {good}", t.get("requested") == good, t); quiet(w, c, f"rollback to {good} after a failed switch to {other}", 12)
        v = w.ros("connect", "robot"); c.used(w, v, used); c.works(w); quiet(w, c, "and connected", 2)
        v = w.ros("connect", "robot", *RELAY); v = w.ros("connect", "robot", "--mode", good); c.used(w, v, used); barred(w, c, f"{good} straight from a relay")
        w.daemon(); quiet(w, c, "and after a restart", 12)
    # The same without a mode: the change can be taken back, too.
    w.ros("disconnect", "robot"); w.ros("connect", "robot", "--via", "auto"); v = w.ros("connect", "robot"); c.state(v, "connected")
    udp(w, True); w.ros("connect", "robot", "--mode", "dds"); udp(w, False)
    r = w.ll("ros", "rollback", "robot", "--json", check=False); c.ok("the mode is taken back", r.returncode == 0, r.stdout[-300:] + r.stderr[-300:])
    c.clean(w, pid)


@T.scenario()
def rollback_under_a_setting(w, c):
    """`dds` was set for the device or for all, the connection itself has no
    mode, and the one before it was a relay asked for by name."""
    pid = w.node(D(w, CYC)); w.own(CYC)
    for scope in (["--device", "robot"], []):
        relay(w, c); w.ros("mode", "direct", *scope); v = w.ros("connect", "robot", "--via", "auto"); c.used(w, v, "direct")
        w.ros("mode", "dds", *scope); udp(w, True); v = w.ros("connect", "robot"); c.used(w, v, None); barred(w, c, f"the switch failed, set {scope or 'for all'}"); udp(w, False)
        v = w.ros("connect", "robot"); c.used(w, v, "native-dds"); c.works(w); w.relays(forget=True)
        # The step back is now to direct DDS, which `dds` allows; never to the relay.
        r = w.ll("ros", "rollback", "robot", "--json", check=False); quiet(w, c, f"rollback after it worked (rc {r.returncode})", 12); w.daemon(); quiet(w, c, "and a restart", 12)
        w.ros("mode", "unset", *scope)
    c.clean(w, pid)


@T.scenario()
def rollback_to_no_mode(w, c):
    """The connection before `dds` had no mode, and a relay is permitted. DDS
    stays blocked after the rollback, so the repair in the background runs:
    it must not end in a relay."""
    pid = w.node(D(w, FAST)); w.own(FAST)
    v = w.ros("connect", "robot", "--allow", "relay", "--remember"); c.used(w, v, "direct")
    udp(w, True); v = w.ros("connect", "robot", "--mode", "dds"); c.used(w, v, None); w.relays(forget=True)
    v = w.ros("rollback", "robot"); c.ok("the mode is taken back", v["_rc"] == 0 and v["connection"]["transport"]["requested"] != "dds", v)
    quiet(w, c, "120 s of repairs while DDS is blocked", 120)
    h = [x["event"] for x in w.ros("history", "robot")["history"]]; c.ok("LabLink tried to repair meanwhile", len(h) > h.index("rollback") + 1 if "rollback" in h else False, h[-8:])
    kill(w); quiet(w, c, "a crash and 60 s more", 60)
    v = w.ros("connect", "robot"); c.used(w, v, None); c.ok("the relay needs permission again", any(n["permission"] == "relay" for n in v["needs"]), v["needs"]); quiet(w, c, "a connect without permission", 3)
    udp(w, False); v = w.ros("connect", "robot"); c.used(w, v, "direct"); c.works(w); c.clean(w, pid)


@T.scenario()
def leftovers(w, c):
    """What a crashed relay leaves is not taken up again under another mode,
    whichever way the mode came in force."""
    pid = w.node(D(w, CYC)); w.own(CYC)
    for m in ("dds", "direct"):
        relay(w, c); w.on(w.ws, "pkill -9 lablinkd", check=False)  # the relay may outlive it
        w.daemon(); v = w.ros("connect", "robot", "--mode", m); c.state(v, "connected")
        c.ok(f"{m}: no relay process is left when connect returns", not w.seen("relay", time.time() - 0.3))
        w.relays(forget=True); quiet(w, c, f"{m} after a crash with a relay", 6); c.works(w)
    # Set for all connections while LabLink is down, over a stored relay.
    w.ros("disconnect", "robot"); w.ros("connect", "robot", "--via", "auto"); relay(w, c); w.ros("connect", "robot", "--via", "auto")
    for scope in ([], ["--device", "robot"]):
        v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay"); w.ros("connect", "robot", "--mode", "dds")
        w.ros("mode", "direct", *scope); w.relays(forget=True); w.daemon(); time.sleep(12); quiet(w, c, f"restart with a setting {scope or 'for all'}")
    c.clean(w, pid)


@T.scenario()
def stored_relay_forbidden_while_down(w, c):
    """A relay is stored and permitted; the mode changes to `dds` for all
    connections while LabLink does not run. Starting must not start it."""
    pid = w.node(D(w, FAST)); w.own(FAST)
    v = w.ros("mode", "relay"); v = w.ros("connect", "robot", "--allow", "relay"); c.used(w, v, "relay", bridge=True)
    w.on(w.ws, "pkill lablinkd; sleep 3", check=False)
    f = "~/.local/state/lablink/ros/transport.json"; before = w.on(w.ws, f"cat {f}").stdout
    c.ok("the setting is stored", '"relay"' in before, before)
    w.on(w.ws, f"sed -i 's/\"relay\"/\"dds\"/' {f}"); w.relays(forget=True); w.daemon(); quiet(w, c, "started with `dds` in force over a stored relay", 20)
    s = w.ros("status", "robot")["connections"][0]; c.ok("says so", s["transport"]["effective"] is None and not s["transport"]["bridge_active"], s["transport"])
    v = w.ros("connect", "robot"); c.used(w, v, "native-dds"); c.works(w); quiet(w, c, "connected", 3); c.clean(w, pid)


if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("scenarios", nargs="*"); p.add_argument("--bin", required=True); p.add_argument("--json", type=Path); p.add_argument("--jobs", type=int, default=6); p.add_argument("--first", type=int, default=220, help="first network number, for two runs at once")
    a = p.parse_args(); names = a.scenarios or list(T.SCEN); out, bad = {}, 0
    print(subprocess.run([a.bin + "/lablink", "version"], capture_output=True, text=True).stdout.splitlines()[0], flush=True)
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        for f in cf.as_completed([ex.submit(T.run_one, n, a.first + i, a.bin) for i, n in enumerate(names)]):
            n, rows, s = f.result(); miss = [r for r in rows if not r[1]]; bad += bool(miss); out[n] = rows
            print("FAIL" if miss else "ok  ", n, f"{len(rows) - len(miss)}/{len(rows)}", f"{s:.0f} s", *(f"\n     {r[0]}: {r[2]}" for r in miss), flush=True)
    if a.json:
        a.json.write_text(json.dumps(out, indent=1))
    print(f"{len(names) - bad} of {len(names)}"); sys.exit(bool(bad))
