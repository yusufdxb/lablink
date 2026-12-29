# Run by newuser.py. `new`: a version that offers to ask a network once.
def term(*keys):
    time.sleep(a.read)
    on('w=$(xdotool search --sync --class xterm | tail -1); xdotool windowfocus --sync $w; ' + "; sleep 0.3; ".join(keys))


def sees(text, s):
    return subprocess.run(["true"]) and "Traceback" not in on(f"timeout {s + 5} python3 /var/tmp/gui.py {shlex.quote(f'see={text}@{s}')} 2>&1", check=False)


t0 = time.time()
do("open the app", "start"); shot("01-welcome")
do("Get started", "click=Get started")
do("name the place", "click=Name of this place", "type=Lab")
do("switch the network on (on by itself for a real one)", f"click={SUB}.0/24#1"); shot("02-place")
do("Find devices", "click=Find devices", "see=Look again@60"); shot("03-found")
new = sees("Ask once", 1)
if new:
    do("ask the network once", "click=Ask once", f"see={SUB}.3@60"); shot("04-asked")
do("Continue", "click=Continue", "see=Add your devices@20"); shot("05-add")
do("enter the address and the user name", "click=Enter an address", "click=Address or hostname", f"type={SUB}.3", "click=SSH username", "type=lab")
do("Continue", "click=Continue", "see=SHA256:@60"); shot("06-identity")
do("compare the fingerprint and trust", "click=I compared every fingerprint above with the device itself.", "click=Trust this device", "see=Set up your login@30"); shot("07-login")
do("create a key", "click=Create the key. The terminal asks for an optional passphrase.", "click=Open terminal"); time.sleep(1)
term("xdotool key Return", "xdotool key Return", "sleep 1", "xdotool type student", "xdotool key Return")
do("type the password in the terminal", "see=The login works@40"); shot("08-login-works")
do("name the device", "click=Name", "type=Robot PC", "click=Save device", "see=is connected@20", "click=Done")
do("Continue", "click=Continue")
if sees("Ways to connect", 2):
    do("Continue", "click=Continue", "see=Use its ROS 2 topics"); shot("09-done")
    do("Use its ROS 2 topics", "click=Use its ROS 2 topics", "see=Connection mode@20")
else:  # up to 0.4.6
    do("Continue twice, open LabLink", "click=Continue", "see=Ways to connect", "click=Continue", "click=Open LabLink")
    do("ROS Connect", "click=ROS Connect", "see=Connection mode@20")
shot("10-ros")
do("Connect", "click=Connect")
if a.relay:
    do("allow the relay", "see=Allow for 8 hours@60"); shot("11-relay"); do("Allow for 8 hours", "click=Allow for 8 hours")
gui("see=Open ROS terminal@60"); steps.append(dict(step="(LabLink connects)", at=round(time.time() - t0, 1))); shot("12-connected")
dev = json.loads(on("lablink ros status --json"))["connections"][0]["device"]
o = on(f"lablink ros exec {dev} -- timeout 20 ros2 topic echo --once /chatter", check=False); total = time.time() - t0
steps.append(dict(step="(first message of the robot printed)", at=round(total, 1)))
time.sleep(5); shot("13-topics")
ok = "data: hi" in o
json.dump(dict(message=ok, seconds=round(total, 1), read=a.read, relay=a.relay, steps=steps, manual=len([s for s in steps if not s["step"].startswith("(")])), open(a.out / "result.json", "w"), indent=1)
print("MESSAGE" if ok else "NO MESSAGE " + o[-400:], f"after {total:.1f} s, {len([s for s in steps if not s['step'].startswith('(')])} manual steps")
sys.exit(not ok)
