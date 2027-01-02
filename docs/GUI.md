# The desktop app

Run `lablink` without arguments, or open **LabLink** from the applications
menu.

![Devices of the current site](screenshots/devices.png)

## First launch

Without a configuration the app opens a setup: name the place and choose its
networks, find devices, add them, verify each one's identity, and see the ways
to connect. Nothing is selected, scanned or trusted before you say so. **Skip
setup** closes it for good; **Settings, Guided setup** opens it again. With an
existing configuration it does not open by itself, and opened by hand it does
not change the configuration.

| Verify | ROS Connect |
|---|---|
| ![Comparing a fingerprint in the setup](screenshots/setup-verify.png) | ![ROS Connect](screenshots/ros.png) |

## Pages

- **Site** (top of the sidebar): choosing a site is a manual override; **Detect
  automatically** returns to detection. **All sites** shows every one. Devices
  at sites you are away from are never failures.
- **Devices:** each with one state in words and, when something is wrong, what
  to do. A device opens its page: terminal, files, ROS, identity, health, a
  one-time command, activity and every technical detail. **Through Tailscale**
  lists the computers of your tailnets, wherever you are
  ([TAILNETS.md](TAILNETS.md#in-the-app)).
- **Discover:** new devices on your networks. **Connect** verifies the identity
  and sets up the SSH login ([below](#connecting-a-new-device)); **Track
  without SSH** only watches whether it answers. A scan is asked for each time.
- **ROS Connect:** one button. The mode is automatic unless you choose another
  under **Advanced connection settings**. A relay, a download or a firewall
  rule each needs your approval. **Watch the robot** and **Send commands** are
  separate: a relay carries nothing to the robot until you name the topics and
  confirm. A direct connection is not limited, and the page says so; **Limit**
  uses the relay instead. While topics are named, a direct connection needs a
  separate decision to give the limit up
  ([ROS.md](ROS.md#a-limit-on-commands)).
- **Files:** this computer and a verified device side by side ([FILES.md](FILES.md)).
- **Health:** the read-only checks of `lablink doctor`.
- **Sites:** networks, background scanning and automatic detection per site, and
  whether to use your Tailscale network.
- **Settings:** appearance, how robots are connected, terminal, monitoring, the background service,
  updates, and settings of each device.

**Wake and sleep** on a device's page shows whether it answers, and sets
whether it may be asleep (`availability: on_demand`), so that no answer is no
failure. LabLink does not send wake or sleep commands.

Keyboard: Ctrl+1 to Ctrl+7 open the pages, Ctrl+comma opens Settings, Ctrl+R
or F5 refreshes, Escape leaves a device or closes a dialog, Tab reaches every
control.

## Connecting a new device

On **Discover**, choose **Connect** beside a device, or **Enter an address**:

1. Give the SSH username, and the site if several are active. A device joins
   the site you choose; an existing host identity is never replaced here.
2. Compare every fingerprint with the device's own console and confirm.
3. A real terminal opens, in which the system's OpenSSH installs your public
   key and tests a fresh connection with that key alone. Passwords and
   passphrases go to OpenSSH, never to the app. If you have no key, OpenSSH
   makes one in a new private folder, after you agree.
4. Choose a friendly name. The reference `site/device` stays the same for the
   command line.

What this protects against, and what it does not:
[security review](onboarding/SECURITY-REVIEW.md).

## On macOS

- **Menu bar:** About, Settings (Cmd+,), Hide and Quit in the application menu;
  Close Window; Cut, Copy, Paste and Select All; in View the pages (Cmd+1 to
  Cmd+6), Refresh (Cmd+R), zoom (Cmd+plus, Cmd+minus, Cmd+0) and full screen;
  the Window and Help menus.
- **Closing the window** (the red button or Cmd+W) hides the app; a click on
  its Dock icon brings it back. Cmd+Q quits. The background service is not
  affected by either.
- **Terminal:** commands open in Terminal, or iTerm if chosen in Settings,
  through a one-time `.command` file in a private folder of the state
  directory. No AppleScript and no Automation permission. Only the `lablink`
  shipped beside the app is run.
- **Appearance** System follows macOS. File and folder choices are the system's
  own panels.
- **Background service:** a login item (launch agent); its log is
  `~/Library/Logs/LabLink/lablinkd.log`.

| Files | Health |
|---|---|
| ![Files with an upload](screenshots/files.png) | ![Health results](screenshots/health.png) |
| **Discover** | **Sites** |
| ![Devices found on the allowed networks](screenshots/discover.png) | ![Sites and their networks](screenshots/sites.png) |
| **Settings** | **An identity that changed** |
| ![Settings](screenshots/settings.png) | ![Security stop after a changed host key](screenshots/identity-changed.png) |

## For developers

Colors, type and spacing are in `crates/lablink-gui/src/theme.rs`, components in
`kit.rs`, icons in `icons.rs`. Pages use these and pick no colors of their own;
tests hold the palette and its contrast.

`scripts/gui-tour.py OUT` walks through every screen with made-up devices, by
the accessible names of the controls, checks that nothing is trusted, scanned,
sent or overwritten without confirmation, and saves the screenshots. After a
change of a page, `scripts/gui-tour.py --docs OUT` puts them into
`docs/screenshots`; no picture here is made by hand.
`tests/ros-harness/gui.py` does ROS Connect with a simulated robot.

`scripts/capture-onboarding-gui.py` does the SSH onboarding with fixture devices
and a real, temporary OpenSSH server on this computer, and saves its
[seven steps](onboarding/screenshots). It types only usernames, key paths and
names, and never reads or records the terminal:

```bash
cargo build -p lablink-cli -p lablink-gui -p lablink-daemon
xvfb-run -a -s '-noreset -screen 0 1280x900x24' dbus-run-session -- python3 scripts/capture-onboarding-gui.py
```

Keep the built `lablink` beside `lablink-gui`: onboarding does not fall back to
another installed one. Its helper is an internal command, hidden from the help.
