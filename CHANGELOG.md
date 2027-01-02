# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security

- zbus 5.19.3 fixes RUSTSEC-2026-0752, a deadlock in programs that offer objects
  on D-Bus. Only the desktop app links zbus, for screen readers on Linux; the
  daemon and the command line do not. The exception for RUSTSEC-2026-0724 is
  gone: 5.19.1 and newer have that fix.

## [0.5.0] - 2026-12-29

A pre-release for Linux on x86-64: any ROS 2 computer as a source, not a
particular robot. It closes the way by which 0.4.6 could send commands to the
wrong robot.

### Behaviour changes

- **Nothing is sent to a robot until it is certain which one.** `ros connect` with
  `--send` or `--call` ends with ACTION REQUIRED (exit 7) when ROS runs on that
  computer in several domains, in several containers, in a container and on the
  computer itself, or when containers run there that LabLink cannot look into.
  Until now it took the domain with the most nodes at that moment, which could
  be another robot's. Use `--domain N` and `--container NAME` (or `none`) in
  scripts for such computers.
- Choosing another ROS system, or trusting a new host key of the computer, does
  not take along what may be sent: name it again with `--send` or `--call`. If
  both were used, both have to be named (`none` gives one up).
- Connections made with `--send` by 0.4.6 or older wait until you connect once.
  Until then the background service does not start their relay.
- A connection with `--send`, `--call` or a chosen container is stored in a form
  that 0.4.6 refuses to read. After going back to 0.4.6, disconnect and connect.

  Details: [where commands go](docs/ROS.md#where-commands-go).

### Added

- ROS Connect: sources whose ROS runs in a Docker or Podman container, is built
  from source or installed in a conda, pixi or RoboStack environment, whose
  nodes belong to another account, or that only receive another computer's data
  ([docs/ROS.md](docs/ROS.md#which-ros-on-that-computer)).
- `ros connect --container NAME` and `--domain N` choose one of several ROS
  systems on a computer; in the app under Advanced connection settings.
- Relay: services, actions and parameters, each permitted by name with
  `ros connect --call NAME`, and in the app under *Send commands*. Nothing is
  callable by default.
- Relay between different ROS distributions, without a download or a container.
  Message types that the two lay out differently are named and left out.
- A result says whether the source's own data arrives, or only test messages; in
  the app the row *ROS data*. `live` in the `flow` of the JSON, `services` and
  `different_types` in `relay`.
- App, first setup: "Ask once" looks for quiet computers with one scan.

### Changed

- App: *Available topics* lists what is published, with types. Topics that a
  program there only listens to are not listed any more.

### Fixed

- A connection could move to another robot: when a second ROS system on the same
  computer had more nodes, the next check or connect followed that one, commands
  included. A connection stays with the domain it was made with. By itself LabLink
  follows a robot to another domain only if nothing may be sent to it, its domain
  is gone and one other is in use.
- Security updates of two libraries that only the desktop app uses, for screen
  readers: zbus (RUSTSEC-2026-0740) and zvariant (RUSTSEC-2026-0741).
- What may be sent to a robot could reach another ROS system in more ways: when
  `--domain` was given, after connecting again by hand, with ROS in containers,
  while a relay was tested, and when the name stood for another computer. It is
  bound to one computer, domain and container now.
- App: text that is not a ROS domain or a container name was taken for
  "automatic". It is an error now, and nothing starts.
- "Live data arrives" was also said for data that a program on this computer
  published, such as a bag that is played. The result says now when the origin
  is not proven, which over Cyclone DDS is always so.
- The helper that `ros2` leaves running was not recognized with current ROS
  releases, so `ros check` never named an outdated one.
- ROS Connect said CONNECTED in domain 0 when the nodes ran under another
  account in another domain, and no data arrived. It uses their domain now.
- A connection whose test messages passed was called connected although a topic
  that speaks on the source did not arrive.
- A relay to a source that offers only services or actions was refused.
- With a workstation that passes on a robot's data, the reason given was that
  nodes were started before the network changed, and the relay was not offered.
- Setting another transport while a connect was trying several relays ended in an
  error instead of a result.
- `lablink ssh --help` described another build: it said that words after `--`
  that start with `-` are ssh options. They are not, in any public version since
  0.4.4; `--ssh-opt` is for those. Only the text was wrong.

### Documentation

- [Tunnels and loops](docs/AUTOMATION.md#tunnels-and-loops): what to change in
  scripts written for versions before 0.4.4.

### Known limits

- LabLink is not an emergency stop.
- Ctrl-C in Jazzy's own `ros2 action send_goal` does not cancel reliably, also
  without LabLink; by relay its request did not leave in 2 of 30 tests.
- Robots, containers and simulators that share a ROS domain and a network hear
  each other, and LabLink cannot always tell them apart. Give each its own domain.
- Over Cyclone DDS it is not proven which computer sends the data that arrives.
- Speed over DDS against plain ROS 2, in simulation: a registered limit was missed
  in two of three runs, by at most 0.19 ms. All rounds together are within.
- From the download to the first message by relay took 126.8 s in our test; the
  target was 120.
- Not verified: a physical ARM64 computer, a physical robot, and a live ROS
  connection from a Mac. ROS Connect was tested with simulated robots, some of
  them on real computers and networks.

## [0.4.6] - 2026-12-28

A pre-release, the first release after 0.4.4. It includes 0.4.5.

### Added

- **macOS on Apple silicon, as an unsigned preview:** `LabLink.app` in a disk image with the desktop
  app, the command and the daemon, a launch agent, a native menu bar, terminals
  and panels, live network changes and wake from sleep
  ([docs/MACOS.md](docs/MACOS.md)). A 0.3 Mac configuration is used unchanged.
- **ROS Connect on macOS:** LabLink installs ROS 2 Humble or Jazzy from pinned
  packages into a folder of its own, natively and without an administrator, and
  repairs and removes it: `lablink ros env`, and *ROS 2 on this Mac* in the app
  ([docs/MACOS_ROS.md](docs/MACOS_ROS.md)).
- Configuration: `remote.tailscale` and `identity_file` of the 0.3 macOS line.
- App: the computers of your Tailscale networks are devices like any other, on
  the Devices, Files, Health and ROS Connect pages, wherever you are. Before,
  only the command line had them, and away from your sites the app was empty.
  Offline ones are listed as such and never as failures. SSH login can be set
  up for them in the app too.
- App: "Use my Tailscale network", under Sites and in the first setup.
- App: a device with SSH on a port other than 22 can be added, and the port
  changed later under Settings, Devices.
- A device of a site you are not at is used through the system's tailnet if
  its `expected_ips` has its address there: only at that address, and only with
  its pinned host key. `tailnet` in the JSON of a device.

### Changed

- Devices with `remote` are listed and usable while their site is away.

### Fixed

- App, Files: a finished upload left a hidden second name of the file
  (`.lablink-transfer-*`), which kept its space in use after the file was
  deleted, and an interrupted one left its partial file. Neither stays now.
  Those of older versions are not touched; see [docs/FILES.md](docs/FILES.md).
- App, Health: checks that were skipped or could not run were counted as
  passed. Passed, warnings, failed, skipped and not checked are counted
  separately. `not_checked` in the JSON of `lablink doctor`.
- App: setting up SSH login could fail with "Text file busy" when LabLink
  started another program in the same moment.
- macOS app: Wi-Fi was called wired, "Use my Tailscale network" was missing, and
  SSH setup refused the machines of a tailnet: the Tailscale command is inside
  its app there.
- ROS Connect on macOS: when macOS keeps LabLink off the local network, that is
  the reason given, with the setting to change; before, it was something else.
  "No ROS 2 installation" is no longer the reason right after installing it.
- App, ROS Connect: a robot that needed both a download and a relay asked for
  the one and the other in turn, without end.
- ROS Connect on macOS: where the robot's packets do not arrive, a Linux
  firewall rule was offered, which a Mac cannot use. The relay is offered now.
- ROS Connect took a shell whose text mentions `--ros-args` for a ROS node and
  could follow its environment instead of the real node's.
- A new MAC address at a verified address was ignored while an identity check
  was already due.
- App, ROS Connect: the controls below the status no longer move when a
  connect ends. Messages and topics have a place of their own.
- App, Files: the rows moved down by one while a folder was read again, which
  happens by itself after every transfer, so a click could select the
  neighboring file. They stay in place now, and what is selected meanwhile
  stays selected.
- ROS Connect: replacing a relay (after a connect with other topics) is no
  longer shown as "Robot unreachable".
- Files over a distance: a transfer had one block under way at a time, so a
  round trip of 40 ms limited it to 0.8 MB/s. Up to 64 are under way now, fewer
  while answers are slow. Every check of the content stays as it was.
- ROS Connect: a robot program that runs without multicast, as with the
  settings LabLink itself gives for a robot behind a tailnet, was not taken for
  a ROS node unless it was started with `--ros-args`. LabLink then tested other
  settings than the robot's, and no direct connection was found.
- ROS Connect: where this computer has neither the robot's ROS distribution nor
  a container program, a relay was recommended as "works here", and choosing it
  gave an unrelated reason. LabLink says now what is missing.
- App, Health: a device without a type gets the checks of a computer (disk,
  temperature), not only of its SSH login. `lablink doctor` is unchanged.

## 0.4.5

Not released on its own; part of 0.4.6.

### Security

- ROS Connect: a limit on commands is no longer lost with a change of the
  transport. Topics named with `--send` limit what this computer may send to
  the robot, and only a relay can keep that. While any are named, native DDS is
  not used, in no mode and by nobody: `auto` takes a permitted relay or
  connects nothing and says why, `--mode dds` and `direct` are refused until
  the limit is given up (`--send none`), and `ros rollback` does not lead back
  to DDS. A stored direct connection with named topics is not used until you
  connect again. The daemon never replaces a relay with DDS by itself, now also
  for a connection without a mode. The app does so only after a dialog
  that says what it means. `ros status` and the app say for every
  connection whether commands are limited (`transport.commands` in JSON).
- ROS relay: with a Jazzy or Lyrical robot, another computer on the network
  could publish on the topics permitted with `--send`, and read the robot's,
  without a key. The local end relied on ROS's "localhost" setting, which from
  Jazzy on does not close anything. It is now bound to shared memory and the
  loopback address, and every connection has ROS security keys that only this
  account can read. An existing relay connection has to be made again
  (`lablink ros connect`).
- Fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659
  (serde_json): serde_json 1.0.154 to 1.0.157. LabLink did not reach the
  affected code: it does not enable serde_json's `raw_value` feature and has
  no maps with boolean keys.
- Replaces the yanked serde 1.0.229 and pin-project-lite 0.2.17 with 1.0.230
  and 0.2.19.

### Changed

- The desktop app is redesigned: one near-black design system (colors, type,
  icons and components in one place) for every page, plain words with the
  technical details one click away, and names for every control so that screen
  readers and the keyboard reach all of it. Device details are a page of
  their own; the result of a discovery is on the Discover page. Shortcuts:
  Ctrl+1 to 7 for the pages, Ctrl+R to refresh, Escape to leave a device.
  The light appearance and following the desktop are kept.
- ROS Connect is shown unless you turned it off. A new connection starts in
  the `auto` mode, except where a mode was set for the device or for all of
  them: that one is kept. The app shows the robot's topics, and has a separate
  permission, with its own confirmation, for topics a relay may carry *to* the
  robot (`--send`). On a direct connection, which cannot limit this, it says so
  and offers the relay instead. The mode for all robots is in Settings.

### Fixed

- ROS relay with Humble: a `cryptography` or another Python package in your home
  directory, or an active virtual or conda environment, broke ROS's security
  tool, so that no relay started without `PYTHONNOUSERSITE=1`. LabLink's own
  ROS tools now run on the system's Python. Your programs started with
  `ros shell` and `ros exec` still see your packages. A failing security tool is
  no longer reported as a missing one.
- Removing a ROS connection while its isolated container was starting could
  leave a directory that belonged to root, and that robot could not be
  connected again. Docker is no longer asked to create what is missing.
- `ros2 topic list` after connecting again could show the robot as it was, or
  nothing: the helper of the `ros2` command line kept the old connection's keys
  and settings. LabLink ends your helper in the connection's domain when that
  connection changes, and after a connect starts it anew and waits until it
  knows the robot's topics.

### Added

- First-launch setup in the desktop app: find, name and verify devices, and
  what can be done with them. It can be skipped and opened again from
  Settings; with an existing configuration it changes nothing there.
- The desktop app checks for updates on request, installs them in a terminal
  and can hold the installed version (`lablink update`).
- The desktop app can set `availability: on_demand` for configured devices.
- Tailnets: with `tailnets:` in the config, `lablinkd` follows any number of
  Tailscale networks at once, each through its own `tailscaled`, and tracks
  their machines without configuration. `lablink status` lists every tailnet
  with its machines (address, online, SSH, identity, last seen). Machines
  with the same address or name in two networks are kept apart, and a device
  whose own address does not answer is reached through another network when
  the same pinned host key was proven there. Existing names, the `devices`
  list in JSON and plain `lablink doctor` are unchanged. See
  `docs/TAILNETS.md`.
- ROS transports: `dds`, `direct`, `relay` or `auto`, for one connection
  (`ros connect --mode`), a device or all of them (`ros mode`), in the command
  line and the app. A chosen transport is kept: LabLink fails and says why
  rather than use another one. `dds` leaves your own ROS environment alone if
  it reaches the robot. New: `ros doctor` (native DDS on both ends, with
  evidence, correction and what it takes), `ros connect --preview`,
  `ros rollback`, `ros benchmark`. The doctor also names a receive buffer that
  is too small for Cyclone DDS. Without a mode nothing changes. See
  `docs/ROS_TRANSPORT.md`.
- ROS Connect (`lablink ros`, and an optional ROS workspace in the app):
  diagnoses why ROS 2 on this computer and a robot do not reach each other,
  builds a managed environment that does (isolated in a container when the
  distributions differ), verifies it with messages in both directions and
  rolls back what does not work. The daemon re-verifies and repairs stored
  connections. When only SSH gets through, a relay can carry topics through
  the pinned session, with a permission that ends. Optional: LabLink still
  needs no ROS, and nothing runs until you connect a robot. For weak links the
  relay can limit topic rates (`--rate`) and add JPEG for cameras (`--jpeg`),
  and says when the link is full. What was tested
  on real machines and what only in simulation:
  [docs/ROS.md](docs/ROS.md#evidence). `--allow cross-distro` never uses Fast
  DDS from ROS 2 Lyrical with a Humble or Jazzy robot on Cyclone DDS: that
  combination crashes the robot's programs.
  The relay accounts for every message by the publishers' own sequence
  numbers, tells confirmed from unknown delivery, and says "none lost" only
  when it knows ([docs/ROS.md](docs/ROS.md#is-every-message-accounted-for)).
- The systemd unit allows 256 tasks (was 64), for the short-lived processes
  of a ROS check.

- `lablink version --require RANGE` (e.g. `">=0.4.3,<0.4.4"`): exit 0 when the
  installed CLI's version is in the range, exit 7 (refused by policy) when it
  is not, exit 2 for an invalid range; `--json` adds `require`, `satisfied`
  and `exit_code`.
- Update hold: `lablink update --hold [--reason TEXT]` and `--unhold`. While a
  hold file is in the state dir, `lablink update` refuses with exit 7 (error
  code `update_held`) and the official installer refuses before downloading;
  `--check` still reports. Any hold file holds, including one written by hand
  or one that cannot be parsed.

### Fixed

- ROS relay: the compiled program reaches the robot. It was looked for there,
  and nothing had put it there, so the Python one ran without a word. It now
  comes through the SSH session, checked against the checksum of the release,
  and leaves no file. `ros status` names the program at each end and why.
- ROS relay: large raw images were lost between the relay and programs on this
  computer, and the compiled program did not count what the robot's own DDS
  lost before it. The first no longer happens; the second is counted.
- ROS relay: a relay that ends gives its shared memory back, also when it was
  killed; whoever subscribes later gets the current latched message, not the
  one kept from before; the last message of a node that ends still arrives.
- `ros disconnect`, `ros policy --allow none` and `ros mode` return only when
  the relay has ended. Commands could still reach the robot for a moment.
- `ros connect --mode auto --allow relay` gave up when only the exchange of
  messages showed that the robot's own nodes cannot be reached (a GO2's
  Jetson). It takes the relay, and tests no setting twice.
- ROS relay: a message without any content from the other end no longer ends
  the relay on this computer (Cyclone DDS crashed). It is dropped and counted.
- No false host key mismatch when the SSH server is busy: `sshd` closes
  connections when many clients connect at once, and a key scan it cut short
  could look like another machine to a pin given as a bare fingerprint. Such
  a scan is repeated; what stays incomplete is still refused.
- `lablink ssh --ssh-opt` refuses `-S` (another master connection would skip
  the host key check) and an option cluster that ends without its value.
- Bash completion works with bash 3.2 (the macOS system bash): it used
  `mapfile` and `complete -o nosort`, which bash 3.2 does not have, so nothing
  was completed ([#69](https://github.com/yusufdxb/lablink/issues/69)).
- Desktop app, SSH onboarding: the authentication terminal no longer inherits
  a stale GNOME Terminal screen, and a terminal that does not open shows its
  own error instead of "cancelled" ("Open in terminal" was fixed in the same
  way before) ([#28](https://github.com/yusufdxb/lablink/issues/28)).
- `lablink update --check` works on macOS: it only reads the latest release's
  version. `lablink update` itself still refuses there
  ([#68](https://github.com/yusufdxb/lablink/issues/68)).
- Devices behind a gateway that has no `timeout` command, such as a Mac: the
  SSH port check works instead of always ending in "command not found"
  ([#72](https://github.com/yusufdxb/lablink/issues/72)).
- Checks that run `ping` on another machine (devices behind a gateway, and the
  doctor's `reach` check) wait 1 second for a reply on a Mac too. There
  `ping -W 1` means 1 millisecond, so a slower device could look offline
  ([#92](https://github.com/yusufdxb/lablink/issues/92)).
- A configuration on a pipe (`--config /dev/stdin`, `<(...)`) is refused with
  the same reason on every system. On macOS the message blamed the pipe's
  permissions ([#73](https://github.com/yusufdxb/lablink/issues/73)).
- Desktop app, Sites tab: a network's name is shown whole; "bench-lan" was
  cut to "benc" ([#65](https://github.com/yusufdxb/lablink/issues/65)).
- Desktop app on GNOME Wayland: proper window decorations (title, Adwaita
  minimize/maximize/close, the desktop's button layout, drag, double-click
  maximize, edge resize) instead of winit's bare fallback frame.
- Desktop app: System Default follows the desktop's light/dark preference
  on Linux (it was always dark). Read from the desktop portal at startup and
  when the window regains focus.

### Changed

- The `.deb` now recommends `dbus-bin | dbus` (for `dbus-send`, which the
  desktop app uses to read the desktop's appearance and button layout).
  Recommended only: without it the app falls back to a dark System Default
  and the default button layout.
- Desktop app: built with egui 0.37 (was 0.36).

## [0.4.4] - 2026-11-25

### Behaviour changes

- `lablink ssh DEVICE -- ...`: everything after `--` is now the remote
  command and is placed after the destination host. It is never passed to the
  local ssh as an option, so ssh options after `--` no longer take effect.
  Use `--ssh-opt` (below) or `~/.ssh/config` for local ssh options.
- `lablink exec` now forwards stdin to the remote command when stdin is not a
  terminal (for example `printf pw | lablink exec dev "sudo -S ..."`). It
  used to run ssh with `-n`, so piped input was silently dropped. Use
  `-n` / `--no-stdin` for the old behaviour, for example inside `while read`
  loops.

### Added

- `lablink ssh --ssh-opt OPT` (repeatable): ssh options for the local ssh,
  placed before the host, with the value attached (`--ssh-opt=-N
  --ssh-opt=-L8765:127.0.0.1:8765`). LabLink's host-key options still come
  first and cannot be weakened.
- `lablink exec -n` / `--no-stdin`: do not forward stdin (see Behaviour
  changes).
- `lablink doctor` tells a machine that is meant to be asleep or off from one
  that should be up and is not. A device with `availability: on_demand` in
  the config that does not answer (SSH timeout, no route, host down, the
  gateway hop closed with no host, or not located) is reported as
  `asleep/off (expected)` instead of RED; a device routed through such a
  gateway is off too (`gateway jetson-a off (expected)`). Expected-off devices do
  not count as failures (exit code unaffected, like AWAY devices) and the
  verdict is `standby` (new, exit 0) instead of `ready` when nothing is red,
  yellow or gray but some device is expected off; `ready` means everything is
  up. RED is reserved for a device that should be up. Security and auth failures (host
  key or identity mismatch, authentication, connection refused, a session
  that ran and failed) stay RED or YELLOW. `lablink doctor --expect DEVICE`
  (repeatable) treats an `on_demand` device as one that must be up for that
  run. JSON adds `availability` and `expected_off` per device
  (`schema_version` stays 1); the desktop app's Health tab shows the state
  in blue-grey, never red. `lablink status` keeps the daemon's raw color.
  The default is `availability: always`, so existing configs behave as
  before. A config that uses `availability` needs 0.4.4 on the CLI, daemon
  and app (older builds reject the unknown key).

### Fixed

- Open in terminal (desktop app) ignores a stale GNOME Terminal environment
  (`GNOME_TERMINAL_SCREEN`, `GNOME_TERMINAL_SERVICE` are removed from the
  terminal's environment, so a closed parent screen cannot reject the
  launch) and shows launch failures: the launcher's stderr and exit status
  are watched for a short time and a failure, including exit 0 with an error
  line, appears in the app's notice. The launch runs off the UI thread
  ([#28](https://github.com/yusufdxb/lablink/issues/28)).
- `lablink ssh` remote arguments can no longer be read by the local ssh as
  options or as the host ([#44](https://github.com/yusufdxb/lablink/issues/44)).
- `lablink exec` forwards piped stdin
  ([#43](https://github.com/yusufdxb/lablink/issues/43)).

### Security

- Fixes RUSTSEC-2026-0486 (rustix xattr with a zero-length buffer): rustix
  1.1.5 to 1.1.6. LabLink's own code did not reach the affected functions.
- Fixes RUSTSEC-2026-0543 (chrono unmaintained): russh-sftp 3.0.1 to 4.0.0
  (which uses jiff) and the desktop app's file-date formatting moved from
  chrono to jiff, so chrono is no longer in the dependency tree. The
  temporary ignores for both advisories are removed from `deny.toml` and the
  cargo audit configuration ([#46](https://github.com/yusufdxb/lablink/issues/46)).

## [0.4.3] - 2026-11-25

### Added

- `lablink scp [-r] [-p] [-C] [--limit KBIT] [--legacy] SOURCE... DEST`:
  copy files to or from one device with the system scp through the same
  address and pinned host key as `lablink ssh` (`device:path` names the
  device side). Unpinned devices, device-to-device and local-only copies are
  refused. See `docs/SSH_IDENTITY.md`.

### Fixed

- lablinkd no longer fails every start when the desktop app created its
  state directory first: saving Files preferences (for example changing the
  appearance) before the daemon had ever run created
  `~/.local/state/lablink` with the umask's mode (0775 under Ubuntu's usual
  umask of 002), lablinkd refused it ("must belong to you with mode 0700"),
  exited before creating its socket, and systemd restarted it every 5 s. The
  desktop app now creates the directory 0700, and lablinkd tightens one that
  no other user could have written (0755, or 0775 for the user's private
  group). One another user could have written is still refused, untouched,
  and the error names the fix.
- A service start is reported as successful only once the daemon answers a
  ping. `lablink init`, `lablink install-service`, the desktop app's Start
  and Install buttons, and the restarts after a configuration change watch
  the service: a daemon that exits during startup is reported at once with
  its own last message, one that runs but never answers is reported with
  its state and socket path, and a socket path that differs between the
  session and the user manager is named. The desktop app said
  "service: start done" while the daemon was crash-looping.
- "lablinkd is not running" errors from the CLI and the desktop app now
  include the service state and the daemon's last message.

### Known issues

- Two dependency advisories are temporarily ignored in `deny.toml` and the
  cargo audit configuration: RUSTSEC-2026-0543 (chrono unmaintained) and
  RUSTSEC-2026-0486 (rustix xattr, not reachable). Both were already present
  in 0.4.2. Tracked in
  [#46](https://github.com/yusufdxb/lablink/issues/46) for 0.4.4.

## [0.4.2] - 2026-11-04

Makes upgrading one command. Configuration and state are unchanged; the
installer now restarts the daemon for you.

### Added

- `lablink update` upgrades to the latest release with the official
  installer (checksum verified, package installed with apt, daemon
  restarted); `lablink update --check` only reports and exits 10 when a
  newer release exists; `--migrate` moves an older per-user installation
  aside, as the installer's `--migrate` does.

### Changed

- The installer restarts a running `lablinkd` user service after a package
  upgrade, so the CLI and daemon builds match without a manual restart. A
  stopped service stays stopped; a failed restart prints the manual command.
- After an upgrade, the installer says the configuration, devices and pins
  were kept and suggests `lablink status` / `lablink doctor`, instead of
  `lablink init` (which would only offer to replace the configuration).
- Dependencies: tokio 1.54.1, tokio-util 0.7.20, serde_json 1.0.154.

### Fixed

- **lablinkd no longer refuses to start after an upgrade on hosts whose
  accounts can come from a directory service** (`sss` in
  `/etc/nsswitch.conf`, common on Ubuntu 24.04 desktops). Earlier releases
  created `lablinkd.lock` with the umask's mode (0664 under umask 002); since
  the user's group cannot be proven private there, every later start was
  refused ("writable by group ... (chmod g-w)") and systemd restarted it in
  a loop. The lock is now created 0600, and an existing lock is tightened
  instead of refused (it holds no data). Every other state file is checked
  as before. Found upgrading a real 0.3.0 tarball installation.
- The installer no longer reports "lablinkd was restarted" when the daemon
  did not stay up: it checks that the daemon answers, and otherwise prints
  its last log message and the fix, and exits non-zero.
- Completion and init tests no longer fail on a machine that has the
  package installed (they assumed no system-wide completion script).

## [0.4.1] - 2026-11-03

Fixes found by auditing 0.4.0 as a new user, on a clean Ubuntu container and
on a real device over Wi-Fi. No configuration or state changes; upgrade and
restart the daemon (`systemctl --user restart lablinkd`).

### Fixed

- While a device is not answering, its explanation no longer lists "SSH
  server: accepting connections", "SSH login: works" or "answers
  intermittently" as working now; those are shown as results of the last
  successful check (seen on hardware: every check failing, YELLOW, with
  those lines next to "TCP/22 timed out").
- `lablink adopt` given a hostname (`radar.local`) says what it resolves to
  and the exact `lablink adopt <ip> <name>` command, instead of only
  "'radar.local' is not an IP address".
- A device whose old address was taken by another SSH host (DHCP reuse, a
  different machine, or the device reinstalled on new hardware) no longer
  loops: the daemon re-located it at that address and released it again on
  every check, about every 5 seconds, adding four history events each time.
  The address is now left out of the device's checks for 10 minutes;
  discovery still finds the device there at once if it comes back with its
  pinned key. The host now at that address stays listed in
  `lablink discovered` ("previously used by ... (different host key)")
  instead of being hidden as the device's old address.
- An unmatched host whose link-layer address changes is port- and key-scanned
  again on the next discovery, instead of keeping the previous machine's keys
  for up to the recheck interval. A device that returns to an address it had
  lost is therefore recognized by its pinned key right away.
- Such a device is reported as "Searching for it" with the address it lost
  (also once it turns RED), instead of "Not checked yet: the daemon just
  started" or "stopped answering at its last address".
- An offline device no longer shows `SSH OPEN` and "SSH server: accepting
  connections" from before it went down; its port is checked again when it
  returns.
- Files workspace: copying a folder could fail at random with "Destination
  directory is busy" while other SSH work ran, because a process forked at
  that moment briefly kept the just-released lock of the previous item. The
  lock is now retried for up to half a second; a real concurrent writer is
  still refused.
- `lablink` without a subcommand, or `lablink-gui`, in a session without a
  display (for example over SSH) prints a short message pointing to the CLI
  and exits 2, instead of the windowing library's raw error.

## [0.4.0] - 2026-10-31

The desktop app can now take a new Ubuntu user from install to a verified
device without a terminal: create or pick a site, find or add a device,
confirm its host key, set up key login and test it. Every step that trusts a
host, creates a key, scans a network or changes SSH configuration still asks
first. Upgrading from 0.3.x keeps the configuration, state and pinned host
keys; restart the daemon afterwards with `systemctl --user restart lablinkd`.

### Added

- Guided SSH onboarding in the desktop app: the host key fingerprint is shown
  for explicit confirmation, a key is created only with consent (never
  overwriting an existing one), the public key is installed through OpenSSH's
  own password prompt in a terminal, and key login is tested before the device
  is shown as ready. LabLink never sees, stores or logs the password.
- `lablink remove` and a Remove device action in the app. Removal only changes
  this computer: nothing is sent to the device. Adopted devices are deleted by
  the daemon; configured devices are deleted from `config.yaml` with a backup
  of the previous file. It is separate from forget (reset trust), turning
  monitoring off and dismissing a discovery result.
- Add a device by hostname, Tailscale name or routed IP address. Nothing is
  scanned or trusted when the device is added; its host key is verified
  afterwards like any other device.
- The Discovered tab says how devices were found. Passive discovery is the
  default; a one-time scan is offered only for networks already approved in
  the configuration that this computer is directly connected to, and only
  after confirmation. Results never claim a complete inventory.
- Files workspace: a two-pane SFTP browser for copying files to and from a
  device. Each session opens a fresh SSH connection that requires the
  device's verified, pinned host key.
- True Black, Light and System Default themes.
- `lablink-gui --version` and `--help`, which work without a display.
- `scripts/install-linux.sh --migrate`, `--dry-run` and `--package FILE`.
  An older tarball or source installation in your home folder is moved into
  a timestamped backup with a manifest and a `restore.sh`; configuration,
  state, pinned keys and `~/.ssh` are never touched.

### Changed

- One logo source, the black LabLink app icon (`packaging/app-icon.png`, the
  same file as the macOS app icon), generates every icon, window icon and
  version display, so every build shows the same mark. The 0.3 scalable SVG
  logo is no longer shipped, and installing removes it.
- The installer checks every tool it uses before changing anything, verifies
  the desktop app by running `lablink-gui --version`, and always prints the
  command-line next steps.

### Security

- Files transfers use SFTP version 3, which cannot open a file without
  following symlinks or publish one atomically. A process that can write to
  the remote or local folders while a transfer runs can redirect it. See
  `SECURITY.md`.
- `cargo audit` and `cargo deny` ignore RUSTSEC-2026-0370, RUSTSEC-2026-0371
  and RUSTSEC-2026-0372: unmaintained (not vulnerable) crates pulled in by the
  GUI toolkit's accessibility layer, with no maintained replacement available
  yet. The reasons are recorded in `.cargo/audit.toml` and `deny.toml`.

## [0.3.1] - 2026-10-10

Installing 0.3.1 over an earlier 0.3.0 build is no longer a same-version no-op.
The package does not restart per-user daemons: after upgrading run
`systemctl --user restart lablinkd` (`lablink version` shows a daemon/CLI
version difference until you do). When the running daemon is a different
build, `resolve`, `ssh`, `exec`, `trust`, `forget`, `set`, `adopt`, `discover`,
`doctor` and `copy-id` (and the matching GUI actions) are refused with exit 7
and the restart command, because an old daemon lacks the security fixes in
this build; `status`, `devices` and `inspect` print a stderr warning instead.
Nothing is restarted, so open SSH sessions are untouched. Reading the configuration retries a swap during its safety check
(an atomic save by another LabLink process) instead of failing.

### Security

- Refuse shared or foreign state paths and executables; directory-service
  account lookups disable the private-group exception.
- Restrict pinned SSH master reuse to LabLink-owned device, key and route
  scopes, and harden gateway sessions and key trust confirmation.
- Preserve cached trust after transient storage errors and persist identity
  mismatches until a successful proof or explicit trust change.
- Prevent cross-site automatic pin imports and stale gateway-proof reuse.
- Write pinned keys through exclusive no-follow temporary files.
- Remove arbitrary remote output from support bundles, redact additional
  address and secret forms, and omit local archive owner names.
- Pass LabLink's known_hosts path to OpenSSH as one quoted word, and refuse
  a state directory whose path OpenSSH would expand or re-quote (`%`, `$`,
  `"`, `\`, control characters). Before, a space in the path made OpenSSH
  read two other files, one relative to the working directory.
- Refuse a state file or journal with more than one link.
- A gateway hop of a batch `exec`, `doctor` or app action never prompts.
- Error messages show control characters in paths escaped, so a crafted
  path cannot forge an `OK` line or send terminal escape sequences.
- Installers refuse a prefix containing `=`; `uninstall --purge` leaves a
  custom `LABLINK_STATE_DIR` in place.

### Fixed

- `exec` interrupted by Ctrl-C or SIGTERM says that the local ssh was stopped
  and the remote command may still be running (JSON `status` `interrupted`,
  `remote_may_still_run`). LabLink cannot prove the remote command stopped:
  `exec` runs without a terminal.
- A state directory path containing `"`, `%`, `$` or `\` is reported as a
  refusal (exit 7), not as a host key mismatch (exit 6), and `doctor` no
  longer reports a false identity mismatch for it.
- The daemon `ready` log line escapes control characters in paths.
- Reading `config.yaml` while another LabLink process replaces it is retried
  instead of failing with "the file was replaced while it was being checked".
- Partial key scans leave a device unverified and retry without a false
  identity-mismatch alarm.
- Configuration edits are serialized and stale GUI/import snapshots refused.
- Support bundles handle Unicode login text and configurations with quoted
  bracket-heavy commands can be saved back.
- Foreground command interrupts clean up SSH subprocesses and retain signal
  exit status; changed-host-key errors give security advice and recheck.
- The GUI wraps device details and requires trust before terminal access.
- Per-user installers quote desktop launch paths, honor absolute XDG paths,
  and uninstall only the selected prefix.
- Version diagnostics include the daemon build and warn about stale builds.
- Removed devices are forgotten; `lablink forget` clears runtime trust.
- Adopted devices at different sites use distinct default SSH Host names.
- The login check of a device with a username override checks only that
  user, the one `ssh` and `exec` use.
- `exec --timeout` says that the local ssh was stopped and the remote command
  may still be running, instead of claiming it was killed.
- Concurrent known_hosts writes land in order; at most 20 configuration
  backups are kept per file.
- Without `XDG_RUNTIME_DIR`, the daemon creates the directories above its
  socket private, so its own default state directory is not refused later.
- A device last seen at an address now held by another site's machine no
  longer stops that machine from being scanned and identified.
- INSTALL.md says that a tarball install next to the `.deb` uses the
  packaged daemon unit, and how to switch back after removing the package.

## [0.3.0] - 2026-10-10

First public release.

### Added

- **Sites.** Devices and networks belong to sites (labs, offices,
  workshops). LabLink detects the site you are at from attached subnets,
  interfaces, the default gateway and its MAC, the Wi-Fi name (a hint), known
  device MACs on the local link and pinned host keys presented on the site's
  networks; reports ACTIVE / AWAY / UNKNOWN with a confidence; learns a
  site's gateway signature once host keys confirm it.
  - Devices of AWAY sites are not probed and are reported GRAY, never RED.
  - Active scans run only for the active site's approved networks.
  - Manual override (`lablink site use <site>`, the app's site selector) and
    `auto`; the choice persists.
  - Canonical `site/name` references; a bare name that is ambiguous between
    sites is refused with exit code 8 and lists the `site/name` choices.
  - `lablink sites`, `lablink site`, `lablink site add|rename|use`,
    `--site` and `--all` for `status`, `devices` and `doctor`,
    `adopt --site`, `init --site`.
  - The app: site selector, current-site header with READY / DEGRADED /
    NOT READY, Other Sites, an All Sites view, and a Sites tab to create and
    rename sites, choose networks and scanning, toggle detection and see the
    detection signals.
  - Single-site configurations and caches are migrated to a `default` site
    automatically.
- First-run setup (`lablink init` and an app wizard), `lablink version`,
  `copy-id` through the pinned identity, export/import, a sanitized support
  bundle, device profiles and capabilities, plain-language explanations of
  every non-GREEN state, the app's device lifecycle, Settings and Health
  pages, and bash completion.
- `lablink doctor`: read-only health checks (SSH, disk, NVIDIA and Jetson
  GPU, temperature, ROS 2, DDS, reachability) chosen by device profile or
  configured per device.
- Devices reached through a gateway device, checked and connected through
  the gateway's pinned identity.
- `.deb` and tarball packages built on Ubuntu 20.04 (glibc 2.31) for
  Ubuntu 20.04, 22.04 and 24.04, with SHA256SUMS.

### Security

Hardening from an adversarial security review before the first public
release (details: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) T26-T36).

- A device is *verified* only after the host proves it holds the pinned
  private key (credential-free OpenSSH key exchange, decided from the bytes
  LabLink's own ssh sends, never from printed text); a replayed public key is
  a security stop. Client config files cannot vouch for a key, hide the
  proof's options or steer it to unpinned key types. Scan sightings never
  verify by themselves.
- Forged mDNS/DNS answers or MAC sightings can no longer move a verified
  device on one missed probe, select `~/.ssh/known_hosts` entries to pin, or
  point probes at public addresses; a key contradicting the pin at an
  address claimed by name is a mismatch.
- A device sighting cannot make another site ACTIVE unless one of its
  networks is attached.
- `lablink ssh`/`exec` refuse devices without a pin (`--unpinned` to let
  OpenSSH decide); `lablink resolve` prints only verified addresses
  (`--force`); doctor and app actions never run on unpinned devices.
- `ssh.options` is an allowlist (no code-loading, forwarding or environment
  options) and is never imported; automated sessions never forward the
  agent, X11 or ports; pinned connections disable `KnownHostsCommand` and
  `VerifyHostKeyDNS`.
- Imports refuse deeply nested YAML and list doctor checks with their
  parameters; notes reject terminal escape sequences and the CLI escapes
  text from devices; keys revoked in `~/.ssh/known_hosts` are never pinned.
- Support bundles also redact unknown login names before addresses and
  `ssh.options` values.
- Systemd unit `ExecStart` is quoted and validated; config backups are
  private; the socket directory is created 0700 and checked with `lstat`;
  bash completion takes candidates literally.
- Supply chain: CI actions pinned by SHA, pinned audit tools, gitleaks job,
  dependabot, job timeouts; reproducible `.deb`/tarball; CycloneDX SBOM;
  build provenance attestations on tags; checksum-verified toolchain
  installer.
- LabLink never takes its configuration, pins or programs from a place
  another user or the current directory controls: with `HOME` unset it uses
  the home directory from the password database instead of /tmp (where
  another user could plant a configuration naming the ssh program, or own
  the directory holding the pins); relative `HOME`, `XDG_*` and `LABLINK_*`
  paths are ignored with a warning; a configuration, state directory or
  `~/.ssh/known_hosts` that another user could change (owned by them,
  writable by everyone or by a group other than your private group,
  granted to another user or group by a POSIX ACL, or
  reached through their directory or through their link anywhere in a
  chain of links) is refused, and so is a path that cannot be resolved to a
  file, such as `/dev/stdin` on a pipe; `ssh` and the other programs LabLink
  starts are looked up only in absolute `PATH` directories, so an `ssh` in
  the current directory is never run; and the app runs only an absolute,
  trusted `lablink` in the terminal, never a bare name.

Earlier in the 0.3.0 cycle:

- The CLI and the app refuse a daemon socket served by another user.
- `lablink import` drops service-check commands unless `--allow-commands`,
  never imports client preferences or OpenSSH program paths, lists every
  network that would be scanned, and refuses oversized files.
- The support bundle also redacts IPv6 addresses, `.local` names, device
  and site names, Wi-Fi names, other users' home directories, private-key
  blocks and `password=`/`token=`-style values; it is written through a
  private temporary directory and never replaces an existing file.
- `config.yaml` and exports are written with mode 0600; config writes use a
  fresh temporary file.
- The daemon refuses a symlinked socket directory.
- `ssh.options` values and the OpenSSH program paths are validated.
- LabLink no longer starts, restarts or stops a systemd user service whose
  manager runs with a different home or config directory.

[Unreleased]: https://github.com/yusufdxb/lablink/compare/v0.5.0...main
[0.5.0]: https://github.com/yusufdxb/lablink/releases/tag/v0.5.0
[0.4.6]: https://github.com/yusufdxb/lablink/releases/tag/v0.4.6
[0.4.4]: https://github.com/yusufdxb/lablink/releases/tag/v0.4.4
[0.4.3]: https://github.com/yusufdxb/lablink/releases/tag/v0.4.3
[0.4.2]: https://github.com/yusufdxb/lablink/releases/tag/v0.4.2
[0.4.1]: https://github.com/yusufdxb/lablink/releases/tag/v0.4.1
[0.4.0]: https://github.com/yusufdxb/lablink/releases/tag/v0.4.0
[0.3.1]: https://github.com/yusufdxb/lablink/releases/tag/v0.3.1
[0.3.0]: https://github.com/yusufdxb/lablink/releases/tag/v0.3.0
