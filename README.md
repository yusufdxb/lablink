# LabLink

[![CI](https://github.com/yusufdxb/lablink/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/yusufdxb/lablink/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yusufdxb/lablink)](https://github.com/yusufdxb/lablink/releases/latest)
[![License](https://img.shields.io/github/license/yusufdxb/lablink)](LICENSE)

**SSH to lab machines and robots by name, even after their IP address
changes.** LabLink finds each device on your network, refuses to connect if
its SSH host key is not the one you approved, and shows whether it is healthy.

It is for robotics labs, workshops and anyone with a handful of Jetsons,
robots and Linux workstations on DHCP. It runs on your Ubuntu computer, or as
an unsigned preview on your Mac, as a command-line tool and a desktop app.
Nothing is installed on the devices.

![The LabLink desktop app showing the devices of one site](docs/screenshots/devices.png)

## Quick Install

On **Ubuntu 20.04, 22.04 or 24.04 (x86_64)**, as your normal user:

```bash
bash -c 'installer=$(curl -fsSL https://raw.githubusercontent.com/yusufdxb/lablink/main/scripts/install-linux.sh) && bash <<< "$installer"'
```

The installer downloads the current stable release, verifies its SHA-256 checksum and
installs the `.deb` with `sudo apt install`. It needs `curl`
(`sudo apt install curl`). Then name the place you work at (a "site"), choose
its networks and start the background service:

```bash
lablink init
```

To upgrade later, run `lablink update`.

**0.5.0 is a pre-release for Linux.** The installer and `lablink update` stay at
0.4.4. ROS Connect on this page is of 0.5.0, the pictures are of 0.4.6. Use 0.5.0
and not 0.4.6 to send commands to a robot: 0.4.6 can send them to the wrong one.
LabLink is not an emergency stop. To try it, take the
`.deb` from the [releases page](https://github.com/yusufdxb/lablink/releases)
and follow [these steps](docs/INSTALL.md#installing-a-package-you-were-given-and-going-back).

Prefer to do it by hand, without root, or from source? See
[docs/INSTALL.md](docs/INSTALL.md).

On a **Mac with Apple silicon** LabLink is an unsigned preview, version 0.4.6: a
disk image from the [releases page](https://github.com/yusufdxb/lablink/releases) that
macOS blocks until you allow it. The steps: [docs/MACOS.md](docs/MACOS.md).

## Connect your first device

```bash
lablink discover                     # find hosts on the networks you allowed
lablink adopt 10.42.0.31 jetson-a --profile jetson --user ops   # give one a name
lablink trust jetson-a               # check its host-key fingerprint, then approve ("pin") it
lablink copy-id jetson-a             # install your SSH key; you type the password once
lablink ssh jetson-a                 # from now on, connect by name
```

Before you approve a fingerprint, compare it with the one the device shows on
its own console: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`.

Prefer a window? Run `lablink` without arguments and choose **Connect
securely...** next to a discovered device. [Tour of the app](docs/GUI.md).

What you see afterwards:

```console
$ lablink status
Site Alpha  ACTIVE  READY  (confidence: high)

DEVICE           STATE  IP          NETWORK  SSH  IDENTITY  LATENCY  LAST SEEN
gpu-workstation  GREEN  10.42.0.15  ONLINE   OK   VERIFIED  <1 ms    <1s
jetson-a         GREEN  10.42.0.31  ONLINE   OK   VERIFIED  <1 ms    <1s

$ lablink ssh jetson-a
lablink: jetson-a -> ops@10.42.0.31:22 (host key pinned by LabLink)
```

## ROS 2, when SSH works but topics do not

Optional: `lablink ros connect jetson-a` finds out why ROS 2 on your computer
and the robot do not see each other (Wi-Fi without multicast, domains, DDS
interfaces, Humble and Jazzy, firewalls), sets up an environment that does,
and proves it with messages in both directions. It never restarts the
robot's nodes. When only SSH gets through, a relay can carry topics, if you
allow it; it sends nothing to the robot except topics you name. On a direct
connection LabLink does not limit what your ROS programs send
([who can command a robot](docs/ROS.md#who-can-command-a-robot)). New, and not
yet tested with a real robot: [docs/ROS.md](docs/ROS.md).

## Why not just...

- **`~/.ssh/config`?** It maps a name to an address that you keep up to date.
  LabLink finds the current address, and still uses your SSH config, keys and
  agent.
- **mDNS (`jetson.local`)?** It finds names, but does not prove which machine
  answered, and not every device or network supports it.
- **Tailscale?** It gives each device a stable address, but needs its client
  on the device or a subnet router. LabLink needs only an SSH server there.
  The two also work together: you can add a device by its Tailscale name.

## Everyday commands

```bash
lablink status [device]                     # health of this site, or one device
lablink doctor [device...]                  # read-only checks: SSH, disk, GPU, temperature, ROS 2, DDS
lablink ssh <device>                        # interactive SSH
lablink exec <device> '<command>'           # one command; its exit code is passed through
lablink scp [-r] <src>... <device>:<path>   # copy files (or <device>:<path>... <dest>)
lablink sites                               # the places you work at, and which one you are at now
```

`lablink --help` lists the rest. Commands that return data take `--json` and
have [fixed exit codes](docs/AUTOMATION.md#exit-code-contract), so scripts and
coding agents can use them.

| One device | ROS Connect |
|---|---|
| ![A device: terminal, files, ROS and its state](docs/screenshots/device.png) | ![ROS Connect with one Connect button](docs/screenshots/ros.png) |
| **Files** | **An identity that changed** |
| ![Files with an upload](docs/screenshots/files.png) | ![Security stop after a changed host key](docs/screenshots/identity-changed.png) |

All pages: [docs/GUI.md](docs/GUI.md).

## Security

- **An IP address is never proof of identity.** Only the SSH host key is. When
  a device moves, LabLink checks that it holds the pinned key before using
  the new address.
- **Finding or naming a device never makes it trusted.** A key is pinned only
  when you approve its fingerprint or have already done so, in your own
  `known_hosts` or in the LabLink configuration.
- **A changed host key stops access.** `ssh`, `exec`, `scp` and the health
  checks refuse until you verify and replace the pin yourself.
- **Your credentials stay with OpenSSH.** LabLink stores no passwords and no
  private keys.
- **It scans only networks you allow**, and only private ones directly
  attached to your computer.
- **It is local.** A small daemon runs as you, not as root, and listens only
  on a private Unix socket.

Machines on one or more Tailscale networks: [docs/TAILNETS.md](docs/TAILNETS.md).

More: [SECURITY.md](SECURITY.md), [how identity works](docs/SSH_IDENTITY.md)
and the [threat model](docs/THREAT_MODEL.md).

## Limitations

- Packages exist for Ubuntu 20.04, 22.04 and 24.04 on x86_64 and for
  [macOS on Apple silicon](docs/MACOS.md). The Mac app is an unsigned preview:
  macOS blocks it until you allow it. Intel Macs are not supported.
- ARM64 Linux is compile-checked, not tested. Windows is not supported.
- ROS Connect was tested with simulated robots only, not yet with a physical
  Jetson or robot.
- Active scans cover IPv4 only.
- Before 1.0, a minor version may change the command line; the
  [changelog](CHANGELOG.md) lists every such change.

## Documentation

| Using LabLink | How it works | Project |
|---|---|---|
| [Install, upgrade, remove](docs/INSTALL.md) | [Architecture](docs/ARCHITECTURE.md) | [Contributing](CONTRIBUTING.md) |
| [Desktop app](docs/GUI.md) | [SSH identity](docs/SSH_IDENTITY.md) | [Testing](docs/TESTING.md) |
| [File transfers](docs/FILES.md) | [Status colors](docs/STATUS_MODEL.md) | [Releasing](docs/RELEASING.md) |
| [Several sites](docs/SITES.md) | [Threat model](docs/THREAT_MODEL.md) | [Compatibility](docs/COMPATIBILITY.md) |
| [Scripts and agents](docs/AUTOMATION.md) | [Performance](docs/PERFORMANCE.md) | [Changelog](CHANGELOG.md) |
| [Example configuration](config/example.yaml) | [Other systems](docs/PORTABILITY.md) | [Security policy](SECURITY.md) |

## License

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). Licenses of
the bundled third-party components are in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
