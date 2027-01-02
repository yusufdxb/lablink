# Portability

LabLink is built, packaged and tested for Ubuntu 20.04, 22.04 and 24.04 on
x86_64 (the `.deb`, the installer and `lablink update`) and for macOS on Apple
silicon (`LabLink.app` in a disk image, [MACOS.md](MACOS.md)). The CLI and
daemon also build for aarch64 Linux. This page says where the line runs
between the generic core and the platform layer, and what differs on macOS.

## macOS today

CI (`macos` job, Apple silicon) builds the whole workspace and runs its tests.
macOS has its own code for the private-path check (`core/paths.rs`, ACLs),
atomic no-replace renames (`files/fs.rs`, `renameatx_np`), the network
(`lablink-core::platform`, `lablink-discovery`), the service (`setup/launchd.rs`),
the app's menus, terminals and panels (`gui/app/mac.rs`, `gui/term.rs`) and ROS
(`ros/mac.rs`, `ros/managed.rs`, [MACOS_ROS.md](MACOS_ROS.md)). The security
model is the same as on Linux: it lives in the generic code.

**The network on macOS** (since the macOS build of 0.4.5): interfaces, addresses, the neighbor
table, default gateways and their MACs are read from the system directly
(`getifaddrs`, routing `sysctl`). A routing socket reports interface, address
and default-route changes, so Wi-Fi and VPN changes are noticed within about
two seconds, as with rtnetlink on Linux. When the Mac wakes from sleep the
daemon checks every device and tailnet within two seconds, and for a minute
treats any network event as a change. AirDrop's interfaces (`awdl0`, `llw0`)
are ignored. Process figures in `lablink metrics` come from `proc_pidinfo`
and `getrusage`; the heap figures exist only with glibc. ICMP works without
privileges.

**Programs in `/Applications`** can be run by LabLink although macOS lets the
group `admin` write that directory. This is limited to root's own
`/Applications` and to app bundles in it that belong to you or root and that
no group or other user can write. Administrators can become root anyway, so
this trusts nobody new. Configuration and state files in there stay refused.

**Coming from LabLink 0.3 for macOS:** its configuration (with `remote:` and
`identity_file:`) and its state directory are used unchanged, and 0.3.1 still
reads both afterwards. Two differences: the lock file gets mode 0600, and
files of the 0.3 `remote/` and `gateway/` directories are left alone and not
used.

**The neighbor table.** Current macOS leaves ARP and NDP entries out of what
programs that are not Apple's read, without an error, also from `arp` and
`ndp` when such a program starts them, and also with the Local Network
permission (seen on macOS 27.3; not in every process). LabLink uses the
entries where it gets them. Where it does not, devices have no MAC address,
listening finds only what announces itself by mDNS, and a scan you allow finds
the rest; a site is recognized by its network, interface and gateway address.

**The Local Network permission.** Without it the kernel answers "no route to
host" for every neighbor at once. LabLink tells this apart from a device that
is off and says where to allow it. Programs started in Terminal are exempt, so
a test there does not show it.

**Differs or is missing:**

| Area | On macOS |
|---|---|
| `lablink update` | downloads nothing: `--check` reports a newer release, `--app PATH` installs one you have, `--rollback` goes back |
| Site hints | no Wi-Fi name: macOS gives it only with the Location permission, which LabLink does not ask for |
| Heap figures in `lablink metrics` | glibc only |
| ROS on the Mac as the robot | not supported |
| Bash completion | words in alphabetical order (the system's bash is 3.2) |
| Signature | unsigned preview, no Developer ID and not notarized; see [MACOS.md](MACOS.md) |

## Generic (no OS assumptions)

| Crate / module | What |
|---|---|
| `lablink-core::config` | YAML configuration, sites, validation, migration of the single-site layout |
| `lablink-core::site` | site detection: evidence, confidence, ACTIVE / AWAY / UNKNOWN decisions, scan permission. Pure functions over [`LocalSignals`](../crates/lablink-core/src/site.rs); it never calls the OS |
| `lablink-core::identity`, `health`, `model`, `explain` | identity matching, hysteresis, the device model, explanations |
| `lablink-core::net` | the network allowlist and scan limits |
| `lablink-core::protocol`, `client` | the IPC protocol (JSON lines) and the client (Unix domain sockets; the peer check uses `SO_PEERCRED` on Linux and `getpeereid` elsewhere) |
| `lablink-core::ssh` | OpenSSH argument construction, `known_hosts` handling, fingerprints, running `ssh` with timeouts |
| `lablink-core::doctor` | read-only check scripts (POSIX `sh` on the remote device) and their evaluation |
| `lablink-daemon` (registry, monitors, discovery stages, store, IPC server) | the daemon's logic, behind the `Prober` trait, which isolates every network operation |

The security model (host-key pinning, explicit trust, scan permission,
local-only IPC, sites never changing trust) lives entirely in the generic
part.

## Platform-specific

| Concern | Where | Linux implementation | What another OS needs (macOS has it) |
|---|---|---|---|
| Interfaces, addresses, neighbor table, change events | `lablink-discovery::netlink` | rtnetlink dumps and multicast monitor | done for macOS in `lablink-discovery::macos`: `getifaddrs`, `PF_ROUTE`, `sysctl` |
| Default gateways | `lablink-core::platform::default_routes` | `/proc/net/route` | done for macOS in `lablink-core::platform::macos` (`NET_RT_FLAGS`) |
| Gateway and neighbor MACs | `lablink-core::platform::arp_mac`, netlink neighbors | `/proc/net/arp`, rtnetlink | done for macOS, same table |
| Wi-Fi SSID (a site hint) | `lablink-core::platform::ssid` | `SIOCGIWESSID` (cfg80211 wireless extensions) | not on macOS: needs the Location permission |
| Unprivileged ICMP | `lablink-discovery::probe` | `SOCK_DGRAM`/`IPPROTO_ICMP` (`net.ipv4.ping_group_range`) | done for macOS, which leaves the checksum and the IP header to the program |
| Recovery after sleep | `lablink-daemon::daemon` (macOS only) | timers | done for macOS: compares the clocks that do and do not count sleep |
| The `tailscale` command | `lablink-daemon::tailscale_cli` | `PATH` | done for macOS: the Tailscale app, by its code signature |
| mDNS | `lablink-discovery::mdns` (`mdns-sd`) | portable | portable |
| Service management | `lablink-setup::service`, `launchd` | systemd user units (`systemctl --user`) | launchd agents (done) |
| Local network list for setup | `lablink-setup::ifaces` | `getifaddrs` + `/sys/class/net` | `getifaddrs` + OS interface metadata |
| Terminal launching | `lablink-gui::term` | `x-terminal-emulator`, GNOME Terminal, Konsole, ... | `open -a Terminal` / AppleScript |
| File locations | `lablink-core::paths` | XDG directories, `$XDG_RUNTIME_DIR`, private state-directory socket fallback | `~/Library/Application Support`, `~/Library/Caches`, a per-user socket directory |
| Packaging | `scripts/package.sh`, `packaging/` | `.deb`, tarball, desktop entry | app bundle / Homebrew formula |

The daemon's `Prober` trait (`crates/lablink-daemon/src/probe.rs`) is the
seam: the real implementation calls the platform code; the tests use a
simulated network, which is why the whole daemon is tested without root or
a real network.

## Not portable by design

- The daemon assumes it runs as the same user whose SSH keys it uses. It
  never needs root on Linux and should not on any OS.
- Scanning is IPv4 only (IPv6 ranges are too large to sweep); IPv6 devices
  are found passively.
