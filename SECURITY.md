# Security policy

## Reporting a vulnerability

Please report security problems privately, not in public issues, through
GitHub private vulnerability reporting:
<https://github.com/yusufdxb/lablink/security/advisories/new> (**Security ->
Report a vulnerability** on the repository page). If that form is not
available, open a public issue that only asks for a private contact, without
details. Include the LabLink version (`lablink version`), what you did, what
happened, and what you expected. A sanitized `lablink support-bundle` is
welcome; review it before attaching.

What to expect:

| Step | Target |
|---|---|
| Acknowledgement | within 7 days |
| Assessment (confirmed or not, severity) | within 30 days |
| Fix or published mitigation for confirmed issues | within 90 days, sooner for critical ones |

Fixes are released as a new version with a CHANGELOG `Security` entry that
credits you unless you prefer otherwise. Please give us that time before
publishing details.

## Supported versions

| Version | Supported |
|---|---|
| latest release | yes |
| older | no (upgrade) |

## What LabLink guarantees

These properties are enforced in code and covered by regression tests (see
[docs/TESTING.md](docs/TESTING.md#security-regression-tests)); a way to break
any of them is a vulnerability.

- **No stored secrets.** LabLink never asks for, stores or logs SSH passwords
  and never reads private keys. It uses your OpenSSH client, keys, ssh-agent
  and `~/.ssh/config`; passwords are typed into OpenSSH, never into LabLink.
- **Identity is the pinned host key, proven.** A key is pinned only by an
  explicit `lablink trust` (or the app's **Pin** button) after the
  fingerprint was shown, by a fingerprint written in the config, or by an
  entry already in your own `~/.ssh/known_hosts` under the device's
  configured name (or under its address, when that address is a configured
  static IP or where you adopted the device). A device is reported
  *verified* at an address only after the host there proved it holds the
  pinned private key (a credential-free OpenSSH key exchange); presenting the
  public key, which anyone can copy, is not enough. The proof never reads
  text: LabLink carries the connection and counts it only when its own ssh
  sends `NEWKEYS`, which OpenSSH does only after the pinned key's signature
  verified. The connection ends there, before any authentication.
- **No silent trust on first use.** `lablink ssh` and `lablink exec` refuse a
  device without a pin (exit 7) unless you pass `--unpinned`, which hands the
  decision to OpenSSH's own known_hosts prompt. The doctor, the app's
  actions, login checks and service checks never connect to an unpinned
  device.
- **No host-key mismatch bypass.** A changed key, or a host that presents the
  pinned key but cannot prove it holds it, is a RED security stop. `ssh`,
  `exec`, `resolve`, `copy-id`, login checks and health checks refuse until
  you replace the pin by hand (`lablink trust <device> --replace`). Every
  pinned connection uses `StrictHostKeyChecking=yes` against LabLink's own
  known_hosts with `HostKeyAlias`, `UpdateHostKeys=no` and (OpenSSH 8.5+)
  `KnownHostsCommand=none`, placed before any option from the config or the
  command line.
- **Network claims are not identity.** IP addresses, MAC addresses, mDNS and
  DNS answers and discovery results only say where to look. None of them can
  pin a key, move a verified device to another address on a single missed
  probe, or make a site ACTIVE without one of its networks being attached.
- **No automatic adoption.** Discovered hosts are listed; only you adopt
  them.
- **No scanning of unapproved networks.** Active scans run only on networks
  you allowed with `active_scan: true`, that are private (RFC 1918 or
  link-local), within the size limit (default /22, never above /20),
  directly attached, and belong to the site you are at. A one-time
  `lablink discover --scan-cidr` obeys the same limits. Name answers that
  point at public addresses outside your networks are ignored.
- **Limited OpenSSH options.** `ssh.options` accepts only an allowlist of
  connection-tuning and authentication options; options that weaken
  host-key checking, change addressing, load code (`PKCS11Provider`,
  `SecurityKeyProvider`), forward your agent, display or ports, or send local
  environment are refused. Sessions LabLink starts on its own (login checks,
  service checks, doctor, app actions) never forward the agent, X11 or ports
  and never run a `LocalCommand`, whatever `~/.ssh/config` says.
- **Imports cannot run or weaken anything silently.** `lablink import` never
  takes OpenSSH program paths, `ssh.options` or client preferences from a
  file; drops service-check commands unless `--allow-commands` and pins
  unless `--trust-pins`; lists every network it would scan and every check
  with its parameters; refuses files over 1 MiB, YAML alias bombs and
  brackets nested deeper than 64 levels; and writes nothing without
  confirmation.
- **No network control interface.** The daemon is controlled only through a
  Unix socket (mode 0600 in a 0700 directory checked with `lstat`), checks
  every client's UID (SO_PEERCRED), caps request size (64 KiB) and concurrent
  connections, and times out idle ones. Clients refuse a socket served by
  another UID. The only traffic it receives from the network unsolicited is
  mDNS (UDP 5353, passive browsing; it announces nothing; `daemon.mdns:
  false` turns it off). It opens no TCP listener.
- **ROS commands: held back by the relay, not by DDS.** A ROS relay through
  SSH needs your permission, which ends, and sends nothing to the robot except
  topics you name with `--send`; its end on this computer takes part only with
  keys your account can read. On native DDS LabLink limits nothing: anybody who
  can send UDP to the robot can command it. LabLink says for each connection
  which of the two holds, and while topics are named it never uses DDS, not even
  as a fallback ([docs/ROS.md](docs/ROS.md#who-can-command-a-robot)).
- **No privileges.** The daemon runs as you, as a systemd user service with
  `NoNewPrivileges=yes`. ICMP uses unprivileged datagram sockets. The package
  installs no setuid files and its maintainer scripts start nothing.
- **Sanitized diagnostics.** Support bundles replace addresses, MACs,
  fingerprints, names, usernames (including `user@` in OpenSSH errors), home
  paths, `ssh.options` values, private-key blocks and token-like values with
  placeholders, and never collect known_hosts, agent contents or history.
  Text from devices or the network is shown with control characters escaped.

## What LabLink relies on

LabLink is a policy layer over OpenSSH and the operating system:

- **OpenSSH** performs the key exchange, checks host-key signatures and does
  all authentication. LabLink's guarantees assume an uncompromised `ssh`
  binary and that options given on the command line take precedence over
  configuration files (true for OpenSSH).
- **Your environment and files.** LabLink runs the OpenSSH programs found in
  the absolute directories of your `PATH` (never the current directory) with
  your environment, and reads its configuration and pins under your home
  directory (from `HOME`, else the password database; never /tmp). It
  refuses a configuration, state directory or `~/.ssh/known_hosts` that
  another user could have changed. The path is resolved from `/` one
  component at a time, following symbolic links as the kernel does
  (including links inside the targets of other links), and every directory,
  link and file met on the way must belong to you or root, and no directory
  or file may be writable by everyone (sticky directories such as /tmp
  excepted) or by a group other than your private group (see Known
  limitations). A path that cannot be resolved to a file, such as
  `--config /dev/stdin` on a pipe, is refused, and the configuration is
  read from the very file that was checked. On shared or network homes, the
  directories above yours must belong to root or to you.
- **The operating system** separates users. Root, and anyone who can act as
  your user, can read LabLink's state, edit its pins and talk to its socket.
- **You** decide the first time whether a key is right: compare the
  fingerprint with the device's console or a channel you trust. LabLink
  cannot do that for you.

## Known limitations

- **Group-writable files (umask 002).** A group is private only when it is
  your account's primary group, named like the account, with no other members,
  no other local account using it as a primary group and no duplicate GID
  granting access to another group. The private-group exception is disabled
  whenever passwd or group lookup can use LDAP, SSSD, NIS, winbind or another
  directory service. On those systems, use umask 022 or remove group write
  permission from the paths named in the error. Lookup failures fail closed.
  The result is cached for at most one minute.
- **ACLs.** With a POSIX ACL, the group bits of a file's mode are only the
  ACL's mask, so a group-writable file or directory is also refused when its
  access ACL lets a user other than you (or root), or a group other than
  your private group, write it. NFSv4 ACLs and other access controls beyond
  the mode and POSIX ACLs (for example on network filesystems) are not
  inspected; keep LabLink's files on a local filesystem, or make sure no
  one else is granted write there.
- `ssh.reuse_control_master: true` permits reuse only of a LabLink-owned
  socket in a private directory, scoped to the device alias, pinned keys and
  route. It never reuses an unrelated master from your SSH configuration.
  Set it to `false` to disable reuse. A reused connection has no fresh key
  exchange; it retains the identity proven when LabLink opened it.
- Service checks (`services:` in the config) run the shell commands you
  configure on your devices.
- **Files transfers and hostile remote writers.** SFTP v3 cannot bind a path
  check to the file that is then opened or published. Someone who can write
  to the remote source or destination folders during a transfer (another
  process of your remote account, or another user with write access to those
  folders) can swap a file in that window. Transfers are verified and never
  overwrite existing files, but they do not guarantee a race-free snapshot
  against that actor. Transfer only from and to folders that untrusted
  parties cannot write. See [Files security review](docs/files/SECURITY_REVIEW.md).
- Site detection uses signals anyone on the local network could imitate
  (subnet, gateway MAC, Wi-Fi name). Imitating them can at most make LabLink
  probe or scan that site's approved ranges, or report the wrong site; it can
  never make LabLink trust a host.
- A key you mark `@revoked` in `~/.ssh/known_hosts` after LabLink pinned it
  is not removed from LabLink's pins automatically; remove it with `lablink forget <device>`, or replace it with
  `lablink trust <device> --replace`.
- Devices configured with `ssh: false` (for example a robot reached through
  its computer) are identified only by spoofable signals (address, MAC);
  their status is a reachability indication, not an identity.

- `exec` runs the remote command without a terminal. Ctrl-C, SIGTERM and
  `--timeout` stop LabLink's local ssh, but LabLink cannot prove the remote
  command stopped and a command that writes no output may keep running. The
  CLI says so. Bound long commands on the device (`timeout 60 cmd`).
- After suspend/resume between two sites that share an address, a possession
  proof started at the first site can finish at the second and show a lab
  device RED ("key replay") until you return; it fails closed.
- A machine that offers only key types you did not pin is refused but shown
  as UNPINNED with generic trust advice instead of MISMATCH.
- After a daemon restart, a relay that presents a device's genuine key can
  hold its address until that relay stops answering (availability only).
- mDNS traffic can consume substantial CPU during a sustained UDP flood.
  Disable mDNS (`--no-mdns` or `daemon.mdns: false`) on exposed networks.
- Runtime settings and newly adopted devices are persisted in batches within
  about one second. An abrupt crash can lose the last acknowledged edit.
  Explicit trust and forget requests flush before returning.
- A corrupt cache is quarantined with its journals. Pins kept only in that
  cache need to be checked and trusted again; transient storage errors stop
  startup while preserving the existing cache.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the threat model and
[docs/SSH_IDENTITY.md](docs/SSH_IDENTITY.md) for how device identity works.
