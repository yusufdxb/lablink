# Using LabLink from scripts and AI agents

LabLink lets a script or an AI coding agent (Claude Code, Codex, ...) connect
without having to rediscover lab machines, guess IP addresses or retry SSH by
hand. The daemon already knows which site you are at, where every device is,
whether its identity is verified, and whether SSH login works.

## Recommended workflow

0. **Start lab diagnostics with the doctor** (one read-only pass over every
   device that has checks; see [Doctor](#doctor-lablink-doctor)):

   ```bash
   lablink doctor --json; echo "exit=$?"
   ```

   Use the per-device `status` / `exec` / `ssh` commands below only for what
   the doctor report leaves open.

1. **Before any SSH-related work, ask LabLink:**

   ```bash
   lablink status jetson-a --json; echo "exit=$?"
   ```

   - exit `0` (GREEN): reachable, host key verified, login works. Proceed.
   - exit `10` (YELLOW): read `reasons`; usually still usable for `exec`
     (e.g. port open but login not yet checked). Do not retry blindly.
   - exit `11` (RED): offline after the failure threshold, or a host-key
     MISMATCH (security). Stop and tell the user; do not work around it.
   - exit `12` (GRAY): never located, not monitored, or its site is AWAY
     (`site_state: "away"`). For AWAY: the user is at another site; report
     it, do not work around it. Otherwise run `lablink discover` once, then
     re-check. Still GRAY (or `lablink resolve` exits 5) means LabLink
     explicitly cannot resolve the target: manual fallback is allowed (see
     [Manual fallback](#manual-fallback-only-two-cases)).
   - exit `3`: the daemon is not running. Manual fallback is allowed; tell the
     user `systemctl --user start lablinkd`.
   - exit `4`: unknown device or site. Run `lablink devices --all` to see the names.
   - exit `8`: the bare name exists at several sites and LabLink will not
     guess. Use one of the `site/name` references from `error.candidates`
     (`lablink sites` shows which site is active).

   Device arguments accept `site/name` (`site-alpha/jetson-a`) everywhere;
   it always resolves exactly.

2. **Run commands with `exec`, not raw `ssh`:**

   ```bash
   lablink exec jetson-a "hostname" --json --timeout 30
   ```

   The JSON result contains `exit_code` (the remote command's own exit code),
   `stdout`, `stderr`, `status` (`ok` | `remote_error` | `ssh_error` |
   `timeout` | `interrupted`), `remote_may_still_run` (true after a timeout or an interruption), `duration_ms`, and `identity_pinned`.

   `--timeout`, Ctrl-C and SIGTERM stop LabLink's local ssh. `exec` runs
   the command without a terminal, so the device does not signal it when
   the connection closes: a command that does not write output may keep
   running there. Bound long commands on the device itself, for example
   `lablink exec jetson-a "timeout 25 ./job.sh" --timeout 30`.

3. **Need an address for scp/rsync?**

   ```bash
   scp file.txt "ops@$(lablink resolve jetson-a):/tmp/"
   ```

   `resolve` prints the address only while the device's identity is
   verified there (exit 7 otherwise, 5 for an AWAY device). Prefer
   `lablink exec` where possible: `resolve` gives only the address, not
   LabLink's pinned host-key options.

4. **Interactive sessions are for humans:** `lablink ssh jetson-a`.

Never: re-run `nmap`/ping sweeps while the daemon is up, edit
`~/.ssh/known_hosts` to "fix" a mismatch, pass `StrictHostKeyChecking=no`, or
store passwords. If a device is behind a gateway (`via` in the status), LabLink
already tunnels through it.

### Manual fallback (only two cases)

Manual SSH or discovery (raw `ssh`/`scp`, ping, `arp`, `ip neigh`, `nmap`,
mDNS, remembered IPs) is allowed only when:

1. LabLink is unavailable: exit `3`, or the `lablink` binary is missing; or
2. LabLink explicitly cannot resolve or discover the target: still GRAY (and
   not AWAY), or `lablink resolve` exits `5` for a device whose site is not
   AWAY, after one `lablink discover`.

Say which LabLink result justified the fallback.

Never a fallback trigger: a host-key mismatch (exit `6`, identity `mismatch`,
RED with a mismatch reason) or a policy refusal (exit `7`). These are hard
stops: report and wait. Do not switch to raw ssh, edit known_hosts, run
`lablink trust --replace`, or pass `StrictHostKeyChecking=no`. RED offline
(exit `11` without a mismatch), an AWAY site and an ambiguous name (exit `8`)
are not fallback triggers either: report them.

## Exit-code contract

| Code | Meaning | Commands |
|---|---|---|
| 0 | Success. For `status <device>`: GREEN | all |
| 1 | Internal or protocol failure | all |
| 2 | Usage error or invalid configuration | all |
| 3 | Daemon not running / socket unreachable | all that query the daemon |
| 4 | Unknown device or site | device commands, `--site` |
| 5 | Device has no usable address, is offline, or belongs to an AWAY site (pass `--force` to `ssh`/`exec`/`resolve` to try anyway) | `ssh`, `exec`, `resolve`, `trust` |
| 6 | SSH host key does not match the pinned identity (never overridable by flags) | `ssh`, `exec`, `resolve` |
| 7 | Refused by policy: scan outside limits, trust or forget not confirmed, device has no pinned host key (`ssh`/`exec`; `--unpinned` to let OpenSSH decide), address not identity-verified (`resolve`; `--force` prints it anyway), installed version outside `version --require`, update held (`update --hold`) | `discover --scan-cidr`, `trust`, `forget`, `adopt`, `ssh`, `exec`, `resolve`, `version --require`, `update` |
| 8 | Ambiguous device name: it exists at several sites; use `site/name` | device commands |
| 10 / 11 / 12 | `status <device>` is YELLOW / RED / GRAY (GRAY includes AWAY) | `status <device>`, `doctor` |
| 10 | A newer release is available | `update --check` |
| 0 / 10 / 11 / 12 | ROS connection verified / verified with limits / failed / not verified; 7: a permission or a person is needed ([ROS.md](ROS.md#what-connected-means)) | `ros connect`, `ros check`, `ros status <device>` |
| 124 | `exec --timeout` expired; the local ssh was stopped (the remote command may still be running, see below) | `exec` |
| 255 | The OpenSSH client failed (connection, authentication, host key) | `exec`, `ssh` |
| anything else | For `exec` and `ssh`: the remote command's own exit code, passed through unchanged | `exec`, `ssh` |

`lablink status` without a device always exits 0 when the daemon answered.
It lists the devices of the sites you are at (`--site <id>` for one site,
`--all` for every site); `sites` in the same JSON summarizes every site.

Because `exec` passes remote exit codes through, a remote command that itself
exits with 3-7 is indistinguishable from a LabLink error by exit code alone.
Use `--json`: LabLink errors always have `"status": "lablink_error"` and an
`error.code` string; remote results never do.

## Tunnels and loops

Scripts written for LabLink before 0.4.4 need two changes. Both new forms work
from 0.4.4 on.

| Before 0.4.4 | Since 0.4.4 |
|---|---|
| `lablink ssh DEV -- -N -L 8765:127.0.0.1:8765` | `lablink ssh DEV --ssh-opt=-N --ssh-opt=-L8765:127.0.0.1:8765` |
| `while read -r x; do lablink exec DEV "..."; done < list` | `while read -r x; do lablink exec -n DEV "..."; done < list` |

- After `--` comes the remote command only. The old tunnel form runs `-N` as a
  command on the device and fails there.
- `lablink exec` passes piped input to the command. Without `-n`, the first
  command in a loop can read the rest of the list, and the loop ends early
  without an error.
- A script that must also run with LabLink 0.4.3 or older can use
  `lablink exec ... </dev/null`, which means the same as `-n` in every version.

## Pinning a version (`version --require`, `update --hold`)

From 0.4.6 on; not in 0.4.4.

A script, preflight or frozen build that depends on one LabLink version
(argument placement, stdin handling, JSON) should check it before it runs
anything, and a machine that must stay on its version should hold updates.

```bash
lablink version --require '>=0.4.3,<0.4.4'          # exit 0 in range, 7 outside
lablink version --require '>=0.4.3,<0.4.4' --json   # same, with a JSON answer
lablink update --hold --reason 'frozen for a field test'  # refuse updates on this machine
lablink update --check                                # still reports (exit 10 if newer)
lablink update --unhold                               # allow updates again
```

`--require RANGE` takes comma-separated comparators that must all hold:
`>=`, `>`, `<=`, `<`, `=` (or `==`), and a bare version meaning exactly that
version. Versions compare numerically (`0.4.10` > `0.4.9`, a missing part is
0, so `<0.5` means any 0.4.x). A pre-release build (`0.4.4-rc1`) matches only
a range that itself names a pre-release, so `<0.4.4` never admits a 0.4.4
release candidate. An invalid range (`^0.4`, `>=0.4.x`) exits 2. The check is
offline and concerns this CLI, which is the installed package; `lablink
version --json` reports the daemon too.

```json
{"schema_version": 1, "version": "0.4.4", "git_sha": null, "require": ">=0.4.3,<0.4.4", "satisfied": false, "exit_code": 7}
```

`lablink version` on 0.4.4 and older does not know `--require` and exits 2
(usage), so a guard must stop on **any** non-zero exit, not only 7:

```bash
lablink version --require '>=0.4.3,<0.4.4' || { echo "wrong LabLink version" >&2; exit 1; }
```

**Update hold.** `lablink update --hold [--reason TEXT]` writes
`update-hold` in the state dir (`$LABLINK_STATE_DIR`, else
`$XDG_STATE_HOME/lablink`, else `~/.local/state/lablink`). While it exists:

- `lablink update` and `lablink update --migrate` refuse with exit 7 and
  print the reason (JSON error code `update_held`). Nothing is downloaded.
- `lablink update --check` still reports and adds a note that updates are held.
- The official installer (`scripts/install-linux.sh`, also what `lablink
  update` runs) refuses with exit 7 before downloading anything; `--dry-run`
  only notes the hold. Because `lablink update` always downloads the newest
  installer, this also holds machines on an older CLI that has no `--hold`:
  create the file by hand, e.g.
  `mkdir -p ~/.local/state/lablink && echo 'frozen for a field test' > ~/.local/state/lablink/update-hold`.
  (A plain-text file holds with its text as the reason.) That covers
  `lablink update` and the one-command installer; installing a `.deb` by hand
  with `apt` or `dpkg` bypasses it.
- The hold fails closed: a hold file that is empty, corrupt or unreadable
  still holds. `lablink update --unhold` (or deleting the file) lifts it.

## JSON shapes (schema_version 1)

All `--json` outputs carry `"schema_version": 1`. Fields are only ever added.

`lablink status --json`:

```json
{
  "schema_version": 1,
  "daemon": {"version": "0.4.2", "pid": 4242, "uptime_s": 24},
  "devices": [
    {
      "name": "jetson-a", "id": "site-alpha/jetson-a", "site": "site-alpha",
      "site_name": "Site Alpha", "site_state": "active",
      "label": "Jetson A", "color": "green",
      "ip": "192.168.50.18", "discovery": "located",
      "network": "online", "ssh_port": "open", "ssh_auth": "ok",
      "identity": "verified", "latency_ms": 2, "last_seen_ms": 3647,
      "username": "ops", "interface": "eth1", "network_name": "robot_net",
      "via": null, "monitoring": true, "reasons": [], "services": [],
      "profile": "jetson", "capabilities": ["network", "ssh", "gpu", "jetson"]
    }
  ],
  "site_mode": {"mode": "auto"},
  "sites": [{"id": "site-alpha", "name": "Site Alpha", "state": "active", "confidence": "high", "...": "..."}]
}
```

Enumerations: `color` green|yellow|red|gray; `network`
unknown|online|degraded|offline; `ssh_port` unknown|open|closed|filtered|disabled;
`ssh_auth` unknown|ok|failed|unavailable|disabled; `identity`
unknown|unverified|verified|mismatch; `discovery` never_seen|located|searching;
`site_state` active|away|unknown. `profile` is
`generic_linux`|`jetson`|`gpu_workstation`|`ros2_host`|`network_only`|null and
`capabilities` a subset of `network`, `ssh`, `gpu`, `ros2`, `jetson`,
`gateway`. A test (`status_json_schema_is_stable`) pins the exact key set. `lablink inspect --json` also carries `overrides` (runtime label, username, monitoring, profile, ssh).

For a non-GREEN device, `lablink status <device>` (human output) adds an explanation: what failed, what still works, the likely cause and the next step. It is derived from the same JSON fields, so agents can rely on `reasons` and the exit code.

`lablink exec jetson-a "uname -a" --json`:

```json
{
  "schema_version": 1, "device": "jetson-a", "id": "site-alpha/jetson-a", "ip": "192.168.50.18",
  "user": "ops", "command": "uname -a", "status": "ok", "exit_code": 0,
  "timed_out": false, "duration_ms": 41, "stdout": "Linux ...\n", "stderr": "",
  "stdout_truncated": false, "stderr_truncated": false, "ssh_error": null,
  "advice": null, "identity_pinned": true
}
```

When OpenSSH itself fails (exit 255), `ssh_error` classifies it and `advice`
(added in 0.3.0) gives the safest next step, for example installing a key
with `lablink copy-id` after an authentication failure, or the security stop
for a changed host key.

Errors from any `--json` command:

```json
{"schema_version": 1, "status": "lablink_error", "exit_code": 3,
 "error": {"code": "daemon_unavailable", "message": "lablinkd is not running ..."}}
```

`error.code` is one of `daemon_unavailable`, `device_not_found`, `unreachable`,
`identity_mismatch`, `refused`, `conflict`, `busy`, `bad_request`, `internal`,
`protocol`, `invalid_config`, `ambiguous`. For `ambiguous`,
`error.candidates` lists `{"id", "site_name", "name"}` for every match.

`lablink sites --json` and `lablink site --json` report the site mode
(`{"mode": "auto"}` or `{"mode": "manual", "site": "<id>"}`), every site's
`state`, `confidence` (`none`|`low`|`medium`|`high`|`manual`), `evidence`,
networks and device counts, and the local signals.

## Doctor (`lablink doctor`)

`lablink doctor [DEVICE...] [--site ID | --all] [--expect DEVICE]... [--json] [--timeout S] [--config PATH]` runs read-only health checks (SSH, GPU, thermal, disk, ROS 2 install, CycloneDDS interface, reachability) and prints a one-screen verdict. By default it checks the devices of the site(s) you are at. Checks come from the `checks:` section of each site in the config (see `config/example.yaml`); a device without an entry gets its profile's default checks (below), and otherwise its implicit checks (`ssh`, reach-via-gateway for `ssh: false` devices behind a gateway, or a `network` check from the daemon's state for directly attached `ssh: false` devices). Each device uses one batch SSH session through the same path as `lablink exec` (identity mismatch is a security stop: nothing is run). The checks are fixed command templates; no config value is ever run as a command.

| Profile | Default checks |
|---|---|
| `generic_linux` | disk, temperature |
| `jetson` | disk, Jetson GPU, temperature |
| `gpu_workstation` | disk, NVIDIA GPU, temperature |
| `ros2_host` | disk, ROS 2 |
| `network_only` | none |

Exit codes: 0 all devices GREEN (`ready`) or none red, yellow or gray but at least one expected off (`standby`), 10 worst is YELLOW (`degraded`), 12 worst is GRAY (not located), 11 any RED (`not_ready`; red outranks gray), 3 daemon unavailable, 4 unknown device, 8 ambiguous name. Devices of AWAY sites (`--all`) are reported with `"away": true` and never count toward the verdict or the exit code.

### Expected off (`availability: on_demand`)

A machine that is meant to be asleep or powered off (a workstation that suspends, a Jetson that is switched off between uses) is not a failure. Mark it in the config:

```yaml
devices:
  - name: gpu-workstation
    availability: on_demand   # default: always
```

The verdict is `ready` only when every device in scope is up; it is `standby` (exit 0) when nothing is red, yellow or gray but at least one non-AWAY device is expected off. Nothing that should be up is down, but not everything is up: do not treat `standby` as `ready` when the task needs the off machine.

When an `on_demand` device does not answer, doctor reports **`asleep/off (expected)`** instead of RED: `"expected_off": true`, `"color": "gray"`, the `ssh` check is `skip` with `asleep/off (expected): <why>`, and the device **does not count** toward the verdict or the exit code (the same as an AWAY device). RED is reserved for a device that should be up and is not. Only a machine that did not answer counts: the SSH client timed out, had no route, the host is down, or the gateway hop was closed with no host to connect to (`Connection closed by UNKNOWN port 65535`, what a suspended machine behind a gateway looks like), or the daemon has not located it. Everything else stays as before even for an `on_demand` device: host-key or identity mismatch (exit 6, a security stop), authentication failure, `connection refused` (the host is up, its SSH server is not), a session that ran and failed a check, a session that timed out after connecting. A device reached through an off `on_demand` gateway (`robot-a` via `jetson-a`) that is itself unreachable is off too, with the reason `gateway jetson-a off (expected)`.

`--expect DEVICE` (repeatable, `name` or `site/name`) says that device must be up right now: for this run it is treated as `always`, so it is RED if it does not answer, and a device behind it stays GRAY or RED. An unknown name exits 4. If everything in scope is expected off the verdict is `standby` and the exit code is 0. `--expect` on a device that is down gives `not_ready` and exit 11.

`lablink status` and `status <device> --json` are unchanged: they keep reporting the daemon's raw color (an unreachable device is RED or GRAY there) and do not read `availability`. Only doctor, and the desktop app's Health tab (blue-grey, never red), apply it.

Every exit code keeps its meaning; only the set of devices that count changes. A config with `availability` needs 0.4.4 or newer on the CLI, the daemon and the desktop app: older builds reject the unknown key (`lablink check-config` fails).

```json
{"schema_version": 1, "verdict": "ready|standby|degraded|not_ready", "scope": "Site Alpha",
 "devices": [{"name": "jetson-a", "id": "site-alpha/jetson-a", "site": "site-alpha", "away": false,
   "color": "green", "availability": "always|on_demand", "expected_off": false,
   "ip": "10.9.0.11", "via": null,
   "checks": [{"id": "ssh", "kind": "ssh", "label": "SSH", "status": "ok|warn|fail|skip", "detail": "host key pinned"}],
   "duration_ms": 812}]}
```

A check with `"status": "skip"` and `"not_checked": true` (since 0.4.6; left out otherwise) could not run, for example because the device was not found or had no SSH session: nothing is known. `skip` without it means that there is nothing to check, such as no temperature sensor.

Devices are sorted by site and name, and checks keep their configured order (`ssh` first); keys are in a fixed order. Only measured values (`duration_ms`, and live readings such as GPU utilization, temperatures, disk use and rtt inside `detail`) change between runs; compare on `verdict`, `color`, `expected_off` and `status`. `availability` and `expected_off` (added in 0.4.4, `schema_version` stays 1: additive) are absent in older reports and default to `always` and `false`. A `skip` never degrades a device; GRAY devices and failed sessions skip their remaining checks.

## Suggested agent instructions

For an agent's instruction file (for example `CLAUDE.md` or `AGENTS.md`):

```markdown
## Lab machines
- Use LabLink for every robot/Jetson/workstation connection. Do not scan or guess IPs.
- Start lab diagnostics with `lablink doctor --json` (read-only; verdict `ready` = everything is up; `standby` = exit 0 but some machine is expected off, wake it only if the task needs it). A device with `"expected_off": true` is asleep or powered off by plan: do not treat it as a failure, and do not try to wake or work around it unless the user asked; `--expect <device>` makes one RED if it is down.
- Per device: `lablink status <device> --json` (exit 0 = ready, 10 yellow, 11 red, 12 gray or away, 3 = daemon down, 8 = ambiguous name).
- Use `site/name` when a name exists at several sites; `lablink sites` shows where the user is.
- Run commands with `lablink exec <device> "<cmd>" --json --timeout <s>`; remote exit code is preserved.
- A host-key mismatch (exit 6 / identity "mismatch") is a security stop: report it, never bypass.
- Manual discovery/SSH only if LabLink is unavailable (exit 3 / binary missing) or explicitly cannot resolve the target (still gray and not away, or `resolve` exits 5, after one `lablink discover`).
- A host-key mismatch, an AWAY site, an ambiguous name or another refusal never triggers the fallback.
```
