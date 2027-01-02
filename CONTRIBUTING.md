# Contributing to LabLink

Thank you for helping. Bug reports, documentation fixes and code are all
welcome.

## Before you start

- Security problems: follow [SECURITY.md](SECURITY.md), not a public issue.
- For a larger change, open an issue first to agree on the approach.
- By contributing you agree that your contribution is licensed under the
  Apache License 2.0 (see [LICENSE](LICENSE)).

## Build and test

The toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it on
first use.

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo deny check            # licenses, sources, bans, advisories
cargo audit                 # RustSec advisories
```

The GUI needs the usual X11/Wayland/OpenGL runtime libraries to start, but
building and testing need no extra system packages. The OpenSSH
cross-check tests use `ssh-keygen` when it is installed.

### What the tests may and may not touch

- Tests run complete daemons in-process on a simulated network
  (`lablink_daemon::testing::FakeNet`). They must never touch a real
  network, a real device, your `~/.config/lablink`, or your systemd user
  manager. CLI tests point `HOME` and every `XDG_*` directory at a temporary
  directory; LabLink refuses to drive a systemd user manager whose home
  differs from the caller's.
- **Never commit real data.** Use the fake names and documentation-safe
  addresses the tests already use (`jetson-a`, `robot-a`,
  `gpu-workstation`, `site-alpha`, `site-beta`, `10.9.0.0/24`,
  `192.0.2.0/24`, `02:00:00:..` MAC addresses, `fake_key("...")` host keys).
  No real hostnames, usernames, IP or MAC addresses, fingerprints, logs or
  cache databases.

### Clean-room and release builds

```bash
scripts/release.sh                         # .deb + tarball of HEAD, built in Ubuntu 20.04
BASE=ubuntu:22.04 scripts/cleanroom.sh     # fresh-user install test (Docker, privileged)
```

`scripts/release.sh` refuses a dirty tree and builds a clean `git archive`
of the commit, so artifacts always match one commit.

## Engineering rules

- Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and the module you are
  about to change first. Change the code that already does the job instead of
  adding a second copy, and delete what it replaces.
- Each piece of state has one owner. Device state belongs to `Registry`, behind
  its one mutex: no second lock, no copy elsewhere, no I/O while holding it.
- Keep the daemon small and predictable: no polling where an event exists,
  bounded memory.
- Split a file where its responsibilities differ, not at a line count. Add no
  trait or wrapper for a use that does not exist yet.
- Security-relevant behavior and every behavior change need a test that fails
  without them. Never weaken a check in `deny.toml` or the host-key code to get
  a build through.
- Moving code and changing it are separate commits.
- Update the document that already covers the subject; add no reports, status
  files or versioned copies. Recorded measurements and acceptance thresholds
  (`THRESHOLDS.md`, `CRITERIA.md`) are not edited after the run.
- No caches or build outputs in Git. Ask before adding a large file.
- Say what was run and what was not. A simulated robot is not a robot.
- Public JSON and the exit codes are a contract: add fields and enum
  variants at the end, never rename or renumber.
- Platform-specific code belongs in `lablink-core::platform`, `lablink-discovery`
  or `lablink-setup` (see [docs/PORTABILITY.md](docs/PORTABILITY.md)).

## Pull requests

- One logical change per pull request, with tests.
- `cargo fmt`, clippy with `-D warnings` and the full test suite must pass;
  CI runs them, plus the clean-room tests on Ubuntu 20.04, 22.04 and 24.04.
- Update the docs and `CHANGELOG.md` (under "Unreleased") when behavior
  changes. A change to the CLI contract (flags, argument placement, stdin
  handling, JSON, exit codes; see [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md))
  goes under `### Behaviour changes` and needs a minor version bump before
  1.0. JSON fields and exit codes are added, never renamed.
