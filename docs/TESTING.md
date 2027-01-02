# LabLink tests

Run everything with `cargo test --workspace --locked` (the soak test is opt-in, see below). The ordinary suite needs no robot, lab network or running LabLink.
Additional foreign-user and kernel permission probes require root in a
disposable container (see below). All tests isolate state and socket
directories. The hostile SSH configuration
tests are opt-in and rewrite the test user's SSH config, so run them only in
disposable containers. Root-only foreign-user tests drop a child UID inside
the container; ordinary runs explicitly skip those probes. No test changes
network configuration or the systemd user manager.

Kinds:

- **unit**: pure logic, no I/O beyond memory.
- **integration (simulated)**: complete daemons (real Unix socket, real SQLite,
  real task structure) run in-process against `lablink_daemon::testing::FakeNet`,
  a deterministic simulated network behind the `Prober` trait, including
  simulated gateways, gateway MACs and Wi-Fi SSIDs for site detection.
- **localhost**: touches this machine only (loopback sockets, the kernel's
  netlink tables, `/proc/net`, `ssh-keygen`, `/bin/sh`).

| Crate | Kind | What they cover |
|---|---|---|
| lablink-core | unit | sites: migration of the single-site layout to site `default`, mixing old and new layouts refused, two-site validation, `site/name` references, invalid site ids, names, interfaces and SSIDs; site detection: evidence strengths (host key on the site's own network, gateway MAC, device MACs, subnet, gateway IP, SSID and interface hints, a different gateway MAC counting against), confidence, ACTIVE / AWAY / UNKNOWN decisions, ties, manual override, scan permission; profiles and capabilities, explanations for every non-GREEN state (security stop never suggests SSH, AWAY suggests switching site), YAML writer round trip, the shipped example config, CIDR parsing, allowlist, /8 /12 /16 and public-range rejection, attachment rule, config validation (unknown keys, duplicates within a site, malformed YAML with line numbers, ssh options and binaries that could weaken checks, oversized files), hysteresis, port debounce, identity classification, color rules (AWAY is GRAY, mismatch always RED), IPC wire format and tolerance of missing params, client-side socket peer check, default paths never in /tmp or relative to the current directory, files other users could change (POSIX ACLs included, and paths the kernel would refuse), programs never taken from relative `PATH` entries |
| lablink-core::ssh | unit | copy-id uses the pinned options and refuses unpinned targets, host-key options first and extras cannot weaken them, exec is BatchMode with the command as one argument, ProxyCommand through a pinned gateway, exit-code preservation, timeout kills the process group, 16 MiB capture cap, ssh failure classification, login probe and exec share identity options |
| lablink-core::ssh | localhost | fingerprints equal `ssh-keygen -lf` for ed25519/ecdsa/rsa; known_hosts lookups through hashed entries and `[host]:port`; the possession proof against a real `sshd`, directly and through a gateway: replayed public keys, printed text and exit codes, forged disconnects and KEXINIT offers never prove; a hostile `~/.ssh/config` cannot vouch for a key or turn a failure into a security stop (these two rewrite the real `~/.ssh/config`, so they run only with `LABLINK_TEST_HOSTILE_SSH_CONFIG=1`, in disposable containers) |
| lablink-core::ssh | localhost | the possession proof releases every descriptor and process it opened, even when the gateway command leaves a detached process behind |
| lablink-core::ssh | localhost | an `ssh` planted in the current directory is never run by `run_captured`, the possession proof or a gateway hop's shell, with `.` and empty `PATH` entries first |
| lablink-core::platform | unit | `/proc/net/route` default gateways, `/proc/net/arp` parsing, no SSID for a wired or nonexistent interface |
| lablink-discovery | unit + localhost | netlink parsing incl. truncated/garbage input, a real kernel netlink dump, TCP open/refused/timeout on loopback, unprivileged ICMP to loopback (skips if not permitted), bounded sweep concurrency, cancellation |
| lablink-daemon | unit + localhost | SQLite roundtrip, corrupt and truncated database recovery, retention, /proc stats, gateway probe snippet run in a real `sh`, ssh/exec refused through an unverified gateway, MISMATCH survives losing the address, symlinked socket directory refused |
| lablink-daemon | localhost | the real `lablinkd` refuses a state directory other users can rearrange, a world-writable configuration and a configuration on a pipe (`--config /dev/stdin`) |
| lablink-daemon | unit (simulated) | identity attacks from the LAN through the registry: forged mDNS/DNS answers, replayed keys and foreign MAC sightings never move or verify a pinned device, import a `known_hosts` entry, point outside the lab or flip the site; a contradicting key is a mismatch; a key-verified sighting displaces a squatter |
| lablink-daemon | integration (simulated) | adopt never pins; located/verified/GREEN; IP change found by scan + host key; host-key mismatch RED and never accepted; intermittent loss never OFFLINE; history records transitions only; restart restores identity and history; corrupt cache; graceful shutdown; second daemon refused; no runaway tasks or fds; scans only touch allowlisted attached networks; reassigned DHCP addresses; password-only server YELLOW; explicit trust incl. key change between preview and confirm; malformed/oversized IPC requests; gateways |
| lablink-daemon | integration (simulated) | the other site is AWAY, never probed and never a failure; manual override and return to Auto; the same name at two sites and ambiguity errors; gateway MAC evidence and a changed gateway MAC; a host-key tie resolved by learning; migration of a single-site cache (bare device keys become `default/<name>`) |
| lablink-cli | unit | table alignment with ANSI codes, completion candidates |
| lablink-cli | integration (simulated + localhost) | the real `lablink` binary against an in-process daemon and a fake `ssh`: exit codes 0/3/4/5/6/7/8/10/11/12/124, JSON error shape, status JSON keys, exec passthrough, pinned host-key arguments, timeouts, offline/mismatch refused before ssh starts; `init` from empty dirs (never selects a network by itself, refuses public/oversized scans); export/import without secrets (pins and commands dropped by default); `sites`, `site use/add/rename`, `--site`/`--all`, AWAY refusal with the switch command, ambiguous names (exit 8) and `site/name` completion |
| lablink-gui | unit | wizard selects nothing by default and scans only with both ticks on an allowed range, settings and site management validation, device-edit diffs, adopt form (site choice), lifecycle steps, terminal argument shapes, color/indicator mapping, worker JSON shapes against a fake socket |
| lablink-core::doctor | unit | check planning, script generation and parsing, verdict and exit codes (AWAY devices ignored), network-only devices, profile check selection, site scope |
| lablink-setup | unit + localhost | interface classification with the daemon scan rule, config writes (0700 directory, 0600 exclusive temp file, validate, backup, atomic), init with a site and merging a site into an existing config, export/import hardening, support-bundle redaction (adversarial: IPv4/IPv6, MACs, fingerprints, `.local` names, home paths, tokens, names inside dotted host-key aliases), the bundle never clobbers files, the packaged unit equals the generated one, service actions refused when the systemd user manager belongs to another configuration |

## ROS Connect

Six layers; only the first runs in CI:

- `cargo test -p lablink-ros`: diagnosis, planning and the repair engine
  against a simulated pair of machines, including permissions, rollback, an
  interrupted repair, an undo that fails, and what the daemon may not do.
- `tests/ros-harness/run.py --build`: 27 scenarios, each a workstation and a
  robot container with real ROS 2, `lablinkd`, OpenSSH with a pinned key and,
  where needed, iptables or ufw. Every scenario checks the diagnosis, the
  resulting state, that `ros2 topic echo/pub` works both ways where a
  connection is claimed, that the robot's node kept its process id and that
  no probe is left. `--list` names them; `--json FILE` keeps the results.
- `tests/ros-sources/sources.py --build --bin DIR`: computers ROS data comes from
  that are not a robot with ROS in `/opt/ros`: containers, source builds,
  workstations in between, services of other accounts, several domains, bags;
  other distributions; services, parameters and actions by relay, with stale,
  cut and forbidden calls. Criteria: `tests/ros-sources/CRITERIA.md`.
- `tests/ros-sources/newuser.py --deb FILE --out DIR`: a fresh desktop, the
  package, real clicks: seconds and steps from the first start to the first
  message.
- `tests/ros-harness/isolated.py --bin target/debug`: this computer connects
  to a robot of a distribution it does not have, through a container LabLink
  builds; packages, `/opt/ros` and shell files are compared before and after.

- `tests/ros-harness/reconnect.py BIN_DIR`: this computer's own ROS with user
  packages and a virtual environment that break Humble's `ros2 security`,
  against a simulated robot. After every connect, disconnect and change of the
  transport the very first `ros2 topic list -t` must show exactly the robot's
  topics and types; an empty list fails.
- `tests/ros-harness/relay_protocol.py`: the relay program against a hostile
  or broken other end (floods, oversized and repeated offers, forbidden
  names, silence) and next to another robot's relay.
- `tests/ros-harness/accounting.py`: does the relay know exactly what DDS lost
  before it could read it? Real publishers on each ROS version and DDS, a
  relay that stands still, publishers that end or restart meanwhile.
- `tests/ros-harness/realconnect.py`: direct connects to one real machine, one
  after another, with a trace of every datagram on both ends.
- `tests/ros-campaign/account.py`: follows every message and command through
  the complete program, under CPU load, stalls, cuts and broken sessions.
  `test_recorded.py` tests the checker itself.
- `tests/ros-harness/realhw.py`: this computer and one real machine that only
  SSH reaches (a userspace tailnet): diagnosis, repeated connects, faults on
  the robot's side, interrupted connectivity, expiry, resource use. It runs
  one test node in a directory you name, never uses `sudo` there and
  interrupts only its own forwarder.

- `tests/ros-campaign/`: up to 64 complete LabLink clients of mixed
  distributions against a robot that replays recorded GO2 sensor data; weak
  links, roaming, several robots, scaling. See its README. It needs a
  recording of your own.

They need Docker and about 5 GB, use their own container networks
(10.213.0.0/16, 10.214.0.0/16) and never touch the installed LabLink. They
are simulation: no radio, no robot, no ARM64.

## Transport modes

Thresholds first: `tests/ros-transport/THRESHOLDS.md`. BIN is a directory with
`lablink` and `lablinkd`; the images are those of `tests/ros-harness`.

```bash
tests/ros-transport/run.py --bin BIN --old OLDER_BIN      # 28 faults and changes, about 6 minutes
tests/ros-transport/never_relay.py --bin BIN               # `dds` and `direct` never lead to a relay, 9 cases, 7 minutes
tests/ros-transport/perf.py --bin BIN --rmw cyclone --out latency.json    # 12 minutes, quiet computer
tests/ros-transport/perf.py --bin BIN --part recovery --out recovery.json
tests/ros-transport/perf.py --bin BIN --part idle --out idle.json
tests/ros-harness/realmodes.py BIN OUT.json ...           # one real machine; read realdds.py first
```

`run.py` watches for relay processes on both machines all the time, so a relay
that should not exist is seen even if it lives for a moment.

## Files workspace

The automated suite uses disposable loopback OpenSSH/SFTP servers, isolated keys and temporary directories. It does not use production device filesystems. Each server is pinned with a generated fixture key; the tests verify that inherited settings cannot weaken that pin.

The `LABLINK_REQUIRE_SFTP_TESTS` setting turns an unavailable sshd into failure. Without it, the SFTP fixture can print SKIP and return early while Rust reports the enclosing test as passed.

Targeted Files commands:

```sh
LABLINK_REQUIRE_SFTP_TESTS=1 cargo test --locked -p lablink-files --test sftp
cargo test --locked -p lablink-files --test safety
cargo test --locked -p lablink-files --test compatibility
```

Linux syscall fault tests execute in isolated child processes and inject actual write/fsync errors. Other platforms do not establish those Linux results. The Unix mode-permission assertion in `permission_errors_and_conflict_wait_cancellation` is skipped when the test process runs as root; protocol permission-denial tests provide separate evidence.

### Transfers and the filesystem

| Case | Named tests | Proof boundary |
|---|---|---|
| Recursive round-trip, Unicode/shell-like names, empty files/folders, symlink skipping | `bidirectional_recursive_bytes_names_empty_files_and_symlinks` | Real fixture SFTP byte equality and planning behavior; no shell manipulation of transfer names. |
| Conflict decisions and no-overwrite | `explicit_collisions_both_directions_and_no_clobber_rename`, `recursive_folder_merge_and_keep_both_are_explicit`, `changed_destination_after_conflict_does_not_overwrite` | Skip/Keep Both preserve existing bytes; file Replace and remote rename refused; explicit directory merge. |
| Independent/concurrent writers | `concurrent_sftp_sessions_publish_one_complete_winner`, `independent_writer_and_symlink_win_without_being_overwritten`, `failed_publication_is_uncertain_and_never_removes_competing_file` | One complete no-overwrite winner or preexisting writer preserved; no deletion of competing files. |
| Local capabilities and leases | `local_capabilities_refuse_ancestor_symlinks_and_traversal`, `capabilities_do_not_follow_a_substituted_parent_into_a_decoy`, `directory_leases_conflict_in_process_and_across_processes` | Pinned directory operations and cooperating-writer locks; no same-UID hostile isolation claim. |
| Local persistent stage substitution | `staging_cleanup_preserves_substituted_payload_and_directory`, `failed_exclusive_creation_and_publication_preserve_existing_files`, `local_staging_content_edit_is_refused_before_publication` | Existing/substituted entries retained or publication refused when changes are visible before checks. |
| Directory replacement | `source_changes_with_restored_mtime_and_directory_substitution_are_refused`, `newly_created_and_existing_local_destination_directory_swaps_are_refused` | Persistent local source/destination directory replacements detected. |
| Remote symlinks and ancestors | `remote_symlink_ancestors_and_destination_links_refused`, `persistent_remote_ancestor_swaps_after_conflict_and_source_open_are_refused`, `noncanonical_download_source_cannot_hide_a_symlink_ancestor` | Persistent path substitutions and noncanonical source spellings refused. |
| Local/remote source edits | `replaced_source_after_planning_is_refused_before_copy`, `source_changes_with_restored_mtime_and_directory_substitution_are_refused`, `growing_and_truncated_sources_in_both_directions_are_refused` | Selected persistent inode/size/content changes detected; no immutable snapshot guarantee. |
| Persistent remote source symlink | `persistent_symlink_substitution_of_remote_source_is_refused` | Visible post-open pathname substitution refused before payload bytes. |
| Remote source race remains | `documented_sftp_open_swap_restore_limit_is_reproduced` | Successful unintended-source transfer is reproduced. Passing means the limitation remains observable. |
| Persistent remote stage edits | `same_metadata_remote_staging_substitution_is_refused` | Pathname hash detects persistent substitutions before final publication checks. |
| Remote publication race remains | `documented_sftp_last_path_swap_limit_is_reproduced` | Successful unintended-byte publication is reproduced. Passing is not mitigation. |
| Remote staging removal | `finished_uploads_leave_only_the_files_themselves`, `an_upload_cut_off_is_cleaned_up_later`, `a_record_never_deletes_what_somebody_else_put_there` | Nothing hidden after an upload; interrupted ones are removed later by their record; changed files and those of older versions are kept. |
| Remote staging that is not ours | `remote_staging_collision_and_substitution_never_authorize_cleanup`, `server_write_and_fsync_refusals_never_publish_and_clean_up` | No deletion of candidates that others own or of substitutes. |
| Unsupported extensions/rename | `missing_publication_extensions_are_refused_before_writing`, `unsafe_server_rename_is_reproduced_and_files_refuses_it` | Upload/rename refuse instead of unsafe fallback; direct unsafe-server behavior is distinct from Files behavior. |

### Interruptions, faults and identity

| Case | Named tests | Proof boundary |
|---|---|---|
| Cancel before/after publication | `cancellation_at_commit_boundaries_reports_confirmed_publication`, `download_cancellation_at_publication_boundaries_preserves_confirmed_status`, `cancellation_and_retry_preserve_destination_and_cleanup_staging` | Cancellation states and retained confirmed files; safe retry with explicit conflict handling; no partial file stays. |
| Transport interruption | `transport_loss_mid_copy_never_publishes_partial_file`, `disconnection_during_operation_is_an_error` | Before-publication loss produces error without partial destination. No power-loss durability claim. |
| Actual protocol denial | `server_write_and_fsync_refusals_never_publish_and_clean_up` | Real server write/fsync permission statuses block publication. |
| Local storage faults | `actual_local_write_failure_in_isolated_child_never_publishes`, `kernel_injected_local_enospc_never_publishes`, `kernel_injected_local_fsync_eio_never_publishes` | Actual selected kernel errors prevent publication. |
| Synthetic boundary faults | `scheduled_io_faults_never_publish_partial_files` | Transfer error handling at scheduled checkpoints; distinguish from actual syscall/protocol fault tests. |
| Host-key pin | `unavailable_subsystem_and_pinned_key_mismatch_fail_closed` | SFTP unavailable or incorrect pinned identity refuses connection. |
| Trust/route resolution | `changed_trust_and_daemon_ambiguity_stop_transfers`, `trust_change_during_conflict_wait_prevents_publication`, `trust_revoked_after_copy_starts_preserves_old_destination`, `host_key_file_changes_during_both_directions_stop_before_publication`, `trust_refusal_is_latched_even_after_state_is_restored` | Observed changes refuse and latch, preserving existing destination bytes. |
| Inherited SSH settings | `files_connection_refuses_inherited_local_command`, `spaced_known_hosts_path_cannot_add_an_unpinned_trust_file`, `inherited_known_hosts_command_cannot_bypass_a_wrong_pin` | Selected command and alternate-trust bypasses blocked by actual OpenSSH. |
| Compatibility and monitoring | `old_daemon_refusal_explains_matching_daemon_requirement`, `incompatible_security_build_is_refused_before_resolution`, `slow_valid_identity_checks_do_not_starve_transfer_or_cancellation` | Incompatible daemon refused; slow valid checks do not starve cancellation or useful work. |
| Worker pressure/teardown | `bounded_queue_cancelled_jobs_and_browsing_during_conflict`, `saturated_gui_events_refuse_conflict_without_blocking_active_transport`, `failed_connection_and_drop_reap_the_private_ssh_child` | Bounded queues, browsing independence, conflict fail-closed handling and selected child reaping. |

Daemon registry tests separately cover site-aware Files resolution, duplicate keys and mismatched identity. Existing general SSH/security tests remain required; Files tests do not replace them.

### Ambiguous replies, staging and cleanup

| Case | Test | Evidence |
|---|---|---|
| Untrusted browse status text | `browse_status_errors_hide_hostile_server_instructions` | Trusted guidance hides server instructions, control characters and bidi text. |
| OPEN reply lost | `lost_open_reply_reports_candidate_without_claiming_ownership_or_deleting` | Real server creates a stage; a disposable transport wrapper suppresses HANDLE. Worker reports creation-unconfirmed path without claiming ownership or deleting it. |
| Stage lifecycle and cancellation | `staging_lifecycle_distinguishes_cancellation_and_publication_acknowledgement` | Created/Published stages remain diagnosable; before/after publication states preserve confirmed file integrity. |
| Publication refusal | `publication_refusal_has_uncertain_stage_diagnostic_and_preserves_competitor` | Uncertain stage diagnostic; concurrent destination bytes preserved. |
| Hardlink reply lost | `lost_publication_reply_reports_uncertainty_with_complete_destination` | Actual server publication succeeds; suppressed reply causes Uncertain reporting, zero acknowledged completions and retained complete destination. |
| Remote REMOVE denial | `a_server_that_forbids_deleting_keeps_the_upload_and_says_what_stays` | The upload counts as complete; the name that stays is reported and its record kept. |
| Missing destination | `missing_destination_directories_fail_before_staging_or_publication` | Local/remote missing directories fail without staging or publication. |
| Local cleanup failure | `interrupted_download_reports_failed_local_cleanup_without_deleting_foreign_entry` | Actual nonempty-directory removal failure is reported; foreign evidence survives cancellation. |

A staging file that cannot be removed safely is kept and reported; when LabLink may remove one is in the
[Files security review](files/SECURITY_REVIEW.md#removal-of-remote-staging-changed-in-046). Crash recovery, same-UID last-instruction local races and power-loss namespace persistence require distinct evidence.

These tests do not drive the desktop app itself. `scripts/gui-tour.py`
starts a real transfer in the rendered app, with fixture data.

## Security regression tests

Every confirmed security issue has a deterministic test that failed before
its fix. Run them all with the normal suite, or by area:

```bash
cargo test --workspace --locked                                  # everything
cargo test -p lablink-daemon --test identity_attacks             # LAN identity attacks
cargo test -p lablink-core --test openssh_tools                  # against real OpenSSH (sshd, ssh-keygen; skipped if absent)
cargo test -p lablink-cli --test cli unpinned                    # no TOFU behind the user's back
```

| Area | Tests |
|---|---|
| Authentication and credentials | `key_proof_sends_no_credentials_and_never_multiplexes`, `key_proof_against_a_real_sshd` (temporary sshd on 127.0.0.1; no auth attempt in its log), `auth_probe_never_creates_master` (no agent/X11/port forwarding), `copy_id_uses_the_pinned_options_and_refuses_unpinned`, clean-room "password isolation" |
| Trust and identity | `replayed_public_key_is_never_verified`, `replayed_host_key_fails_the_possession_proof`, `text_never_proves_possession`, `printed_text_and_exit_status_never_prove_possession`, `replayed_public_key_over_a_real_key_exchange_is_refused`, `key_proof_through_a_real_gateway`, `newkeys_found_only_as_a_packet_type_in_any_split`, `forged_pre_kex_disconnect_is_never_a_key_proof`, `forged_kexinit_offer_is_never_a_key_proof`, `forged_mdns_cannot_move_a_verified_pinned_device`, `contradicting_key_at_a_name_claimed_address_is_a_mismatch`, `key_verified_sighting_displaces_a_squatter`, `forged_mdns_cannot_import_an_ip_keyed_known_hosts_entry`, `known_hosts_entry_keyed_by_ip_alone_is_not_enough_for_a_history_only_address`, `revoked_key_is_never_taken_from_another_line`, `host_key_mismatch_is_red_and_never_accepted`, `trust_requires_confirmation_when_not_interactive`, `unpinned_devices_need_trust_or_an_explicit_opt_in` |
| Discovery and sites | `name_answers_cannot_point_outside_the_lab_or_inject_names`, `a_foreign_device_mac_cannot_flip_the_site`, `fuzz_parse_datagram` (50,000 netlink datagrams), `fuzz_keyscan_and_known_hosts_parsers` (20,000), `active_scans_only_touch_allowlisted_attached_networks`, `ambiguous_name_is_refused_until_one_site_is_confident` |
| Configuration, import, filesystem | `code_loading_forwarding_and_env_options_rejected`, `import_never_takes_ssh_options_even_with_replace`, `imported_checks_are_listed_with_their_parameters`, `deeply_nested_yaml_is_refused_quickly`, `notes_with_terminal_escapes_are_refused`, `fuzz_import_parse_and_plan` (5,000 hostile files), `config_is_private_and_a_planted_temp_symlink_is_not_followed` (and private backups), `socket_directory_is_created_private_and_must_be_a_directory`, `symlinked_socket_directory_is_refused`, `adversarial_bundle_leaks_nothing`, `a_missing_or_relative_home_is_never_a_shared_or_relative_directory`, `files_other_users_could_change_are_named`, `every_link_and_directory_on_the_way_is_judged`, `what_the_kernel_would_not_open_is_not_approved`, `an_acl_that_lets_another_user_write_is_refused`, `a_pipe_is_not_a_path_that_can_be_checked`, `the_private_group_is_the_primary_group_of_the_account`, `a_state_dir_others_can_rearrange_is_refused`, `a_configuration_others_can_change_is_refused`, `a_configuration_on_a_pipe_is_refused`, `only_a_trusted_absolute_lablink_is_run`, `relative_path_entries_never_select_a_program`, `a_program_in_the_current_directory_is_never_run` |
| Commands | `exec_is_batch_and_command_is_single_argument`, `verified_device_pins_host_key_first`, `ssh_binaries_and_options_cannot_inject`, `exec_start_is_one_quoted_word_and_never_a_new_directive`, `proxy_command_escapes_percent_outside_the_tokens`, `control_characters_are_shown_not_executed` |
| Release | clean-room steps "artifacts" (SHA256SUMS), "package privileges", "hostile import", "other local user", "remove .deb", tarball install/uninstall; CI jobs `dependencies` (cargo-deny, cargo-audit) and `secrets` (gitleaks); two `scripts/release.sh` runs with identical `SHA256SUMS` |

Static and dependency scans used before a release (containers, nothing
installed on the host):

```bash
cargo deny check && cargo audit --deny warnings
docker run --rm -v "$PWD":/src:ro ghcr.io/google/osv-scanner:v1.9.2 --lockfile /src/Cargo.lock
docker run --rm -v "$PWD":/src:ro -w /src semgrep/semgrep:1.99.0 semgrep scan --metrics=off \
    --config p/rust --config p/secrets --config p/github-actions --config p/command-injection
docker run --rm -v "$PWD":/repo:ro zricethezav/gitleaks:v8.21.2 git /repo --log-opts=--all --config /repo/.gitleaks.toml
docker run --rm -v "$PWD":/repo:ro -w /repo rhysd/actionlint:1.7.7
```

A clean scan does not prove the absence of vulnerabilities; it only rules
out the classes those tools know.

Soak tests (not run by default):

```bash
# simulated churn (devices appear/disappear, IP changes, SSH flaps, discovery)
LABLINK_SOAK_SECS=600 cargo test -p lablink-daemon --release --test daemon soak -- --ignored --nocapture
# real network, idle: samples resource usage every 60 s
scripts/soak.sh ~/.config/lablink/config.yaml /tmp/lablink-soak 1800 60
```

## Daemon startup (`scripts/test-daemon-startup-systemd.sh`)

`crates/lablink-daemon/tests/startup_readiness.rs` runs the real `lablinkd`
the way a service starts it and judges it with
`lablink_setup::service::wait_ready`, the check `lablink init`,
`lablink install-service` and the desktop app's Start button use: first
start, a daemon that exits at once (reported before the timeout, with its
own reason), one that never creates its socket, a socket on another path,
a non-private state directory left by 0.4.2 (tightened; config, pins and
history kept), and recovery after a failed start. No systemd is involved.

`scripts/upgrade-test.sh OLD_DEB` (CI `upgrade` job, Ubuntu 20.04, 22.04 and
24.04) installs an earlier release in a clean-room desktop container, sets up
a site, two trusted robots and an open SSH session, then installs the `.deb`
in `dist/` over the running old daemon and checks that state is untouched,
the old daemon is refused by security-sensitive commands, and everything
recovers after a restart. From 0.4.4 on it then goes back to the old `.deb` and
checks that devices, pins and configuration are still there. CI runs it from two baselines: 0.3.0 (built from
its pinned commit) and the published 0.4.3 `.deb`, fetched and verified by
`scripts/fetch-release-deb.sh` (the release's `SHA256SUMS` must match a hash
pinned in `ci.yml`, and the `.deb` must match `SHA256SUMS`). When a new
release is published, move the second baseline to it.

`scripts/test-daemon-startup-systemd.sh` drives a real systemd user manager
for a second account (uid 1001, umask 002) in a privileged clean-room
container: it reproduces the 0.4.2 failure with `OLD_DEB`, upgrades to
`NEW_DEB`, and, with `LIVE_TEST` set to the compiled
`lablink-setup` `systemd_live` test, runs the Start button's code path
against the real unit for both a failed and a successful start.

```bash
cargo test -p lablink-setup --test systemd_live --no-run   # prints the test binary path
OLD_DEB=dist-0.4.2/lablink_0.4.2_amd64.deb NEW_DEB=dist/lablink_<v>_amd64.deb \
LIVE_TEST=target/debug/deps/systemd_live-<hash> scripts/test-daemon-startup-systemd.sh
```

## Clean-room install test (`scripts/cleanroom.sh`)

A reproducible fresh-user run of the release artifacts, no lab hardware.
`scripts/release.sh` builds `dist/`; then

```bash
BASE=ubuntu:20.04 scripts/cleanroom.sh OUT_DIR   # also ubuntu:22.04, ubuntu:24.04
```

starts privileged containers on three private Docker networks:

- **desktop**: Ubuntu `$BASE` with systemd and a user `tester`. No Rust, no
  LabLink, no SSH client. Xvfb, xdotool and xwd only drive and capture the GUI.
- **robot-a** (network A, Site Alpha) and **robot-b** (network B, Site Beta):
  OpenSSH servers with their own host keys (user `robot`, password used once
  by `copy-id`).

Every step is recorded as PASS/FAIL with evidence in `OUT_DIR/results.md`;
any FAIL makes the script exit non-zero.

1. artifacts: `SHA256SUMS` verifies, `BUILDINFO` version and commit
2. fresh machine: no `cargo`, `rustc`, `ssh` or `lablink`
3. `apt install ./lablink_*.deb` (pulls the OpenSSH client); version and
   commit, user unit, desktop entry, icon, completion, copyright
4. GUI with no config shows the setup wizard (screenshot)
5. `lablink init` answered on stdin: site name, network by number, active
   scanning, service, completion
6. systemd user service active; `lablink ping`; shell completion
7. site detection: the only site is ACTIVE
8. `lablink discover`, `adopt`, `trust` (preview pins nothing, fingerprint
   compared with `ssh-keygen -lf` on the robot, then `--yes`)
9. YELLOW authentication explanation; `copy-id` (password via
   `SSH_ASKPASS`); GREEN; `exec` (output, exit code) and interactive `ssh`
10. `lablink doctor`; GUI screenshots of the managed device
11. `export` / `import` (no secrets), `support-bundle` (no addresses, MACs,
    fingerprints, user or device names)
12. two sites: the desktop moves from network A to network B; Site Alpha is
    AWAY (GRAY, exit 12, `exec` refused with exit 5, never probed), `site add` creates Site Beta and Auto
    selects it from network signals; active scanning only on the active
    site's network; the same device name at both sites; ambiguous names
    (exit 8, both candidates listed) and `site/name` references; manual
    override with `site use` and back to Auto; moving back to network A makes
    Site Alpha ACTIVE again; GUI site header and All Sites view
13. security stop: robot-a's host keys are regenerated; RED MISMATCH;
    `exec` and `ssh` refused with exit 6
14. daemon RSS and threads after the run
15. `apt remove`: binaries gone, configuration and pinned keys kept
16. GUI only, a second fresh user: wizard (nothing preselected), Discover,
    Inspect/Adopt, Trust (explicit pin), SSH Setup in a terminal, robot GREEN,
    all by clicks and keystrokes; verified through the CLI afterwards
17. tarball, a third fresh user without root: checksum, `./install.sh` into
    `~/.local`, `init`, daemon, discover; `./uninstall.sh` keeps user data,
    `./uninstall.sh --purge` removes it

The GUI steps click fixed coordinates in a 900x700 window; a layout change
can make them miss, which shows up as a FAIL with the screenshots to look at.
CI runs the same script on Ubuntu 20.04, 22.04 and 24.04
(`.github/workflows/ci.yml`, job `cleanroom`).

Clean-room output contains the containers' host-key fingerprints and the
Docker host's bridge address; keep it out of the repository.
