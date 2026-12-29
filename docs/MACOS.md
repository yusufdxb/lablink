# LabLink on macOS

Apple Silicon only. LabLink.app holds the desktop app, the `lablink` command
and the `lablinkd` daemon from one build. No Rust or PATH change is needed to
run it.

Requirements: the macOS version in the app's `LSMinimumSystemVersion` (11.0 by
default). ROS Connect needs macOS 14 or newer, because current RoboStack
builds do.

## Install

The Mac version is an **unsigned preview**: it has no Apple Developer ID and
Apple has not checked it, so macOS blocks a downloaded copy until you allow it.

1. Download `LabLink-<version>-arm64-unsigned-preview.dmg` and `SHA256SUMS` from
   the release page into one folder, and check the image there:

       cd ~/Downloads
       shasum -a 256 -c SHA256SUMS --ignore-missing

   It says `OK` for the image. macOS may ask whether Terminal may read the
   Downloads folder: click Allow.
2. Open the image and drag LabLink to Applications (`~/Applications` also works,
   see below).
3. Open LabLink. macOS says "LabLink" Not Opened: click **Done**, not the
   highlighted Move to Trash.
4. Open System Settings, Privacy & Security, scroll down to Security, and click
   **Open Anyway** beside "LabLink" was blocked to protect your Mac. macOS asks
   once more: click **Open Anyway** again (not Move to Trash), then enter the
   name and password of an administrator. LabLink opens. This allows LabLink
   only. Do not turn Gatekeeper off.
5. Follow the setup in the app. It also starts the background service. macOS
   says that `lablinkd` can run in the background, and asks for access to the
   local network ([twice](#the-background-service)): click Allow.

To use the command in Terminal as well, or instead of the setup in the app:

    /Applications/LabLink.app/Contents/MacOS/lablink install-cli
    lablink init               # not after the setup in the app
    lablink install-service    # not after the setup in the app

The checksum shows that the download is intact, not who made it. To avoid a
downloaded program altogether, build the app yourself ([Building](#building)).

### /Applications

LabLink runs its own programs only if no other user could have replaced them.
macOS makes `/Applications` writable by the `admin` group; LabLink accepts
exactly that directory (administrators can change any program anyway) as long
as the app itself belongs to you or root and nobody else may write in it. Use
`~/Applications` if you do not want to depend on the other administrators.

### From a 0.3.x LabLink.app

Its `lablink update` cannot install this version. Quit LabLink, replace the app
in Finder, then run the new app's `lablink install-service`: the agent keeps its
label and is replaced in place.

## The command on PATH

`lablink install-cli` links `~/.local/bin/lablink` to the app's command and
never overwrites a file or another link. `--dir` chooses another directory.
`lablink uninstall-cli` removes only a link to a LabLink app.

## The background service

`lablink install-service` (also `lablink init` and the Start button) writes the
launchd agent `~/Library/LaunchAgents/local.lablink.lablinkd.plist`. It starts
at login, is restarted after a crash but not after a clean stop, and logs to
`~/Library/Logs/LabLink/lablinkd.log` (not rotated). An existing agent with the
same label is replaced in place. `lablink uninstall-service` removes it.

Stop it first if you started `lablinkd` by hand: two daemons never share one
state directory.

**PATH.** launchd gives the daemon `PATH=/usr/bin:/bin:/usr/sbin:/sbin`. A
helper installed elsewhere (Homebrew's `tailscale`, a container client) is not
found by name; configure its absolute path.

**Local Network privacy.** On macOS 15 and later LabLink needs your permission
to reach devices on the local network. macOS asks twice: for `lablinkd` (the service)
during the setup, and for LabLink (the app, and the ROS it starts) when you
first connect ROS. Choose Allow both times. The switches are in System Settings, Privacy & Security, Local Network. A
build without a Developer ID is a new program to macOS after every update, so it
asks again. Tailscale needs no permission. Running
`lablinkd` from Terminal does not show this prompt, because Terminal and its
children are exempt, so a Terminal test says nothing about the agent.

## A second, isolated instance

For trying a build beside the one you use, set all four:

    export LABLINK_LAUNCHD_LABEL=local.lablink.trial
    export LABLINK_CONFIG=$HOME/lablink-trial/config.yaml
    export LABLINK_STATE_DIR=$HOME/lablink-trial/state
    export LABLINK_SOCKET=$HOME/lablink-trial/d.sock

The agent then has that label, carries exactly the last three variables and
logs to `~/Library/Logs/LabLink/<label>.log`. The label must differ from the
normal one and the paths must lie outside the normal configuration and state.
Without the label, a LabLink or XDG override makes the service commands refuse.
Keep the socket path short (macOS allows about 100 characters).

## Update and roll back

    lablink update --check
    lablink update --app LabLink-<version>-arm64-unsigned-preview.dmg
    lablink update --rollback

An unsigned image downloaded with a browser cannot be installed this way: macOS
blocks its programs until you allow them, and LabLink does not do that for you.
`lablink update` then says so and changes nothing. Quit LabLink, replace the app
in Finder, open and allow it as in [Install](#install), and run
`lablink install-service`. `--rollback` does not know an app replaced in Finder.

Run the installed app's own `lablink`. A disk image needs its checksum: a
`SHA256SUMS` file beside it, or `--sha256 HEX`. An `.app` is checked by its
signature and its `BUILDINFO`. A checksum or an ad hoc signature shows that the
file is intact, not who made it: take both from a place you trust. An app
signed with a Developer ID is only replaced by one of the same team.

The new app is swapped into place in one step. If the agent ran the old app and
the new daemon does not answer, the old app is put back. The replaced app is
kept in `~/Library/Application Support/LabLink/rollback`; `--rollback` swaps it
back (and a second one swaps forward). Configuration, pins and SSH files are
never written; their SHA-256 is compared before and after. Quit and reopen an
open LabLink window. `lablink update --hold` also refuses both.

## Uninstall

    lablink uninstall            # keeps configuration and pins
    lablink uninstall --purge    # deletes them too

Removes the agent (only if it runs this app), the CLI link, the bash completion
file, the daemon log, the kept rollback app and the app itself, and lists what
it leaves. `--purge` also deletes the ROS 2 that LabLink installed. In a state
directory you named yourself it deletes only the files LabLink is known to
write. It refuses while another copy of LabLink uses the same configuration.

## Testing

    cargo test -p lablink-setup -p lablink-cli
    LABLINK_LIVE_LAUNCHD_DAEMON=$PWD/target/release/lablinkd \
      cargo test -p lablink-setup --test launchd_live

The second uses the real launchd with a temp home and its own label.
`scripts/test-macos-install.sh` takes two qualification disk images and runs
install, update, rollback and uninstall the same way.

## Building

    scripts/package-macos.sh     # dist/macos: LabLink.app, .dmg, BUILDINFO,
                                 # SBOM, SHA256SUMS

Needs Rust and the Xcode command line tools. See the script's header for its
variables. Signing defaults to ad hoc (`-`), and the image is then named
`-unsigned-preview` and carries a note on how to allow it. With
`LABLINK_SIGN_IDENTITY="Developer ID Application: ..."` the programs get the
hardened runtime and a timestamp, and the compiled ROS relays (only they) may
load your ROS environment's ad hoc signed libraries. Then:

    LABLINK_NOTARY_PROFILE=<profile> scripts/notarize-macos.sh dist/macos/LabLink-<version>-arm64.dmg

`LABLINK_HARDENED=1` gives an ad hoc build the hardened runtime too, to try what
the Developer ID build will do. The steps of a public release are in
[RELEASING.md](RELEASING.md#macos).

A qualification build (`LABLINK_QUAL_ENV_FILE`, the four variables above as
`KEY=VALUE` lines) has its own bundle id and carries the variables in
`LSEnvironment`. They apply when the app is opened from Finder or with `open`;
in a terminal, export them yourself. It refuses to become the normal agent.
