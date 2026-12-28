#!/usr/bin/env bash
# End to end on a real Mac, without touching the normal installation: from two
# qualification disk images (two builds) install into a temp home, run the
# agent, update, roll back and uninstall.
#
#   scripts/test-macos-install.sh QUAL_ENV_FILE OLD.dmg NEW.dmg
#
# QUAL_ENV_FILE is the one both images were packaged with
# (LABLINK_QUAL_ENV_FILE); SHA256SUMS must sit beside each image.
set -euo pipefail
die() { echo "test-macos-install: FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
[ $# = 3 ] || die "usage: $0 QUAL_ENV_FILE OLD.dmg NEW.dmg"
set -a
# shellcheck disable=SC1090
. "$1"
set +a
old_dmg=$2 new_dmg=$3
[ -n "${LABLINK_LAUNCHD_LABEL:-}" ] && [ "$LABLINK_LAUNCHD_LABEL" != local.lablink.lablinkd ] ||
    die "needs its own LABLINK_LAUNCHD_LABEL"
account_home=$HOME
export HOME
HOME=$(cd "$(mktemp -d)" && pwd -P)
mnt="$HOME/mnt"
plist="$HOME/Library/LaunchAgents/$LABLINK_LAUNCHD_LABEL.plist"
cleanup() {
    launchctl bootout "gui/$(id -u)/$LABLINK_LAUNCHD_LABEL" 2>/dev/null || true
    hdiutil detach -quiet "$mnt" 2>/dev/null || true
    rm -rf "$HOME"
}
trap cleanup EXIT
live="$account_home/Library/LaunchAgents/local.lablink.lablinkd.plist"
live_before=$(shasum -a 256 "$live" 2>/dev/null || true)

app="$HOME/Applications/LabLink.app"
cli="$app/Contents/MacOS/lablink"
mkdir -p "$mnt" "$HOME/Applications" "$HOME/.ssh" "$HOME/.local/state"
echo "private key" >"$HOME/.ssh/id_ed25519"
printf 'networks: []\ndevices: []\n' >"$LABLINK_CONFIG"
trust() { shasum -a 256 "$HOME/.ssh/id_ed25519" "$LABLINK_CONFIG"; }
trust_before=$(trust)

(cd "$(dirname "$old_dmg")" && shasum -a 256 -c --quiet SHA256SUMS) || die "checksums"
hdiutil attach -quiet -readonly -nobrowse -mountpoint "$mnt" "$old_dmg"
[ "$(readlink "$mnt/Applications")" = /Applications ] || die "no Applications link"
codesign --verify --strict "$mnt/LabLink.app" || die "signature in the image"
ditto "$mnt/LabLink.app" "$app"
hdiutil detach -quiet "$mnt"
codesign --verify --strict "$app" || die "signature of the copy"
ok "image mounted, app signed and copied"

info() { plutil -extract "$1" raw -o - "$app/Contents/Info.plist"; }
bundle_id=$(info CFBundleIdentifier)
[ "$bundle_id" != local.lablink.LabLink ] || die "qualification app has the normal bundle id"
[ "$(info LSEnvironment.LABLINK_LAUNCHD_LABEL)" = "$LABLINK_LAUNCHD_LABEL" ] || die "LSEnvironment"
info NSLocalNetworkUsageDescription >/dev/null || die "no local network description"
min=$(info LSMinimumSystemVersion)
for b in lablink lablinkd lablink-gui; do
    got=$(vtool -show-build "$app/Contents/MacOS/$b" | awk '$1 == "minos" {print $2}')
    [ "$got" = "$min" ] || die "$b needs macOS $got, Info.plist says $min"
done
ok "Info.plist: $bundle_id, macOS $min"
if [ -d "$app/Contents/Resources/ros-helpers" ]; then
    manifest=$(cd "$app/Contents/Resources/ros-helpers" && shasum -a 256 lablink-ros-relay-* |
        awk '{print $2 "=" $1}' | paste -sd, -)
    for b in lablink lablinkd lablink-gui; do
        grep -qF "$manifest" "$app/Contents/MacOS/$b" || die "$b has other relay checksums"
    done
    ok "relay checksums in the programs match the sealed relays"
fi

"$cli" install-cli >/dev/null
link="$HOME/.local/bin/lablink"
[ "$(readlink "$link")" = "$cli" ] || die "CLI link"
commit() { "$link" version | sed -n '1s/.*(commit \(.*\))$/\1/p'; }
daemon_is() {
    for _ in $(seq 50); do
        "$link" version 2>/dev/null | grep -q "running (commit $1" && return 0
        sleep 0.2
    done
    "$link" version
    return 1
}
old=$(commit)
"$link" install-service
daemon_is "$old" || die "daemon $old does not answer"
[ "$(plutil -extract AssociatedBundleIdentifiers.0 raw -o - "$plist")" = "$bundle_id" ] ||
    die "agent not associated with the app"
keys=$(plutil -extract EnvironmentVariables raw -o - "$plist" | sort | paste -sd' ' -)
[ "$keys" = "LABLINK_CONFIG LABLINK_SOCKET LABLINK_STATE_DIR" ] || die "agent variables: $keys"
launchctl print "gui/$(id -u)/$LABLINK_LAUNCHD_LABEL" | grep -q "state = running" || die "not running"
ok "CLI link and agent: daemon $old"

"$link" update --app "$new_dmg"
new=$(commit)
[ "$new" != "$old" ] || die "still $old after the update"
daemon_is "$new" || die "daemon not updated"
codesign --verify --strict "$app" || die "signature after update"
[ "$(trust)" = "$trust_before" ] || die "configuration or keys changed"
ok "updated $old -> $new, daemon restarted"
"$link" update --rollback
[ "$(commit)" = "$old" ] || die "rollback"
daemon_is "$old" || die "daemon not rolled back"
[ "$(trust)" = "$trust_before" ] || die "configuration or keys changed"
ok "rolled back to $old"

"$link" uninstall
[ ! -e "$app" ] && [ ! -e "$link" ] && [ ! -L "$link" ] && [ ! -e "$plist" ] || die "left behind"
! launchctl print "gui/$(id -u)/$LABLINK_LAUNCHD_LABEL" >/dev/null 2>&1 || die "agent still loaded"
[ "$(trust)" = "$trust_before" ] || die "uninstall touched configuration or keys"
ok "uninstalled, configuration and keys kept"

mnt_app() {
    hdiutil attach -quiet -readonly -nobrowse -mountpoint "$mnt" "$1"
    ditto "$mnt/LabLink.app" "$app"
    hdiutil detach -quiet "$mnt"
}
mnt_app "$old_dmg"
"$cli" install-service >/dev/null
"$cli" uninstall --purge
[ ! -e "$app" ] && [ ! -e "$LABLINK_CONFIG" ] && [ ! -e "$LABLINK_STATE_DIR" ] || die "purge left"
[ -f "$HOME/.ssh/id_ed25519" ] || die "purge removed an SSH key"
ok "purged, SSH key kept"

[ "$(shasum -a 256 "$live" 2>/dev/null || true)" = "$live_before" ] || die "the normal agent changed"
ok "the normal agent is as before"
