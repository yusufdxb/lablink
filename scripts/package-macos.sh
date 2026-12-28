#!/usr/bin/env bash
# Build LabLink.app and a disk image for Apple Silicon macOS.
#
#   scripts/package-macos.sh
#     -> dist/macos/LabLink.app, LabLink-<version>-arm64-unsigned-preview.dmg,
#        BUILDINFO, lablink-<version>.cdx.json, SHA256SUMS
#        (LabLink-<version>-arm64.dmg with a Developer ID)
#
# Environment:
#   LABLINK_OUT             output directory (default dist/macos)
#   LABLINK_BUNDLE_ID       bundle identifier (default local.lablink.LabLink)
#   LABLINK_SIGN_IDENTITY   codesign identity (default "-", ad hoc). A
#                           "Developer ID Application: ..." identity adds the
#                           hardened runtime and a secure timestamp.
#   LABLINK_HARDENED=1      hardened runtime with an ad hoc signature too: tries
#                           what a Developer ID build will do, without one
#   LABLINK_HELPERS_DIR     compiled ROS relays (lablink-ros-relay-*), copied
#                           to Contents/Resources/ros-helpers
#   LABLINK_ROS_HELPERS     their manifest; computed from LABLINK_HELPERS_DIR,
#                           passed through to the build without it
#   LABLINK_QUAL_ENV_FILE   KEY=VALUE lines put into LSEnvironment: a
#                           qualification build, with another bundle id, that
#                           never touches the normal installation
#   MACOSX_DEPLOYMENT_TARGET  oldest macOS to run on (default 11.0)
#
# Ad hoc and "Apple Development" signatures are not notarizable and do not
# make Gatekeeper trust a downloaded copy; see docs/MACOS.md.
set -euo pipefail
cd "$(dirname "$0")/.."

die() { echo "package-macos: $*" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || die "needs an Apple Silicon Mac"

normal_id=local.lablink.LabLink
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
out=${LABLINK_OUT:-dist/macos}
identity=${LABLINK_SIGN_IDENTITY:--}
qual=${LABLINK_QUAL_ENV_FILE:-}
export MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-11.0}
sha=${LABLINK_GIT_SHA:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}
if [ -z "${LABLINK_GIT_SHA:-}" ] && [ -n "$(git status --porcelain 2>/dev/null)" ]; then
    sha="$sha-dirty"
fi

lock=$(shasum -a 256 Cargo.lock | cut -d' ' -f1)
grep -q "Cargo.lock sha256: $lock" THIRD_PARTY_LICENSES.md ||
    die "THIRD_PARTY_LICENSES.md is stale; run scripts/third-party.sh"

xml() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' <<<"$1"; }

# ---- qualification environment ---------------------------------------------
name=LabLink
lsenv=
if [ -n "$qual" ]; then
    bundle_id=${LABLINK_BUNDLE_ID:-$normal_id.qual}
    [ "$bundle_id" != "$normal_id" ] || die "a qualification build needs its own bundle id"
    name="LabLink Qualification"
    seen=
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in '' | '#'*) continue ;; esac
        key=${line%%=*}
        value=${line#*=}
        case "$key" in
        LABLINK_LAUNCHD_LABEL) ;;
        LABLINK_CONFIG | LABLINK_STATE_DIR | LABLINK_SOCKET)
            case "$value" in /*) ;; *) die "$qual: $key must be an absolute path" ;; esac
            ;;
        LABLINK_LOG) ;;
        *) die "$qual: unexpected line '$line'" ;;
        esac
        seen="$seen $key "
        lsenv="$lsenv    <key>$key</key><string>$(xml "$value")</string>
"
    done <"$qual"
    for key in LABLINK_LAUNCHD_LABEL LABLINK_CONFIG LABLINK_STATE_DIR LABLINK_SOCKET; do
        case "$seen" in *" $key "*) ;; *) die "$qual: $key is missing" ;; esac
    done
    lsenv="  <key>LSEnvironment</key>
  <dict>
$lsenv  </dict>
"
else
    bundle_id=${LABLINK_BUNDLE_ID:-$normal_id}
fi

sign=(codesign --force --sign "$identity")
developer_id=0
case "$identity" in
"Developer ID Application"*)
    developer_id=1
    sign+=(--options runtime --timestamp)
    ;;
*) [ "${LABLINK_HARDENED:-}" != 1 ] || sign+=(--options runtime) ;;
esac
hardened=$developer_id
[ "${LABLINK_HARDENED:-}" != 1 ] || hardened=1

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# ---- compiled ROS relays: sign first, then hash, then build ----------------
# Signing changes a Mach-O, and the programs carry the checksums of exactly
# what is shipped. The Linux (ELF) relays go to robots and stay untouched.
manifest_of() { (cd "$1" && shasum -a 256 lablink-ros-relay-* | awk '{print $2 "=" $1}' | paste -sd, -); }
helpers=${LABLINK_HELPERS_DIR:-}
if [ -n "$helpers" ]; then
    mkdir "$work/helpers"
    cp "$helpers"/lablink-ros-relay-* "$work/helpers/" || die "no lablink-ros-relay-* in $helpers"
    cat >"$work/helper.entitlements" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.disable-library-validation</key><true/>
</dict>
</plist>
PLIST
    for h in "$work/helpers"/*; do
        chmod 755 "$h"
        case "$(file -b "$h")" in
        Mach-O*)
            # A relay loads the user's own ROS libraries (ad hoc signed).
            extra=()
            [ "$hardened" = 0 ] || extra=(--entitlements "$work/helper.entitlements")
            "${sign[@]}" ${extra[@]+"${extra[@]}"} "$h"
            ;;
        esac
    done
    manifest=$(manifest_of "$work/helpers")
    [ -z "${LABLINK_ROS_HELPERS:-}" ] || [ "$LABLINK_ROS_HELPERS" = "$manifest" ] ||
        die "LABLINK_ROS_HELPERS does not match the (signed) relays in $helpers; leave it unset"
    export LABLINK_ROS_HELPERS=$manifest
fi

echo "== building lablink $version ($sha), macOS $MACOSX_DEPLOYMENT_TARGET and newer"
LABLINK_GIT_SHA=$sha cargo build --release --locked -p lablink-cli -p lablink-gui -p lablink-daemon
rel="${CARGO_TARGET_DIR:-target}/release"
bins="lablink lablink-gui lablinkd"
# Every program must be exactly this build. `lablinkd --version` names no
# commit, so that program is searched for it.
says() { LABLINK_SOCKET=/nonexistent/lablink.sock "$rel/$1" "$2" | sed -n 1p; }
for check in "lablink version" "lablink-gui --version"; do
    read -r b arg <<<"$check"
    got=$(says "$b" "$arg")
    [ "$got" = "$b $version (commit $sha)" ] ||
        die "$rel/$b reports '$got', expected '$b $version (commit $sha)'"
done
got=$(says lablinkd --version)
[ "$got" = "lablinkd $version" ] && grep -qF "$sha" "$rel/lablinkd" ||
    die "$rel/lablinkd is not $version ($sha)"
if [ -n "$helpers" ]; then
    for b in $bins; do
        grep -qF "$LABLINK_ROS_HELPERS" "$rel/$b" || die "$b carries other relay checksums"
    done
fi
minos=$(for b in $bins; do vtool -show-build "$rel/$b" | awk '$1 == "minos" {print $2}'; done |
    sort -t. -k1,1n -k2,2n | tail -1)
[ -n "$minos" ] || die "cannot read the deployment target of the programs"

# ---- the app ----------------------------------------------------------------
mkdir -p "$out"
app="$out/LabLink.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
for b in $bins; do install -m 755 "$rel/$b" "$app/Contents/MacOS/"; done
res="$app/Contents/Resources"
iconutil -c icns packaging/icons/LabLink.iconset -o "$res/LabLink.icns"
install -m 644 LICENSE NOTICE THIRD_PARTY_LICENSES.md packaging/fonts/Inter-OFL.txt "$res/"
if [ -n "$helpers" ]; then
    mkdir "$res/ros-helpers"
    cp -p "$work/helpers"/* "$res/ros-helpers/"
fi

cat >"$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>$name</string>
  <key>CFBundleDisplayName</key><string>$name</string>
  <key>CFBundleIdentifier</key><string>$(xml "$bundle_id")</string>
  <key>CFBundleExecutable</key><string>lablink-gui</string>
  <key>CFBundleIconFile</key><string>LabLink</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>LabLinkGitCommit</key><string>$sha</string>
  <key>LSMinimumSystemVersion</key><string>$minos</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSPrincipalClass</key><string>NSApplication</string>
  <key>NSLocalNetworkUsageDescription</key>
  <string>LabLink finds your lab devices on the local network and connects to them.</string>
$lsenv</dict>
</plist>
PLIST
plutil -lint "$app/Contents/Info.plist" >/dev/null

# ---- build record and dependency inventory ---------------------------------
{
    echo "version: $version"
    echo "commit: $sha"
} >"$out/BUILDINFO"
(cd "$out" && sha256sum ./BUILDINFO >SHA256SUMS)
sbom_tool=cargo
command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && sbom_tool=syft
LABLINK_DIST="$out" LABLINK_SBOM_TOOL=$sbom_tool scripts/sbom.sh
install -m 644 "$out/lablink-$version.cdx.json" "$res/sbom.cdx.json"

# ---- signing ----------------------------------------------------------------
echo "== signing ($identity)"
# Names of their own: macOS asks for its permissions, and lists them, by these.
for p in lablink lablinkd; do
    "${sign[@]}" --identifier "$bundle_id.$p" "$app/Contents/MacOS/$p"
done
# Hashes of the signed CLI and daemon, sealed into the bundle by the next
# step. lablink-gui is the bundle's main executable: the bundle's signature
# vouches for it. (The `key=value` form is what installed apps check.)
{
    echo "version=$version"
    echo "commit=$sha"
    echo "built=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "min_macos=$minos"
    (cd "$app/Contents/MacOS" && shasum -a 256 lablink lablinkd)
} >"$res/BUILDINFO"
# Not --deep: it would sign the relays again and change their checksums.
"${sign[@]}" "$app"
codesign --verify --strict --verbose=2 "$app"
(cd "$app/Contents/MacOS" && grep '  lablink' ../Resources/BUILDINFO | shasum -a 256 -c --quiet -) ||
    die "BUILDINFO does not match the sealed programs"
if [ -n "$helpers" ]; then
    [ "$(manifest_of "$res/ros-helpers")" = "$LABLINK_ROS_HELPERS" ] ||
        die "the relays changed while sealing"
fi

# ---- disk image -------------------------------------------------------------
# Without a Developer ID the name says so, and the image explains it.
dmg="$out/LabLink-$version-arm64.dmg"
mkdir "$work/image"
if [ "$developer_id" = 0 ]; then
    dmg="$out/LabLink-$version-arm64-unsigned-preview.dmg"
    install -m 644 packaging/macos/unsigned-preview.txt "$work/image/Read Me First.txt"
fi
ditto "$app" "$work/image/LabLink.app"
ln -s /Applications "$work/image/Applications"
rm -f "$dmg"
hdiutil create -quiet -volname LabLink -srcfolder "$work/image" -format UDZO "$dmg"
[ "$developer_id" = 0 ] || "${sign[@]}" "$dmg"
(
    cd "$out"
    # BUILDINFO and the inventory are listed already.
    grep -v '\.dmg$' SHA256SUMS >SHA256SUMS.new
    sha256sum "./$(basename "$dmg")" >>SHA256SUMS.new
    mv SHA256SUMS.new SHA256SUMS
)

echo "== built $app and $dmg"
[ "$developer_id" = 1 ] && echo "== not notarized yet: scripts/notarize-macos.sh $dmg" ||
    echo "== not notarizable: signed with '$identity', not a Developer ID"
