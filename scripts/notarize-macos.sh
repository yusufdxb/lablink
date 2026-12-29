#!/usr/bin/env bash
# Notarize and staple a LabLink disk image.
#
#   LABLINK_NOTARY_PROFILE=<profile> scripts/notarize-macos.sh LabLink-<v>-arm64.dmg
#
# Needs an image whose app is signed with a "Developer ID Application"
# identity (LABLINK_SIGN_IDENTITY for scripts/package-macos.sh) and a
# notarytool keychain profile, made once with
# `xcrun notarytool store-credentials <profile>`. Refuses otherwise.
set -euo pipefail

die() { echo "notarize-macos: $*; nothing was submitted" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || die "macOS only"
dmg=${1:-}
[ -f "$dmg" ] || die "usage: scripts/notarize-macos.sh <image.dmg>"
identities=$(security find-identity -v -p codesigning)
grep -q '"Developer ID Application' <<<"$identities" ||
    die "there is no Developer ID Application identity in the keychain"
signature=$(codesign -dvv "$dmg" 2>&1) || die "$dmg is not signed"
grep -q '^Authority=Developer ID Application' <<<"$signature" ||
    die "$dmg is not signed with a Developer ID"
profile=${LABLINK_NOTARY_PROFILE:-}
[ -n "$profile" ] || die "set LABLINK_NOTARY_PROFILE to a notarytool keychain profile"
xcrun notarytool history --keychain-profile "$profile" >/dev/null 2>&1 ||
    die "the notarytool keychain profile '$profile' does not work"

result=$(xcrun notarytool submit "$dmg" --keychain-profile "$profile" --wait)
echo "$result"
grep -q 'status: Accepted' <<<"$result" ||
    { echo "notarize-macos: Apple did not accept it (xcrun notarytool log <id>)" >&2; exit 1; }
xcrun stapler staple "$dmg"
xcrun stapler validate "$dmg"
sums="$(dirname "$dmg")/SHA256SUMS"
if [ -f "$sums" ]; then
    # Stapling changed the file.
    (
        cd "$(dirname "$dmg")"
        grep -v '\.dmg$' SHA256SUMS >SHA256SUMS.new
        sha256sum "./$(basename "$dmg")" >>SHA256SUMS.new
        mv SHA256SUMS.new SHA256SUMS
    )
fi
echo "notarized and stapled: $dmg"
