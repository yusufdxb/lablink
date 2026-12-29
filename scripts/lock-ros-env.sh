#!/usr/bin/env bash
# Renew the lock files of the ROS 2 environments LabLink installs on macOS:
#   scripts/lock-ros-env.sh [humble|jazzy]...
# Then build both relays (crates/lablink-ros/native/build-macos.sh) and run a
# connection over DDS and over the relay before a release: the lock files
# decide what every user installs. Needs the pixi release named in managed.rs.
set -euo pipefail
cd "$(dirname "$0")/../crates/lablink-ros/managed"
want=$(sed -n 's/^const PIXI_VERSION: &str = "\(.*\)";/\1/p' ../src/managed.rs)
have=$(pixi --version | cut -d' ' -f2)
[ "$have" = "$want" ] || { echo "lock-ros-env: pixi $want is needed, this is $have" >&2; exit 1; }
[ $# -gt 0 ] || set -- humble jazzy
for d in "$@"; do
    work=$(mktemp -d)
    cp "$d/pixi.toml" "$work/"
    pixi lock --no-config --manifest-path "$work/pixi.toml"
    cp "$work/pixi.lock" "$d/pixi.lock"
    rm -rf "${work:?}"
    # Every package needs a hash: that is what an installation is checked by.
    n=$(sed '1,/^packages:/d' "$d/pixi.lock" | grep -c '^- conda: https://')
    h=$(sed '1,/^packages:/d' "$d/pixi.lock" | grep -c '^  sha256: ')
    [ "$n" = "$h" ] || { echo "lock-ros-env: $d: $n packages, $h hashes" >&2; exit 1; }
    echo "$d: $n packages"
done
