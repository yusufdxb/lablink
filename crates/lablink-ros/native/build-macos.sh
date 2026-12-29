#!/usr/bin/env bash
# Build the compiled relay for this Mac's end (Apple silicon):
#   build-macos.sh humble|jazzy [output directory]
# With the compiler and the headers of managed/<distro>/pixi.lock, so that it
# fits the environment LabLink installs. It finds ROS in `lib` beside itself
# (managed.rs, place_helper). Needs pixi, for building only.
set -euo pipefail
distro=${1:?humble or jazzy}
here=$(cd "$(dirname "$0")" && pwd)
out=${2:-$here}
work=${LABLINK_BUILD_ENVS:-${TMPDIR:-/tmp}/lablink-relay-build}/$distro
mkdir -p "$work" "$out"
cp "$here/../managed/$distro/"pixi.{toml,lock} "$work/"
pixi install --frozen --no-config --no-progress -e build --manifest-path "$work/pixi.toml"
p=$work/.pixi/envs/build
incs=(-isystem "$p/include")
for d in "$p"/include/*/; do
    n=$(basename "$d")
    [ -d "$d/$n" ] && incs+=(-isystem "$d")
done
# Jazzy's tracetools is only headers on macOS.
trace=()
[ ! -e "$p/lib/libtracetools.dylib" ] || trace=(-ltracetools)
name=lablink-ros-relay-$distro-macos-arm64
sdk=$(xcrun --show-sdk-path)
"$p/bin/clang++" -isysroot "$sdk" -mmacosx-version-min=14.0 -O2 -std=c++17 -Wall -Wextra -fstack-protector-strong \
    -ffile-prefix-map="$here=." "${incs[@]}" "-DLABLINK_DISTRO=\"$distro\"" \
    "$here/lablink_ros_relay.cpp" -L"$p/lib" -Wl,-rpath,@loader_path/lib \
    -lrclcpp -lrcl -lrmw_implementation -lrmw -lrosidl_typesupport_introspection_cpp -lrcutils -lrcpputils ${trace[@]+"${trace[@]}"} -lz \
    -o "$out/$name"
"$p/bin/strip" -x "$out/$name" 2>/dev/null || strip -x "$out/$name"
codesign --force --sign "${LABLINK_SIGN_IDENTITY:--}" "$out/$name"
shasum -a 256 "$out/$name"
