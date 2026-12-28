#!/usr/bin/env bash
# Build the release artifacts for the committed HEAD, reproducibly:
#   - from a clean `git archive` of HEAD (never the working tree),
#   - in the pinned Ubuntu 20.04 container (packaging/build.Dockerfile) with
#     the Rust toolchain from rust-toolchain.toml,
#   - with the full commit SHA embedded (`lablink version`).
# Output: dist/ (.deb, tarball, CycloneDX SBOM, SHA256SUMS, BUILDINFO).
#
# Usage: scripts/release.sh
#   LABLINK_MAINTAINER="Name <email>"   override the Debian Maintainer field
#   LABLINK_HOMEPAGE=https://...        override the Debian Homepage field
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -n "$(git status --porcelain)" ]; then
    echo "release: the working tree has uncommitted changes; commit first" >&2
    exit 1
fi
sha=$(git rev-parse HEAD)
toolchain=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
img=lablink-build:ubuntu20.04-rust$toolchain

echo "== builder image $img"
docker build -q -t "$img" --build-arg RUST_TOOLCHAIN="$toolchain" \
    -f packaging/build.Dockerfile packaging >/dev/null

work=$(mktemp -d)
trap 'docker run --rm -v "$work:/w" "$img" rm -rf /w/src >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
mkdir -p "$work/src" "$work/helpers"
git archive --format=tar HEAD | tar -x -C "$work/src"

# The compiled ROS relays, one for each distribution and processor, built from
# the archived commit. The programs carry their checksums, so they come first,
# and a release without one of them is not a release. ARM64 is built under
# emulation (qemu-user, binfmt).
for distro in humble jazzy lyrical; do
    for arch in x86_64 aarch64; do
        (
            [ "$arch" = x86_64 ] && plat=linux/amd64 || plat=linux/arm64
            image=lablink-ros-build:$distro-$arch
            # Always from the pinned digest, never an image that only has the name.
            docker build -q --platform "$plat" -t "$image" --target $distro \
                -f packaging/ros-helper.Dockerfile packaging >/dev/null
            name=lablink-ros-relay-$distro-$arch
            docker run --rm --network none --platform "$plat" --user "$(id -u):$(id -g)" -e HOME=/tmp \
                -v "$work/src/crates/lablink-ros/native:/src:ro" -v "$work/helpers:/out" \
                --entrypoint bash "$image" -c ". /opt/ros/$distro/setup.bash && /src/build.sh $distro /out/$name &&
                    /out/$name --check && { dpkg-query -W -f '$name: \${Package} \${Version}\n' ros-$distro-rclcpp ros-$distro-rmw ros-$distro-fastrtps ros-$distro-fastdds 2>/dev/null > /out/pkg-$name || true; }"
            [ -s "$work/helpers/$name" ]
        ) > "$work/build-$distro-$arch.log" 2>&1 &
        eval "job_${distro}_$arch=$!"
    done
done
for distro in humble jazzy lyrical; do
    for arch in x86_64 aarch64; do
        eval "wait \$job_${distro}_$arch" || {
            echo "release: the compiled relay for $distro on $arch failed" >&2
            tail -20 "$work/build-$distro-$arch.log" >&2
            exit 1
        }
    done
done
cat "$work"/helpers/pkg-* > "$work/helpers/ROS_PACKAGES"
rm -f "$work"/helpers/pkg-*

echo "== building $sha in Ubuntu 20.04"
docker run --rm \
    -v "$work/src:/src" \
    -v "$work/helpers:/helpers:ro" \
    -v lablink-cargo-registry:/root/.cargo/registry \
    -e LABLINK_GIT_SHA="$sha" \
    -e SOURCE_DATE_EPOCH="$(git log -1 --format=%ct HEAD)" \
    -e LABLINK_MAINTAINER="${LABLINK_MAINTAINER:-}" \
    -e LABLINK_HOMEPAGE="${LABLINK_HOMEPAGE:-}" \
    -e LABLINK_BASE_IMAGE="$(sed -n 's/^FROM //p' packaging/build.Dockerfile)" \
    -e LABLINK_ROS_HELPERS_DIR=/helpers \
    "$img" bash -c "scripts/package.sh && chown -R $(id -u):$(id -g) dist"

rm -rf dist
cp -r "$work/src/dist" dist
mkdir -p dist/helpers
cp -p "$work/helpers"/lablink-ros-relay-* dist/helpers/
(cd dist && sha256sum helpers/lablink-ros-relay-* >> SHA256SUMS)
scripts/sbom.sh
echo "== release artifacts for $sha"
cat dist/SHA256SUMS
