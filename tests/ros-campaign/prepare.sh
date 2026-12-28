#!/bin/bash
# Build the campaign's images and the Humble message workspace.
#   prepare.sh UNITREE_DIR     a directory with the packages unitree_go and
#                              unitree_api (from unitree_ros2, cyclonedds_ws)
# Builds the lablink-ros-harness:DISTRO images too where they are missing.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); src=${1:?UNITREE_DIR}; work=${LLCAMP_WORK:-$HOME/.cache/llcamp}
for p in unitree_go unitree_api; do [ -f "$src/$p/package.xml" ] || { echo "$src/$p is not a package" >&2; exit 2; }; done
ctx=$(mktemp -d); trap 'rm -rf "$ctx"' EXIT
mkdir "$ctx/unitree"; cp -rL "$src/unitree_go" "$src/unitree_api" "$ctx/unitree/"; cp -r "$here/llcamp" "$here/Dockerfile" "$ctx/"
for d in humble jazzy lyrical; do
  docker image inspect "lablink-ros-harness:$d" >/dev/null 2>&1 || docker build -q --build-arg "DISTRO=$d" -t "lablink-ros-harness:$d" "$here/../ros-harness"
  docker build -q --build-arg "DISTRO=$d" -t "lablink-ros-campaign:$d" "$ctx"
done
docker build -q -t lablink-ros-campaign:none -f "$here/Dockerfile.none" "$here"
mkdir -p "$work"; rm -rf "$work/ws-humble"; mkdir "$work/ws-humble"
id=$(docker create lablink-ros-campaign:humble); trap 'docker rm "$id" >/dev/null; rm -rf "$ctx"' EXIT
docker cp -q "$id:/ws/install" "$work/ws-humble/install"
echo "ready: next, extract.py $work/go2.clip --seconds 20 BAG.db3 ..."
