#!/bin/bash
# overlay.sh OUTDIR: the message packages Nav2 uses, as a small workspace for
# clients whose isolated environment (ros-base) does not have them, together
# with the Unitree messages, remote.py and the campaign's programs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); out=${1:?OUTDIR}; rm -rf "$out"; mkdir -p "$out"
id=$(docker create lablink-ros-campaign:humble); docker cp -q "$id:/ws/install" "$out/install"; docker rm "$id" >/dev/null
docker run --rm -v "$out:/out" -u "$(id -u):$(id -g)" lablink-ros-campaign:sim-humble bash -c '
  cd /opt/ros/humble; o=/out/install
  for p in nav2_msgs bond gazebo_msgs dwb_msgs nav_2d_msgs geographic_msgs; do
    [ -d share/$p ] || continue
    for f in share/$p lib/lib${p}__* local/lib/python3.10/dist-packages/$p local/lib/python3.10/dist-packages/$p-* share/ament_index/resource_index/*/$p; do
      [ -e "$f" ] && mkdir -p $o/$(dirname $f) && cp -r $f $o/$f; done
  done; ls $o/share | tr "\n" " "'
cp "$here/remote.py" "$out/install/lib/"; echo "ready: $out/install/setup.bash"
