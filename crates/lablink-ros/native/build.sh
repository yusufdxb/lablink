#!/usr/bin/env bash
set -euo pipefail
DISTRO="${1:-humble}"
OUT="${2:-$(dirname "$0")/lablink-ros-relay-${DISTRO}-$(uname -m)}"
ROS="/opt/ros/${DISTRO}"
if [ ! -d "$ROS/include/rclcpp" ]; then
  echo "error: $ROS/include/rclcpp not found" >&2
  exit 1
fi
INCS=()
for d in "$ROS"/include/*; do
  name="$(basename "$d")"
  [ -d "$d/$name" ] && INCS+=(-isystem "$d")
done
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
g++ -O2 -std=c++17 -Wall -Wextra -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  -frandom-seed="lablink-ros-relay-${DISTRO}-$(uname -m)" \
  -ffile-prefix-map="${SRC_DIR}=." \
  "${INCS[@]}" -DLABLINK_DISTRO="\"${DISTRO}\"" \
  "${SRC_DIR}/lablink_ros_relay.cpp" \
  -L"$ROS/lib" -Wl,-rpath,"$ROS/lib" -Wl,-z,relro,-z,now -Wl,--build-id=none \
  -lrclcpp -lrcl -lrmw_implementation -lrmw -lrosidl_typesupport_introspection_cpp -lrcutils -lrcpputils -ltracetools -lz -lpthread -ldl -rdynamic \
  -o "$OUT"
strip "$OUT" || true
ls -lh "$OUT"
sha256sum "$OUT"
