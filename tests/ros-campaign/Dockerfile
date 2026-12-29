# One simulated machine: a ROS 2 distribution, the Unitree messages and the
# replay and measuring programs. Built on the image of tests/ros-harness.
ARG DISTRO=humble
FROM lablink-ros-harness:${DISTRO}
ARG DISTRO
COPY unitree /ws/src/unitree
COPY llcamp /ws/src/llcamp
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ros-${DISTRO}-rosidl-generator-dds-idl iperf3 ethtool $([ ${DISTRO} != humble ] || echo python3-opencv) >/dev/null \
 && . /opt/ros/${DISTRO}/setup.sh && cd /ws \
 && colcon build --merge-install --packages-select unitree_go unitree_api llcamp --cmake-args -DBUILD_TESTING=OFF >/tmp/build.log 2>&1 || { tail -60 /tmp/build.log; exit 1; } \
 && rm -rf /ws/build /ws/log /var/lib/apt/lists/*
# The same user id everywhere: a client's state directory is a host directory.
RUN (userdel -r ubuntu 2>/dev/null || true) && groupmod -g 1000 lab && usermod -u 1000 -g 1000 lab && chown -R lab:lab /home/lab
