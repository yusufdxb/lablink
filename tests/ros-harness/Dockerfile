# A simulated lab machine: a ROS 2 distribution plus what a real robot or
# workstation has and the ROS base images lack. Test use only.
ARG DISTRO=humble
FROM ros:${DISTRO}-ros-base
ARG DISTRO
RUN for i in 1 2 3; do apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      ros-${DISTRO}-rmw-cyclonedds-cpp ros-${DISTRO}-rmw-fastrtps-cpp ros-${DISTRO}-example-interfaces \
      iproute2 iputils-ping iptables ufw openssh-server openssh-client procps sudo libsqlite3-0 python3-pil \
      && break; sleep 5; done \
 && mkdir -p /run/sshd && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash lab && mkdir -p /home/lab/.ssh && chown -R lab:lab /home/lab
