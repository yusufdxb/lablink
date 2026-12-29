# Build environments of the compiled ROS relays (crates/lablink-ros/native):
# the official image of each distribution, which has its compiler and headers.
# Pinned by digest (of the list for all processors), like the release image.
FROM docker.io/library/ros:humble-ros-base@sha256:c9216ad36f6d7c69994cb192df28f6d325766dc2e0851f0c2809f438d7e5c221 AS humble
FROM docker.io/library/ros:jazzy-ros-base@sha256:72ddfbf080e5aa3f12270626523dbfd8f38a2becb494ef19d40850196bf33adb AS jazzy
FROM docker.io/library/ros:lyrical-ros-base@sha256:2c189bf7c3778598c7e3146caaad8a5bef6c68a35994656ba1374248e8bab65f AS lyrical
