# A simulated TurtleBot3 with Gazebo Classic, Nav2 and RViz2, all on the CPU.
# The same image serves as robot and as a Humble client with the Nav2 types.
FROM lablink-ros-campaign:humble
RUN for i in 1 2 3; do apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      ros-humble-turtlebot3-gazebo ros-humble-turtlebot3-navigation2 ros-humble-turtlebot3-description ros-humble-turtlebot3-msgs \
      ros-humble-navigation2 ros-humble-nav2-bringup ros-humble-nav2-simple-commander ros-humble-gazebo-plugins ros-humble-gazebo-ros ros-humble-gazebo-msgs \
      ros-humble-rviz2 ros-humble-nav2-rviz-plugins ros-humble-robot-state-publisher xvfb x11-utils x11-apps imagemagick scrot xdotool libgl1-mesa-dri python3-numpy >/tmp/apt.log 2>&1 && break; sleep 5; done \
 && dpkg -s ros-humble-turtlebot3-gazebo ros-humble-rviz2 xvfb >/dev/null && rm -rf /var/lib/apt/lists/*
