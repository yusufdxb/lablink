#!/bin/bash
# In the simulated robot: Gazebo Classic without a window, a TurtleBot3 waffle
# without its camera (that needs a GPU to be quick) and Nav2 with a known map.
# /gazebo/model_states is the physics engine's own truth, for truth.py.
set -e
. /opt/ros/humble/setup.bash; . /usr/share/gazebo/setup.sh
P=/opt/ros/humble/share; W=/tmp/sim; mkdir -p $W
python3 - $P $W <<'P'
import re, sys
p, w = sys.argv[1:]
s = open(f"{p}/nav2_bringup/worlds/world_only.model").read()
s = s.replace('<world name="default">', '<world name="default"><plugin name="truth" filename="libgazebo_ros_state.so"><ros><namespace>/gazebo</namespace></ros><update_rate>20</update_rate></plugin>')
open(f"{w}/world.sdf", "w").write(s)
s, n = re.subn(r'<sensor name="intel_realsense_r200_depth".*?</sensor>', "", open(f"{p}/nav2_bringup/worlds/waffle.model").read(), flags=re.S)
assert n == 1; open(f"{w}/waffle.sdf", "w").write(s)
s, n = re.subn(r"(amcl:\n  ros__parameters:\n)", r"\1    set_initial_pose: true\n    initial_pose: {x: -2.0, y: -0.5, z: 0.0, yaw: 0.0}\n", open(f"{p}/nav2_bringup/params/nav2_params.yaml").read())
assert n == 1; open(f"{w}/nav2.yaml", "w").write(s)
P
export TURTLEBOT3_MODEL=waffle GAZEBO_MODEL_PATH=$P/turtlebot3_gazebo/models:/usr/share/gazebo-11/models GAZEBO_MODEL_DATABASE_URI= GAZEBO_IP=127.0.0.1
exec ros2 launch nav2_bringup tb3_simulation_launch.py headless:=True use_rviz:=False world:=$W/world.sdf robot_sdf:=$W/waffle.sdf params_file:=$W/nav2.yaml
