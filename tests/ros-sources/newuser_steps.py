t0 = time.time(); do("open the app", "start")
do("Get started", "click=Get started")
do("name the place", "click=Name of this place", "type=Lab")
do("switch the network on", f"click={SUB}.0/24#1"); shot("03-network")
