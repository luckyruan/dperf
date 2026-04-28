#!/bin/bash
# server_mixed.sh

echo "Starting Mixed-Scenario Servers (13 S_App, 5 L_App)..."

trap 'pkill -P $$; exit' SIGINT SIGTERM
pkill -9 ib_write_bw
pkill -9 ib_send_lat
sleep 1

# === L_App (长流监听) ===
ib_write_bw -d mlx5_0 -x 3 -p 19520 > server_bw_1.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -p 19521 > server_bw_2.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -p 19522 > server_bw_3.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -q 10 -p 19523 > server_bw_4.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -q 10 -p 19524 > server_bw_5.log 2>&1 &

# === S_App (13条短流，显式并发监听) ===
ib_send_lat -F -d mlx5_0 -x 3 -p 19615 -s 16 > server_lat_19615.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19616 -s 16 > server_lat_19616.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19617 -s 16 > server_lat_19617.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19618 -s 16 > server_lat_19618.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19619 -s 16 > server_lat_19619.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19620 -s 16 > server_lat_19620.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19621 -s 16 > server_lat_19621.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19622 -s 16 > server_lat_19622.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19623 -s 16 > server_lat_19623.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19624 -s 16 > server_lat_19624.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19625 -s 16 > server_lat_19625.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19626 -s 16 > server_lat_19626.log 2>&1 &
ib_send_lat -F -d mlx5_0 -x 3 -p 19627 -s 16 > server_lat_19627.log 2>&1 &



echo "Servers ready. Waiting for client..."
wait