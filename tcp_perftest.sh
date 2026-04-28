#!/bin/bash
# server.sh

echo "Starting Server Processes with unlimited locked memory..."


ib_write_bw -d mlx5_0 -x 3 -p 18515 > server_18515.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -p 18516 > server_18516.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -p 18517 > server_18517.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -q 5 -p 18518 > server_18518.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -q 5 -p 18519 > server_18519.log 2>&1 &

ib_write_bw -d mlx5_0 -x 3 -p 18520 > server_18520.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -p 18521 > server_18521.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -p 18522 > server_18522.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -q 10 -p 18523 > server_18523.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -q 10 -p 18524 > server_18524.log 2>&1 &

echo "Servers started. Please wait 3 seconds before running client.sh."
wait