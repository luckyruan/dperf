#!/bin/bash
# server.sh
echo "Cleaning up old processes..."
sudo killall -9 ib_write_lat ib_write_bw 2>/dev/null
sleep 1

echo "Starting Server Processes with unlimited locked memory..."

# S_App 监听 - 修改为 ib_write_lat 以便测算 RTT
ib_write_lat -d mlx5_0 -x 3 -p 18515 -s 16 -R > server_18515.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -p 18516 -R > server_18516.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -p 18517 -R > server_18517.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -q 5 -p 18518 -R > server_18518.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -q 5 -p 18519 -R > server_18519.log 2>&1 &

# L_App 监听 - 保持 bw 测试吞吐量
ib_write_bw -d mlx5_0 -x 3 -p 18520 -R > server_18520.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -p 18521 -R > server_18521.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -p 18522 -R > server_18522.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -q 10 -p 18523 -R > server_18523.log 2>&1 &
ib_write_bw -d mlx5_0 -x 3 -q 10 -p 18524 -R > server_18524.log 2>&1 &

echo "Servers started. Please run client.sh."
wait