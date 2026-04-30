#!/bin/bash
# server.sh
echo "Cleaning up old processes..."
sudo killall -9 ib_write_bw 2>/dev/null
sleep 1

echo "Starting Server Processes for Massive Short-Flow Scenario..."

# # 启动10个后台监听进程，覆盖端口 18510 - 18519
# for i in {0..9}; do
#     PORT=$((18510 + i))
#     # 循环重启监听，以支持海量短流反复连接
#     while true; do
#         ib_write_bw -d mlx5_0 -x 3 -p $PORT > /dev/null 2>&1
#     done &
# done

echo "Servers started. Please run client.sh."
wait