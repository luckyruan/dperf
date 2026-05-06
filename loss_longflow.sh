#!/bin/bash
# server.sh
# IFACE="enp1s0f0np0"         # 【重要】请修改为你的实际通信网卡名称，例如 enp3s0f0 或 eth0
# LOSS_RATE=${1:-0.01} # 丢包率，默认0.01%。测试梯度: 0.0001, 0.001, 0.01, 0.1

echo "Cleaning up old processes and tc rules..."
sudo killall -9 ib_write_bw ib_write_lat 2>/dev/null
# sudo tc qdisc del dev $IFACE root 2>/dev/null
sleep 1

# echo "Setting network packet loss to ${LOSS_RATE}% on $IFACE..."
# sudo tc qdisc add dev $IFACE root netem loss ${LOSS_RATE}%

echo "Starting Server Processes (Aligned with Scenario 1 L_App Baseline)..."

# 1. 三个单 QP 的 L_App (端口 18520-18522，其中 18520 用作测算 Latency)
ib_write_lat -d mlx5_0 -x 3 -p 18520 -s 4096 -R -n 50000 > server_lat.log 2>&1 &
ib_write_bw  -d mlx5_0 -x 3 -p 18521 -R > server_bw_1.log 2>&1 &
ib_write_bw  -d mlx5_0 -x 3 -p 18522 -R > server_bw_2.log 2>&1 &

# 2. 两个 10-QP 的 L_App (端口 18523-18524)
ib_write_bw  -d mlx5_0 -x 3 -q 10 -p 18523 -R > server_bw_3.log 2>&1 &
ib_write_bw  -d mlx5_0 -x 3 -q 10 -p 18524 -R > server_bw_4.log 2>&1 &

echo "Servers started with loss. Please run client.sh."
wait