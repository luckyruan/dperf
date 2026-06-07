/*
 * Copyright (c) 2021-2022 Baidu.com, Inc. All Rights Reserved.
 * Copyright (c) 2022-2023 Jianzhang Peng. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Author: Jianzhang Peng (pengjianzhang@baidu.com)
 *         Jianzhang Peng (pengjianzhang@gmail.com)
 */

#include "udp.h"
#include "tcp.h"
#include "config.h"
#include "mbuf.h"
#include "mbuf_cache.h"
#include "net_stats.h"
#include "socket.h"
#include "tcp.h"
#include "version.h"
#include "loop.h"
#include "socket_timer.h"
#include "csum.h"
#include "quic_lite.h"
/* 在 udp.c 中添加此辅助函数 */
#include <rte_flow.h>

int setup_quic_flow_steering(uint16_t port_id, uint16_t rx_queue_id, uint16_t dst_port) {
    struct rte_flow_error error;
    struct rte_flow_attr attr = { .ingress = 1 };
    
    struct rte_flow_item pattern[] = {
        { .type = RTE_FLOW_ITEM_TYPE_ETH },
        { .type = RTE_FLOW_ITEM_TYPE_IPV4 },
        { 
            .type = RTE_FLOW_ITEM_TYPE_UDP,
            .spec = &(struct rte_flow_item_udp){ .hdr.dst_port = htons(dst_port) },
            .mask = &(struct rte_flow_item_udp){ .hdr.dst_port = 0xFFFF }
        },
        { .type = RTE_FLOW_ITEM_TYPE_END }
    };

    struct rte_flow_action action[] = {
        { .type = RTE_FLOW_ACTION_TYPE_QUEUE, .conf = &(struct rte_flow_action_queue){ .index = rx_queue_id } },
        { .type = RTE_FLOW_ACTION_TYPE_END }
    };

    if (rte_flow_validate(port_id, &attr, pattern, action, &error) != 0) {
        return -1;
    }
    
    if (!rte_flow_create(port_id, &attr, pattern, action, &error)) {
        return -1;
    }
    return 0;
}
static char g_udp_data[THREAD_NUM_MAX][MBUF_DATA_SIZE];

void udp_set_payload(struct config *cfg, char *payload)
{
    int i = 0;

    for (i = 0; i < cfg->cpu_num; i++) {
        if (payload) {
            strcpy(g_udp_data[i], payload);
        } else {
            config_set_payload(cfg, g_udp_data[i], cfg->payload_size[i], 1);
        }
    }
}

static inline void udp_change_dipv6(struct work_space *ws, struct ip6_hdr *ip6h, struct udphdr *uh)
{
    ipaddr_t addr_old;
    ipaddr_t addr_new;
    struct ip_list *ip_list = NULL;

    ip_list = &ws->dip_list;
    addr_old.in6 = ip6h->ip6_dst;
    ip_list_get_next_ipv6(ip_list, &addr_new.in6);
    ip6h->ip6_dst = addr_new.in6;
    uh->check = csum_update_u128(uh->check, (uint32_t *)&addr_old, (uint32_t *)&addr_new);
}

static inline void udp_change_dipv4(struct work_space *ws, struct iphdr *iph, struct udphdr *uh)
{
    uint32_t addr_old = 0;
    uint32_t addr_new = 0;
    struct ip_list *ip_list = NULL;

    ip_list = &ws->dip_list;
    addr_old = iph->daddr;
    ip_list_get_next_ipv4(ip_list, &addr_new);
    iph->daddr = addr_new;
    iph->check = csum_update_u32(iph->check, addr_old, addr_new);
    uh->check = csum_update_u32(uh->check, addr_old, addr_new);
}

static inline void udp_change_dip(struct work_space *ws, struct iphdr *iph, struct udphdr *uh)
{
    if (ws->ipv6) {
        udp_change_dipv6(ws, (struct ip6_hdr *)iph, uh);
    } else {
        udp_change_dipv4(ws, iph, uh);
    }
}

//static inline struct rte_mbuf *udp_new_packet(struct work_space *ws, struct socket *sk)
struct rte_mbuf *udp_alloc_packet(struct work_space *ws, struct socket *sk)
{
    struct rte_mbuf *m = NULL;
    struct iphdr *iph = NULL;
    struct udphdr *uh = NULL;
    struct ip6_hdr *ip6h = NULL;
    struct vxlan_headers *vxhs = NULL;

    m = mbuf_cache_alloc(&ws->udp);
    if (unlikely(m == NULL)) {
        return NULL;
    }

    if (ws->vxlan) {
        vxhs = (struct vxlan_headers *)mbuf_eth_hdr(m);
        vxhs->uh.source = (sk->fport + sk->lport + sk->csum_ip) | htons(VXLAN_SPORT_MASK);

        iph = (struct iphdr *)((uint8_t *)mbuf_eth_hdr(m) + VXLAN_HEADERS_SIZE + sizeof(struct eth_hdr));
        if (ws->ipv6) {
            ip6h = (struct ip6_hdr *)iph;
            uh = (struct udphdr *)((uint8_t *)ip6h + sizeof(struct ip6_hdr));
        } else {
            uh = (struct udphdr *)((uint8_t *)iph + sizeof(struct iphdr));
            iph->check = csum_update_u16(sk->csum_ip, 0, htons(ws->ip_id));
        }
    } else {
        iph = mbuf_ip_hdr(m);
        ip6h = (struct ip6_hdr *)iph;
        uh = mbuf_udp_hdr(m);
    }

    if (!ws->ipv6) {
        iph->id = htons(ws->ip_id++);
        iph->saddr = sk->laddr;
        iph->daddr = sk->faddr;
    } else {
        ip6h->ip6_src.s6_addr32[3] = sk->laddr;
        ip6h->ip6_dst.s6_addr32[3] = sk->faddr;
    }

    uh->source = sk->lport;
    uh->dest = sk->fport;
    uh->check = sk->csum_udp;
    
    /* only in client mode */
    if (ws->change_dip) {
        udp_change_dip(ws, iph, uh);
    }
    return m;
}

static inline struct rte_mbuf* udp_send(struct work_space *ws, struct socket *sk)
{
    struct rte_mbuf *m = NULL;

    /* If QUIC disabled: original behavior */
    if (!ws->cfg->quic) {
        m = udp_alloc_packet(ws, sk);
        if (m) {
            work_space_tx_send_udp(ws, m);
        }
        return m;
    }

    /* QUIC mode: send through quic_lite only when connection established */
    struct quic_lite_conn *c = quic_lite_get_conn(ws, 0, sk->faddr, ntohs(sk->fport), 0);
    if (!c) {
        /* no conn yet (we expect udp_client_launch already sent initial) */
        return NULL;
    }

    if (c->state == QUIC_STATE_ESTABLISHED) {
        if (c->target_bytes > 0) {
            return NULL; 
        }
        /* send application payload on stream 0 */
        const uint8_t *payload = (const uint8_t *)g_udp_data[ws->id];
        uint16_t len = (uint16_t)strlen(g_udp_data[ws->id]);
        quic_lite_send_data(c, payload, len, 0);
    }

    /* quic layer does its own mbuf allocation/sending */
    return NULL;
}

static inline void udp_retransmit_handler(__rte_unused struct work_space *ws, struct socket *sk)
{
    /* rss auto: this socket is closed by another worker */
    if (sk->laddr != 0) {
        net_stats_udp_rt();
    }

    socket_close(sk);
}

static inline void udp_send_request(struct work_space *ws, struct socket *sk)
{
    sk->state = SK_SYN_SENT;
    sk->keepalive_request_num++;
    udp_send(ws, sk);
}

static void udp_socket_keepalive_timer_handler(struct work_space *ws, struct socket *sk)
{
    int pipeline = g_config.pipeline;

    if (work_space_in_duration(ws)) {
        /* rss auto: this socket is closed by another worker */
        if (unlikely(sk->laddr == 0)) {
            socket_close(sk);
            return;
        }

        /* if not flood mode, let's check packet loss */
        if ((!ws->flood) && (sk->state == SK_SYN_SENT)) {
            net_stats_udp_rt();
        }

        do {
            udp_send_request(ws, sk);
            pipeline--;
        } while (pipeline > 0);
        if (g_config.keepalive_request_interval) {
            socket_start_keepalive_timer(sk, work_space_tsc(ws));
        }
    }
}

static void udp_client_process(struct work_space *ws, struct rte_mbuf *m)
{
    /* try quic-lite handler first */
    if (ws->cfg->quic) {
        if (quic_lite_input(ws, m) == 0) {
            
            return;
        }
    }

    struct iphdr *iph = mbuf_ip_hdr(m);
    struct tcphdr *th = mbuf_tcp_hdr(m);
    struct socket *sk = NULL;

    sk = socket_client_lookup(&ws->socket_table, iph, th);
    if (unlikely(sk == NULL)) {
        if (ws->kni && work_space_is_local_addr(ws, m)) {
            return kni_recv(ws, m);
        }
        goto out;
    }

    if (sk->state != SK_CLOSED) {
        sk->state = SK_SYN_RECEIVED;
    } else {
        goto out;
    }
    if (sk->keepalive == 0) {
        net_stats_rtt(ws, sk);
        socket_close(sk);
    } else if ((g_config.keepalive_request_interval == 0) && (!ws->stop)) {
        udp_send_request(ws, sk);
    }

    mbuf_free(m);
    return;

out:
    net_stats_udp_drop();
    mbuf_free(m);
}

static void udp_server_process(struct work_space *ws, struct rte_mbuf *m)
{
    /* try quic-lite handler first */
    if (ws->cfg->quic) {
        if (quic_lite_input(ws, m) == 0) {
            
            return; /* consumed by quic layer */
        } 
        /* otherwise fallthrough to original udp processing */
    }

    struct iphdr *iph = mbuf_ip_hdr(m);
    struct tcphdr *th = mbuf_tcp_hdr(m);
    struct socket *sk = NULL;

    sk = socket_server_lookup(&ws->socket_table, iph, th);
    if (unlikely(sk == NULL)) {
        if (ws->kni && work_space_is_local_addr(ws, m)) {
            return kni_recv(ws, m);
        }
        goto out;
    }

    udp_send(ws, sk);
    mbuf_free(m);
    return;

out:
    net_stats_udp_drop();
    mbuf_free(m);
}

static int udp_client_launch(struct work_space *ws)
{
    uint64_t i = 0;
    struct socket *sk = NULL;
    uint64_t num = 0;
    int pipeline = g_config.pipeline;

    num = work_space_client_launch_num(ws);
    for (i = 0; i < num; i++) {
        sk = socket_client_open(&ws->socket_table, work_space_tsc(ws));
        if (unlikely(sk == NULL)) {
            continue;
        }
        /* QUIC连接建立 */
        if (ws->cfg->quic) {
            uint32_t my_ip = ws->port->local_ip.ip;
            uint32_t next_hop = quic_lite_get_next_hop(my_ip); 
            
            if (next_hop != 0) {
                int cores_per_port = g_config.cpu_num / g_config.port_num; 
                if (cores_per_port == 0) cores_per_port = 1;
                int my_idx_in_port = ws->id % cores_per_port;
                
                /* [修改] 统一将核心 ID 放到最高 16 位，位移 48 */
                uint64_t base_conn_id = ((uint64_t)ws->id << 48) | 1;
                uint64_t global_conn_id = base_conn_id;
                /* [新增] 声明 my_first_conn_id */
                uint64_t my_first_conn_id = base_conn_id + my_idx_in_port;
                uint8_t dummy_data[1024] = {0}; 

#if QUIC_BENCH_SCENARIO == 1
                /* ========================================================= */
                /* 场景一：混合应用场景 (23 长流 + 13 短流)                  */
                /* ========================================================= */
                if (quic_lite_get_conn(ws, my_first_conn_id, next_hop, ntohs(sk->fport), 0) != NULL) {
                    continue; 
                }
                
                uint64_t total_long_bytes =  100ULL * 1024 * 1024 * 1024;  
                uint64_t bytes_per_long_flow = total_long_bytes / QUIC_LITE_TOTAL_LONG_FLOWS;   

                for (int q = 0; q < QUIC_LITE_TOTAL_LONG_FLOWS; q++) {
                    uint64_t cid = global_conn_id++;
                    if (q % cores_per_port != my_idx_in_port) continue;
                    /* [核心修复] 为每一条 QUIC 流独立申请一个 Socket，获取随机源端口 */
                    struct socket *sk_flow = socket_client_open(&ws->socket_table, work_space_tsc(ws));
                    if (!sk_flow) sk_flow = sk; // 兜底保护

                    // [修复点] 强制将目的端口均匀分布到 80 ~ 87，完美激活服务端硬件 RSS
                    uint16_t peer_port = 80 + (cid % 8);
                    
                    struct quic_lite_conn *c_long = quic_lite_get_conn(ws, cid, next_hop, peer_port, 1);
                    if (c_long) {
                        c_long->local_port = ntohs(sk_flow->lport); 
                        /* 客户端利用独特的源端口执行硬件流定向 */
                        if (setup_quic_flow_steering(ws->port_id, my_idx_in_port, c_long->local_port) != 0) {
                            printf("[Error] Failed to setup rte_flow for Port %d, Queue %d\n", ws->port_id, my_idx_in_port);
                            
                        }
                        c_long->flow_type = FLOW_TYPE_LONG_BENCH;
                        c_long->target_bytes = bytes_per_long_flow; 
                        c_long->app_msg_size = 4096;
#if ENABLE_QRDMA_FEATURES
                        quic_lite_send_initial(c_long, QUIC_LITE_PROTOCOL_VERSION, NULL, 0, dummy_data, 1024);
#else
                        quic_lite_send_initial(c_long, QUIC_LITE_PROTOCOL_VERSION, NULL, 0, NULL, 0);
#endif
                    }
                }
                for (int q = 0; q < 13; q++) {
                    uint64_t cid = global_conn_id++;
                    if (q % cores_per_port != my_idx_in_port) continue;
                    /* [核心修复] 为每一条 QUIC 流独立申请一个 Socket */
                    struct socket *sk_flow = socket_client_open(&ws->socket_table, work_space_tsc(ws));
                    if (!sk_flow) sk_flow = sk;
                    // [修复点] 强制均匀分布目的端口
                    uint16_t peer_port = 80 + (cid % 8); 
                    
                    struct quic_lite_conn *c_short = quic_lite_get_conn(ws, cid, next_hop, peer_port, 1);
                    if (c_short) {
                        c_short->local_port = ntohs(sk_flow->lport); 
                        if (setup_quic_flow_steering(ws->port_id, my_idx_in_port, c_short->local_port) != 0) {
                            printf("[Error] Failed to setup rte_flow for Port %d, Queue %d\n", ws->port_id, my_idx_in_port);
                        }
                        c_short->flow_type = FLOW_TYPE_SHORT_BENCH;
                        c_short->app_msg_size = 16; 
                        c_short->target_bytes = 5 * 16;
#if ENABLE_QRDMA_FEATURES
                        quic_lite_send_initial(c_short, QUIC_LITE_PROTOCOL_VERSION, NULL, 0, dummy_data, 1024);
#else
                        quic_lite_send_initial(c_short, QUIC_LITE_PROTOCOL_VERSION, NULL, 0, NULL, 0);
#endif
                    }
                }

#elif QUIC_BENCH_SCENARIO == 2
                /* ========================================================= */
                /* 场景二：海量短流场景 (纯短流，频繁建连与断开)             */
                /* ========================================================= */
                int total_s_apps = 100; 
                for (int q = 0; q < total_s_apps; q++) {
                    uint64_t cid = global_conn_id++;
                    if (q % cores_per_port != my_idx_in_port) continue;
                    
                    struct quic_lite_conn *c_short = quic_lite_get_conn(ws, cid, next_hop, ntohs(sk->fport), 0);
                    if (c_short == NULL) {
                        c_short = quic_lite_get_conn(ws, cid, next_hop, ntohs(sk->fport), 1);
                        if (c_short) {
                            c_short->local_port = ntohs(sk->lport); 
                            c_short->flow_type = FLOW_TYPE_SHORT_BENCH;
                            c_short->app_msg_size = 16; 
                            c_short->target_bytes = 5 * 16; 
                            c_short->handshake_start_tsc = work_space_tsc(ws);
#if ENABLE_QRDMA_FEATURES
                            quic_lite_send_initial(c_short, QUIC_LITE_PROTOCOL_VERSION, NULL, 0, dummy_data, 1024);
#else
                            quic_lite_send_initial(c_short, QUIC_LITE_PROTOCOL_VERSION, NULL, 0, NULL, 0);
#endif
                        }
                    }
                }

#elif QUIC_BENCH_SCENARIO == 3
                /* ========================================================= */
                /* 场景三：丢包网络场景 (Lossy-network, 纯长流测带宽高压)    */
                /* ========================================================= */
                if (quic_lite_get_conn(ws, my_first_conn_id, next_hop, ntohs(sk->fport), 0) != NULL) {
                    continue; 
                }
                
                int total_l_apps = 23; /* 同样部署 23 条长流以打满网络带宽 */
                uint64_t total_long_bytes =  8ULL * 1024 * 1024 * 1024;  /* 8GB 总测试量，可根据论文调整为 TB 级 */
                uint64_t bytes_per_long_flow = total_long_bytes / total_l_apps;   
                
                for (int q = 0; q < total_l_apps; q++) {
                    uint64_t cid = global_conn_id++;
                    if (q % cores_per_port != my_idx_in_port) continue;
                    struct quic_lite_conn *c_long = quic_lite_get_conn(ws, cid, next_hop, ntohs(sk->fport), 1);
                    if (c_long) {
                        c_long->local_port = ntohs(sk->lport); 
                        c_long->flow_type = FLOW_TYPE_LONG_BENCH;
                        c_long->target_bytes = bytes_per_long_flow; 
                        c_long->app_msg_size = 4096; /* 长流消息大小 */
#if ENABLE_QRDMA_FEATURES
                        quic_lite_send_initial(c_long, QUIC_LITE_PROTOCOL_VERSION, NULL, 0, dummy_data, 1024);
#else
                        quic_lite_send_initial(c_long, QUIC_LITE_PROTOCOL_VERSION, NULL, 0, NULL, 0);
#endif
                    }
                }
#endif
            }
        } else {
            /* 普通UDP数据发送 */
            do {
                udp_send(ws, sk);
                pipeline--;
            } while (pipeline > 0);
        }
        if (sk->keepalive) {
            if (g_config.keepalive_request_interval) {
                /* for rtt calculationn */
                socket_start_keepalive_timer(sk, work_space_tsc(ws));
            }
        } else if (ws->flood) {
            socket_close(sk);
        } else {
            socket_start_retransmit_timer_force(sk, work_space_tsc(ws));
        }
    }

    return num;
}

static inline int udp_client_socket_timer_process(struct work_space *ws)
{
    struct socket_timer *rt_timer = &g_retransmit_timer;
    struct socket_timer *kp_timer = &g_keepalive_timer;

    if (g_config.keepalive) {
        socket_timer_run(ws, kp_timer, g_config.keepalive_request_interval, udp_socket_keepalive_timer_handler);
    } else {
        socket_timer_run(ws, rt_timer, g_config.retransmit_timeout, udp_retransmit_handler);
    }
    /* 调用QUIC定时器 */
    if (ws->cfg->quic) {
        quic_lite_timer(ws, work_space_tsc(ws));
    }
    
    return 0;
}

static inline int udp_server_socket_timer_process(__rte_unused struct work_space *ws)
{
    /* 调用QUIC定时器，处理服务端的延迟 ACK 和连接清理 */
    if (ws->cfg->quic) {
        quic_lite_timer(ws, work_space_tsc(ws));
    }
    return 0;
}

static void udp_server_run_loop_ipv4(struct work_space *ws)
{
    server_loop(ws, ipv4_input, tcp_drop, udp_server_process, udp_server_socket_timer_process);
}

static void udp_server_run_loop_ipv6(struct work_space *ws)
{
    server_loop(ws, ipv6_input, tcp_drop, udp_server_process, udp_server_socket_timer_process);
}

static void udp_client_run_loop_ipv4(struct work_space *ws)
{
    client_loop(ws, ipv4_input, tcp_drop, udp_client_process, udp_client_socket_timer_process, udp_client_launch);
}

static void udp_client_run_loop_ipv6(struct work_space *ws)
{
    client_loop(ws, ipv6_input, tcp_drop, udp_client_process, udp_client_socket_timer_process, udp_client_launch);
}

static void udp_server_run_loop_vxlan(struct work_space *ws)
{
    server_loop(ws, vxlan_input, tcp_drop, udp_server_process, udp_server_socket_timer_process);
}

static void udp_client_run_loop_vxlan(struct work_space *ws)
{
    client_loop(ws, vxlan_input, tcp_drop, udp_client_process, udp_client_socket_timer_process, udp_client_launch);
}

int udp_init(struct work_space *ws)
{
    if (g_config.protocol != IPPROTO_UDP) {
        return 0;
    }
    /* ========================================================== */
    /* [新增] 服务端硬件流定向 (rte_flow) - 完美解决多核哈希不均 */
    /* ========================================================== */
    if (g_config.server && ws->cfg->quic) {
        int cores_per_port = g_config.cpu_num / g_config.port_num;
        if (cores_per_port == 0) cores_per_port = 1;
        uint16_t rx_queue_id = ws->id % cores_per_port;
        
        // 对应配置文件中的 listen 80 8
        // 如果您的 dperf 支持读取变量，可替换为 g_config.listen_port 和 g_config.listen_num
        uint16_t base_port = 80; 
        uint16_t listen_num = 8;
        
        // 轮询绑定：将 8 个目标监听端口交织、均匀地下发到该网卡的各个 Queue
        for (int p = rx_queue_id; p < listen_num; p += cores_per_port) {
            uint16_t dst_port = base_port + p;
            if (setup_quic_flow_steering(ws->port_id, rx_queue_id, dst_port) == 0) {
                printf("[INFO] Server Port %d: Steered dst_port %d to Rx Queue %d\n", 
                       ws->port_id, dst_port, rx_queue_id);
            } else {
                printf("[ERROR] Server Port %d: Failed to steer dst_port %d to Rx Queue %d\n", 
                       ws->port_id, dst_port, rx_queue_id);
            }
        }
    }

    if (g_config.server) {
        if (ws->vxlan) {
            ws->run_loop = udp_server_run_loop_vxlan;
        } else if (ws->ipv6) {
            ws->run_loop = udp_server_run_loop_ipv6;
        } else {
            ws->run_loop = udp_server_run_loop_ipv4;
        }
    } else {
        if (ws->vxlan) {
            ws->run_loop = udp_client_run_loop_vxlan;
        } else if (ws->ipv6) {
            ws->run_loop = udp_client_run_loop_ipv6;
        } else {
            ws->run_loop = udp_client_run_loop_ipv4;
        }
    }
    
    //return mbuf_cache_init_udp(&ws->udp, ws, "udp", g_udp_data[ws->id]);
    if (mbuf_cache_init_udp(&ws->udp, ws, "udp", g_udp_data[ws->id]) < 0) {
        return -1;
    }

    if (ws->cfg->quic) {
        if(quic_lite_init(ws)!=0)
        {
            return -1;
        }
    }

    return 0;
}

void udp_drop(__rte_unused struct work_space *ws, struct rte_mbuf *m)
{
    if (m) {
        if (ws->kni && work_space_is_local_addr(ws, m)) {
            return kni_recv(ws, m);
        }
        MBUF_LOG(m, "drop");
        net_stats_udp_drop();
        mbuf_free2(m);
    }
}