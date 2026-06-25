/* quic_lite.c - optimized for 100Gbps with DCQCN (Clean Bench Version) */
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <rte_byteorder.h>
#include <rte_mbuf.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_cycles.h>
#include <rte_ring.h>   /* [新增] 引入无锁队列头文件 */
#include "quic_lite.h"
#include "mbuf.h"
#include "mbuf_cache.h"
#include "net_stats.h"
#include "socket.h"
#include "socket_timer.h"
#include "config.h"
#include "udp.h"

#define TO_TSC_US(us) ((uint64_t)((us) * (rte_get_tsc_hz() / 1000000.0)))
#define TO_TSC_MS(ms) ((uint64_t)((ms) * (rte_get_tsc_hz() / 1000.0)))
/* ========================================================== */
/* [新增] 端口级全局吞吐量统计 (支持多核并发安全) */
/* ========================================================== */
uint32_t g_port_completed_flows[8] = {0};
uint32_t g_port_initiated_flows[8] = {0}; /* 新增：记录已发起的轮数 */
uint32_t g_port_active_flows[8] = {0};    /* [新增] 初始化活跃流计数器 */
uint32_t g_port_fast_hs_count[8] = {0};
uint32_t g_port_normal_hs_count[8] = {0};
/* 新增这两行 */
uint64_t g_port_hs_time_us[8] = {0};
uint32_t g_port_hs_count[8] = {0};
static uint64_t g_port_start_tsc[8] = {0};
static uint64_t g_port_end_tsc[8] = {0};
static uint64_t g_port_total_bytes[8] = {0};
static int g_port_stats_printed[8] = {0};

#if QUIC_BENCH_SCENARIO == 2
/* [场景二] AHT 全局统计 */
static uint64_t g_total_handshake_time_us = 0;
static uint32_t g_total_handshakes = 0;
static uint64_t g_last_aht_print_tsc[THREAD_NUM_MAX] = {0};
#endif

static FILE *g_log_file[THREAD_NUM_MAX] = {NULL};

/* ========================================================== */
/* [新增] 跨核无锁队列 (rte_ring)，用于接收 RSS 漂移过来的数据包 */
/* ========================================================== */
static struct rte_ring *g_quic_rx_rings[THREAD_NUM_MAX] = {NULL};

#define LOGQ(ws_id, fmt, ...) do { \
    if (g_log_file[ws_id]) { \
        fprintf(g_log_file[ws_id], "[Worker %d] " fmt "\n", ws_id, ##__VA_ARGS__); \
        fflush(g_log_file[ws_id]); \
    } \
} while(0)

void quic_log_init(struct work_space *ws) {
    if (!g_log_file[ws->id]) {
        char filename[64];
        sprintf(filename, "qrdma_loss_w%d.log", ws->id);
        g_log_file[ws->id] = fopen(filename, "w");
    }
}

static inline uint16_t quic_udp_src_port(struct rte_mbuf *m) {
    struct udphdr *udp = mbuf_udp_hdr(m);
    return rte_be_to_cpu_16(udp->source);
}

static inline uint32_t quic_mbuf_ip_src(struct rte_mbuf *m) {
    struct eth_hdr *eth = mbuf_eth_hdr(m);
    if (eth->type == htons(ETHER_TYPE_IPv4)) {
        struct iphdr *ip = (struct iphdr *)(eth + 1);
        return ip->saddr;
    } 
    return 0;
}

static inline void quic_set_ecn_ect0(struct rte_mbuf *m) {
    struct eth_hdr *eth = mbuf_eth_hdr(m);
    if (eth->type == htons(ETHER_TYPE_IPv4)) {
        struct iphdr *ip = (struct iphdr *)(eth + 1);
        ip->tos |= 0x02; 
    }
}

static inline int quic_is_ecn_ce(struct rte_mbuf *m) {
    struct eth_hdr *eth = mbuf_eth_hdr(m);
    if (eth->type == htons(ETHER_TYPE_IPv4)) {
        struct iphdr *ip = (struct iphdr *)(eth + 1);
        return (ip->tos & 0x03) == 0x03;
    }
    return 0;
}

static struct quic_lite_conn *g_quic_conn_list[THREAD_NUM_MAX];
static uint64_t g_conn_id_counter[THREAD_NUM_MAX] = {0};

static uint64_t quic_generate_conn_id(struct work_space *ws) {
    if (!ws || ws->id >= THREAD_NUM_MAX) return 1;
    uint64_t counter = g_conn_id_counter[ws->id]++;
    uint64_t v = ((uint64_t)ws->id << 48) | ((uint64_t)work_space_tsc(ws) << 16) | (counter & 0xFFFF);
    return v ? v : 1;
}

int quic_lite_init(struct work_space *ws) {
    quic_log_init(ws);
    g_quic_conn_list[ws->id] = NULL;
    
    /* [新增] 为该核心创建一个单消费者 (SC_DEQ) 的无锁环形队列 */
    char ring_name[32];
    snprintf(ring_name, sizeof(ring_name), "q_rx_ring_%d", ws->id);
    
    /* 队列容量设为 8192 (必须是 2 的次幂)，足够缓冲 100Gbps 下的突发漂移包 */
    g_quic_rx_rings[ws->id] = rte_ring_create(ring_name, 8192, rte_socket_id(), RING_F_SC_DEQ);
    if (!g_quic_rx_rings[ws->id]) {
        g_quic_rx_rings[ws->id] = rte_ring_lookup(ring_name);
    }
    
    return 0;
}

uint32_t quic_lite_get_next_hop(uint32_t my_ip) {
    /* ========================================== */
    /* 真实的物理机对端映射 (Host A <---> Host B) */
    /* ========================================== */
    
    /* 如果当前是 Host A 的端口，发往 Host B 对应的端口 */
    if (my_ip == inet_addr("10.112.75.21")) return inet_addr("10.112.239.21");
    if (my_ip == inet_addr("10.112.75.22")) return inet_addr("10.112.239.22");

    /* 如果当前是 Host B 的端口，发往 Host A 对应的端口 */
    if (my_ip == inet_addr("10.112.239.21")) return inet_addr("10.112.75.21");
    if (my_ip == inet_addr("10.112.239.22")) return inet_addr("10.112.75.22");

    return 0;
}

static void quic_lite_shift_recv_bitmap(struct quic_lite_conn *c, uint64_t new_min_pkt) {
    uint64_t shift = new_min_pkt - c->bitmap_base;
    if (shift == 0) return;
    if (shift >= QUIC_LITE_RECV_WINDOW_SIZE) {
        memset(c->recv_bitmap, 0, sizeof(c->recv_bitmap));
    } else {
        int bytes = shift / 8;
        int bits = shift % 8;
        if (bytes > 0) {
            memmove(c->recv_bitmap, &c->recv_bitmap[bytes], sizeof(c->recv_bitmap) - bytes);
            memset(&c->recv_bitmap[sizeof(c->recv_bitmap) - bytes], 0, bytes);
        }
        if (bits > 0) {
            for (int i = 0; i < sizeof(c->recv_bitmap) - 1; i++) {
                c->recv_bitmap[i] = (c->recv_bitmap[i] >> bits) | (c->recv_bitmap[i + 1] << (8 - bits));
            }
            c->recv_bitmap[sizeof(c->recv_bitmap) - 1] >>= bits;
        }
    }
    c->bitmap_base = new_min_pkt;
}

static int quic_lite_packet_received(struct quic_lite_conn *c, uint64_t pkt_num) {
    if (pkt_num < c->bitmap_base) return 1;
    /* [修复 Bug 2]：只移动越界的差值，确保新包刚好落在窗口的最右侧，而不是擦除整个窗口 */
    if (pkt_num >= c->bitmap_base + QUIC_LITE_RECV_WINDOW_SIZE) {
        quic_lite_shift_recv_bitmap(c, pkt_num - QUIC_LITE_RECV_WINDOW_SIZE + 1);
    }
    if (pkt_num < c->bitmap_base) return 1;
    uint64_t offset = pkt_num - c->bitmap_base;
    return (c->recv_bitmap[offset / 8] & (1 << (offset % 8))) != 0;
}

static void quic_lite_mark_packet_received(struct quic_lite_conn *c, uint64_t pkt_num) {
    if (pkt_num < c->bitmap_base) return;
    if (pkt_num >= c->bitmap_base + QUIC_LITE_RECV_WINDOW_SIZE) quic_lite_shift_recv_bitmap(c, pkt_num);
    uint64_t offset = pkt_num - c->bitmap_base;
    c->recv_bitmap[offset / 8] |= (1 << (offset % 8));
}

static inline void quic_dcqcn_update_pacing(struct quic_lite_conn *c) {
    if (c->cur_rate_bps == 0) c->cur_rate_bps = DCQCN_MIN_RATE_MBPS * 1000000ULL;
    c->pacing_rate_tsc = (1500ULL * 8 * rte_get_tsc_hz()) / c->cur_rate_bps;
}

static void quic_dcqcn_handle_cnp(struct quic_lite_conn *c) {
    uint32_t g_val = 1024 >> DCQCN_G_SHIFT; 
    uint32_t one_minus_g = 1024 - g_val;    
    c->alpha = (one_minus_g * c->alpha + 512) >> 10; 
    c->alpha += g_val;
    if (c->alpha > 1024) c->alpha = 1024;
    c->target_rate_bps = c->cur_rate_bps;
    uint32_t dec_factor = c->alpha / 2;
    c->cur_rate_bps = (c->cur_rate_bps * (1024 - dec_factor)) >> 10;
    if (c->cur_rate_bps < DCQCN_MIN_RATE_MBPS * 1000000ULL) 
        c->cur_rate_bps = DCQCN_MIN_RATE_MBPS * 1000000ULL;
    c->recovery_steps = 0;
    c->byte_counter = 0;
    quic_dcqcn_update_pacing(c);
}

static void quic_dcqcn_increase_rate(struct quic_lite_conn *c) {
    if (c->recovery_steps < DCQCN_F_STEPS) {
        c->cur_rate_bps = (c->target_rate_bps + c->cur_rate_bps) / 2;
        c->recovery_steps++;
    } else {
        c->target_rate_bps += (uint64_t)DCQCN_RAI_MBPS * 1000000ULL;
        if (c->target_rate_bps > (uint64_t)DCQCN_LINE_RATE_MBPS * 1000000ULL)
             c->target_rate_bps = (uint64_t)DCQCN_LINE_RATE_MBPS * 1000000ULL;
        c->cur_rate_bps = (c->target_rate_bps + c->cur_rate_bps) / 2;
    }
    if (c->cur_rate_bps > (uint64_t)DCQCN_LINE_RATE_MBPS * 1000000ULL)
        c->cur_rate_bps = (uint64_t)DCQCN_LINE_RATE_MBPS * 1000000ULL;

    uint32_t g_val = 1024 >> DCQCN_G_SHIFT; 
    uint32_t one_minus_g = 1024 - g_val;
    c->alpha = (one_minus_g * c->alpha + 512) >> 10;
    quic_dcqcn_update_pacing(c);
}

struct quic_lite_conn *quic_lite_get_conn(struct work_space *ws, uint64_t conn_id,
                                          uint32_t peer_ip, uint16_t peer_port, int create) {
    struct quic_lite_conn *c, *prev;

    /* 1. 仅在当前核心的列表中查找 (完全无锁) */
    for (c = g_quic_conn_list[ws->id]; c; c = c->next) {
        if ((conn_id && c->conn_id == conn_id) ||
            (!conn_id && c->peer_ip == peer_ip && c->peer_port == peer_port)) {
            return c;
        }
    }

    /* 2. 跨核遍历逻辑已删除。错位的包现在将通过 rte_ring 投递，不再争抢链表锁 */

    /* 3. 如果没找到，且允许创建，则新建连接 */
    if (!create) return NULL;

    c = malloc(sizeof(*c));
    if (!c) return NULL;
    memset(c, 0, sizeof(*c));
    
    c->cur_rate_bps = (uint64_t)DCQCN_LINE_RATE_MBPS * 1000000ULL; 

    // c->cur_rate_bps = 2000ULL * 1000000ULL;
    c->target_rate_bps = c->cur_rate_bps;
    c->alpha = 1024;
    quic_dcqcn_update_pacing(c);
    
    c->conn_id = conn_id ? conn_id : quic_generate_conn_id(ws);
    c->peer_ip = peer_ip;
    c->peer_port = peer_port;
    c->local_ip = ws->port->local_ip.ip;
    c->local_port = ws->port_id;
    c->state = QUIC_STATE_HANDSHAKE;
    c->version = QUIC_LITE_PROTOCOL_VERSION;
    c->next_pkt_num = 1;
    c->send_base = 1;
    c->send_next = 1;
    c->peer_rcv_window = QUIC_LITE_WINDOW_SIZE;
    c->rcv_base = 1;
    c->rto_cycles = TO_TSC_MS(QUIC_LITE_DEFAULT_RTO_MS);
    c->last_activity_tsc = work_space_tsc(ws);
    
    c->unacked_capacity = QUIC_LITE_MAX_UNACKED; 
    c->unacked_mask = c->unacked_capacity - 1;
    c->unacked = calloc(c->unacked_capacity, sizeof(struct quic_lite_packet));

    c->ws = ws;
    c->next = g_quic_conn_list[ws->id];
    g_quic_conn_list[ws->id] = c;
    return c;
}

void quic_lite_close_conn(struct quic_lite_conn *c) {
    if (!c) return;
    if (c->unacked) {
        while (c->unacked_head != c->unacked_tail) {
            uint32_t idx = c->unacked_head & c->unacked_mask;
            if (c->unacked[idx].m) rte_pktmbuf_free(c->unacked[idx].m);
            c->unacked_head++;
        }
        free(c->unacked);
    }
    free(c);
}

static int quic_lite_cache_packet(struct quic_lite_conn *c, uint64_t pkt_num, 
                                 struct rte_mbuf *m, uint64_t now) {
    if ((c->unacked_tail - c->unacked_head) >= c->unacked_capacity) return -1; 
    rte_pktmbuf_refcnt_update(m, 1);
    uint32_t idx = c->unacked_tail & c->unacked_mask;
    struct quic_lite_packet *p = &c->unacked[idx];
    p->pkt_num = pkt_num;
    p->m = m; 
    p->last_send_tsc = now;
    p->retrans_count = 0;
    p->acked = 0; p->need_retrans = 0;
    p->len = rte_pktmbuf_pkt_len(m);
    c->unacked_tail++; 
    return 0;
}

static void quic_lite_send_cnp(struct quic_lite_conn *c) {
    struct socket tmp_sk = { .laddr = c->local_ip, .lport = htons(c->local_port), .faddr = c->peer_ip, .fport = htons(c->peer_port) };
    struct rte_mbuf *m = udp_alloc_packet(c->ws, &tmp_sk);
    if (!m) return;
    quic_set_ecn_ect0(m);

    struct quic_lite_hdr *hdr = (struct quic_lite_hdr *)((uint8_t *)mbuf_udp_hdr(m) + sizeof(struct udphdr));
    memset(hdr, 0, sizeof(*hdr));
    hdr->conn_id = c->conn_id;
    hdr->flags = QUIC_LITE_FLAG_CNP; 
    
    work_space_tx_send_udp(c->ws, m);
    net_stats_udp_tx();
    c->last_cnp_sent_tsc = work_space_tsc(c->ws);
}

static void quic_lite_perform_ack_send(struct quic_lite_conn *c) {
    uint64_t ack_num = c->rcv_base - 1;
    struct socket tmp_sk = { .laddr = c->local_ip, .lport = htons(c->local_port), .faddr = c->peer_ip, .fport = htons(c->peer_port) };
    struct rte_mbuf *m = udp_alloc_packet(c->ws, &tmp_sk);
    if (!m) return;
    quic_set_ecn_ect0(m);

    struct quic_lite_hdr *hdr = (struct quic_lite_hdr *)((uint8_t *)mbuf_udp_hdr(m) + sizeof(struct udphdr));
    memset(hdr, 0, sizeof(*hdr));
    hdr->conn_id = c->conn_id;
    hdr->pkt_num = ack_num;
    hdr->flags = QUIC_LITE_FLAG_ACK;

    /* === [核心修复 1]：精确的 SACK 块生成器 === */
    /* 彻底解决 Receiver 遗忘乱序包导致的 Sender 内存池枯竭 */
    int sack_cnt = 0;
    uint64_t start_pkt = 0;
    int in_block = 0;
    
    /* 利用 sack_pending[0][1] 追踪 max_recv_pkt */
    uint64_t limit = c->sack_pending[0][1]; 
    if (limit < c->rcv_base) limit = c->rcv_base;
    if (limit >= c->rcv_base + QUIC_LITE_RECV_WINDOW_SIZE) 
        limit = c->rcv_base + QUIC_LITE_RECV_WINDOW_SIZE - 1;

    for (uint64_t pkt = c->rcv_base + 1; pkt <= limit; pkt++) {
        uint64_t offset = pkt - c->bitmap_base;
        int received = (c->recv_bitmap[offset / 8] & (1 << (offset % 8))) != 0;
        
        if (received && !in_block) {
            start_pkt = pkt;
            in_block = 1;
        } else if (!received && in_block) {
            hdr->u.ack.sack_blocks[sack_cnt][0] = start_pkt;
            hdr->u.ack.sack_blocks[sack_cnt][1] = pkt - 1;
            sack_cnt++;
            in_block = 0;
            if (sack_cnt >= QUIC_LITE_SACK_MAX) break;
        }
    }
    if (in_block && sack_cnt < QUIC_LITE_SACK_MAX) {
        hdr->u.ack.sack_blocks[sack_cnt][0] = start_pkt;
        hdr->u.ack.sack_blocks[sack_cnt][1] = limit;
        sack_cnt++;
    }

    if (sack_cnt > 0) {
        hdr->flags |= QUIC_LITE_FLAG_SACK;
        hdr->u.ack.sack_count = sack_cnt;
    }
    
    hdr->u.ack.ack_largest = ack_num;
    hdr->payload_len = sizeof(hdr->u.ack);
    
    work_space_tx_send_udp(c->ws, m);
    net_stats_udp_tx();
    
    /* 状态重置 */
    c->sack_pending_count = 0; 
    c->ack_needed = 0; 
    c->ack_packet_cnt = 0; 
    c->ack_delay_deadline = 0;
    c->sack_pending[0][1] = c->rcv_base; /* 重置 max_recv_pkt */
}

int quic_lite_send_data(struct quic_lite_conn *c, const uint8_t *data, uint16_t len, uint8_t stream_id) {
    if (!c || c->state != QUIC_STATE_ESTABLISHED) return -1;
    if (c->send_next - c->send_base >= c->peer_rcv_window) return -1;
    
    uint64_t now = work_space_tsc(c->ws);
    struct socket tmp_sk = { .laddr = c->local_ip, .lport = htons(c->local_port), .faddr = c->peer_ip, .fport = htons(c->peer_port) };
    struct rte_mbuf *m = udp_alloc_packet(c->ws, &tmp_sk);
    if (!m) return -1;

    quic_set_ecn_ect0(m);
    uint8_t *payload = (uint8_t *)mbuf_udp_hdr(m) + sizeof(struct udphdr);
    struct quic_lite_hdr *hdr = (struct quic_lite_hdr *)payload;
    
    hdr->conn_id = c->conn_id;
    hdr->pkt_num = c->send_next;
    hdr->flags = QUIC_LITE_FLAG_DATA;
    hdr->stream_id = stream_id;
    hdr->payload_len = len;

#if ENABLE_QRDMA_FEATURES
    if (c->ack_needed) {
        hdr->flags |= QUIC_LITE_FLAG_ACK;
        hdr->u.ack.ack_largest = c->rcv_base - 1;
        if (c->sack_pending_count > 0) {
            hdr->flags |= QUIC_LITE_FLAG_SACK;
            hdr->u.ack.sack_count = c->sack_pending_count;
            memcpy(hdr->u.ack.sack_blocks, c->sack_pending, c->sack_pending_count * 2 * sizeof(uint64_t));
        }
        c->sack_pending_count = 0; c->ack_needed = 0; c->ack_packet_cnt = 0; c->ack_delay_deadline = 0;
    }
    if (c->cnp_needed) {
        hdr->flags |= QUIC_LITE_FLAG_CNP;
        c->cnp_needed = 0;
    }
#endif

    if (data && len > 0) memcpy(payload + sizeof(struct quic_lite_hdr), data, len);

    if (quic_lite_cache_packet(c, c->send_next, m, now) != 0) {
        rte_pktmbuf_free(m); return -1;
    }
    work_space_tx_send_udp(c->ws, m);
    c->send_next++;
    net_stats_udp_tx();

    c->next_pacing_tsc += c->pacing_rate_tsc;
    /* [修复点 2]：强制 Snap Pacing，防止历史时间积攒导致下一次 Timer 引发海量微突发丢包 */
    if (c->next_pacing_tsc < now) {
        c->next_pacing_tsc = now;
    }
    return 0;
}

int quic_lite_send_initial(struct quic_lite_conn *c, uint32_t version, 
                           const uint8_t *token, uint8_t token_len,
                           const uint8_t *data, uint16_t data_len) {
    if (!c) return -1;
    struct socket tmp_sk = { .laddr = c->local_ip, .lport = htons(c->local_port), .faddr = c->peer_ip, .fport = htons(c->peer_port) };
    struct rte_mbuf *m = udp_alloc_packet(c->ws, &tmp_sk);
    if (!m) return -1;

    quic_set_ecn_ect0(m);
    uint8_t *payload = (uint8_t *)mbuf_udp_hdr(m) + sizeof(struct udphdr);
    struct quic_lite_hdr *hdr = (struct quic_lite_hdr *)payload;
    
    hdr->conn_id = c->conn_id;
    hdr->pkt_num = c->next_pkt_num;
    hdr->flags = QUIC_LITE_FLAG_INITIAL;
    hdr->u.initial.version = version;
    hdr->u.initial.token_len = token_len;
    if (token) memcpy(hdr->u.initial.token, token, token_len);

    if (data && data_len > 0) {
        hdr->flags |= QUIC_LITE_FLAG_DATA; 
        hdr->payload_len = data_len;
        memcpy(payload + sizeof(struct quic_lite_hdr), data, data_len);
        c->bytes_sent += data_len; 
        c->send_next = c->next_pkt_num + 1; 
    } else {
        hdr->payload_len = 0;
    }

    if (quic_lite_cache_packet(c, c->next_pkt_num, m, work_space_tsc(c->ws)) == 0) {
        /* [新增] 记录该端口第一条流发起握手的全局时间 */
        /* 按照 dperf 连续分配逻辑，计算真实的所属端口 ID */
        int cores_per_port = g_config.cpu_num / g_config.port_num;
        int port_id = c->ws->id / cores_per_port;
        if (g_port_start_tsc[port_id] == 0) {
            /* 使用原子操作防止多核竞争覆盖 */
            __sync_bool_compare_and_swap(&g_port_start_tsc[port_id], 0, work_space_tsc(c->ws));
        }
        work_space_tx_send_udp(c->ws, m);
        c->state = QUIC_STATE_INIT_SENT;
        c->next_pkt_num++;
        net_stats_udp_tx();
    } else {
        rte_pktmbuf_free(m);
    }
    return 0;
}

int quic_lite_send_handshake(struct quic_lite_conn *c, uint32_t params, uint32_t max_data, uint16_t max_streams) {
    if (!c) return -1;
    struct socket tmp_sk = { .laddr = c->local_ip, .lport = htons(c->local_port), .faddr = c->peer_ip, .fport = htons(c->peer_port) };
    struct rte_mbuf *m = udp_alloc_packet(c->ws, &tmp_sk);
    if (!m) return -1;

    quic_set_ecn_ect0(m);
    struct quic_lite_hdr *hdr = (struct quic_lite_hdr *)((uint8_t *)mbuf_udp_hdr(m) + sizeof(struct udphdr));
    hdr->conn_id = c->conn_id;
    hdr->pkt_num = c->next_pkt_num;
    hdr->flags = QUIC_LITE_FLAG_HANDSHAKE;
    hdr->u.handshake.parameters = params;
    hdr->payload_len = sizeof(hdr->u.handshake);

    if (quic_lite_cache_packet(c, c->next_pkt_num, m, work_space_tsc(c->ws)) == 0) {
        work_space_tx_send_udp(c->ws, m);
        if (c->state == QUIC_STATE_INIT_SENT) c->state = QUIC_STATE_HANDSHAKE;
        c->next_pkt_num++;
        net_stats_udp_tx();
    } else {
        rte_pktmbuf_free(m);
    }
    return 0;
}

int quic_lite_send_close(struct quic_lite_conn *c, uint32_t error_code, const char *reason) {
    if (!c) return -1;
    struct socket tmp_sk = { .laddr = c->local_ip, .lport = htons(c->local_port), .faddr = c->peer_ip, .fport = htons(c->peer_port) };
    struct rte_mbuf *m = udp_alloc_packet(c->ws, &tmp_sk);
    if (!m) return -1;

    quic_set_ecn_ect0(m);
    struct quic_lite_hdr *hdr = (struct quic_lite_hdr *)((uint8_t *)mbuf_udp_hdr(m) + sizeof(struct udphdr));
    hdr->conn_id = c->conn_id;
    hdr->pkt_num = c->next_pkt_num;
    hdr->flags = QUIC_LITE_FLAG_CLOSE;
    hdr->u.close.error_code = error_code;
    hdr->payload_len = sizeof(hdr->u.close);
    
    work_space_tx_send_udp(c->ws, m);
    c->state = QUIC_STATE_CLOSING;
    c->next_pkt_num++;
    net_stats_udp_tx();
    return 0;
}

static void quic_lite_handle_ack_sack(struct quic_lite_conn *c, uint64_t ack_largest,
                                     uint64_t sack_blocks[][2], int sack_count) {
    struct rte_mbuf *free_list[128]; 
    int free_cnt = 0;
    uint64_t max_sack_pkt = 0;
    int new_acked_count = 0;
    
    if (sack_count > 0) {
        for (int s = 0; s < sack_count; s++) {
            if (sack_blocks[s][1] > max_sack_pkt) max_sack_pkt = sack_blocks[s][1];
        }
    }

    uint32_t curr = c->unacked_head;
    while (curr != c->unacked_tail) {
        uint32_t idx = curr & c->unacked_mask;
        struct quic_lite_packet *p = &c->unacked[idx];
        
        if (p->acked) { curr++; continue; }
        
        int acked_now = 0;
        if (p->pkt_num <= ack_largest) {
            acked_now = 1;
        } else if (sack_count > 0 && p->pkt_num <= max_sack_pkt) {
            for (int s = 0; s < sack_count; s++) {
                if (p->pkt_num >= sack_blocks[s][0] && p->pkt_num <= sack_blocks[s][1]) {
                    acked_now = 1; break;
                }
            }
        }
        
        if (acked_now) {
            /* [新增] 严格根据论文指定的 msg_size 计算完成的消息数 */
            if (c->app_msg_size > 0) {
                uint64_t prev_msgs = c->bytes_acked / c->app_msg_size;
                uint64_t curr_msgs = (c->bytes_acked + p->len) / c->app_msg_size;
                if (curr_msgs > prev_msgs) {
                    c->msg_completed_this_sec += (curr_msgs - prev_msgs);
                }
            }
            p->acked = 1;
            c->bytes_acked += p->len; /* 更新吞吐统计 */

            /* 短流 ARTT 统计 */
            if (c->flow_type == FLOW_TYPE_SHORT_BENCH) {
                uint64_t now_tsc = work_space_tsc(c->ws);
                c->short_msg_rtt_sum += (now_tsc - p->last_send_tsc);
                c->short_msg_completed++;
            }
            new_acked_count++; 
            if (p->m) {
                free_list[free_cnt++] = p->m; p->m = NULL;
                if (free_cnt >= 128) {
                    rte_pktmbuf_free_bulk(free_list, free_cnt); free_cnt = 0;
                }
            }
        } else {  
            uint64_t pkt_age = work_space_tsc(c->ws) - p->last_send_tsc;
            /* === [核心修复 4]：降低重排阈值，激活极速快速重传 === */
            /* 将之前死板的 300 降为 16。只要落后 16个包 且超 1ms 立即重传，绕过 50ms RTO 陷阱 */
            /* [核心修复 3]：拯救“尾部丢包”。将之前的 48 缩减回 16。 */
            /* 只要包在网络中滞留超过 25ms 且落后最新 SACK 达到 16 个包，立即重传，不再死等。*/
            if (sack_count > 0 && (p->pkt_num + 32) <= max_sack_pkt && pkt_age > TO_TSC_US(1000)) {
                if (!p->need_retrans && p->m) {
                    p->need_retrans = 1; 
                    if (!c->in_recovery) {
                        c->in_recovery = 1;
                        c->recovery_seq = c->send_next - 1;
                        quic_dcqcn_handle_cnp(c); 
                    }
                }
            }
        }
        curr++;
    }

    if (!c->in_recovery && new_acked_count > 0) {
        c->byte_counter += new_acked_count * 1024;
        if (c->byte_counter >= DCQCN_BYTE_COUNTER_LIMIT) {
            quic_dcqcn_increase_rate(c);
            c->byte_counter = 0;
        }
    }

    if (c->in_recovery && ack_largest >= c->recovery_seq) c->in_recovery = 0;
    if (free_cnt > 0) rte_pktmbuf_free_bulk(free_list, free_cnt);

    while (c->unacked_head != c->unacked_tail) {
        uint32_t idx = c->unacked_head & c->unacked_mask;
        if (c->unacked[idx].acked) c->unacked_head++;
        else break;
    }
    
    if (c->unacked_head != c->unacked_tail) {
        uint32_t idx = c->unacked_head & c->unacked_mask;
        c->send_base = c->unacked[idx].pkt_num;
    } else {
        c->send_base = c->send_next;
    }
}

int quic_lite_input(struct work_space *ws, struct rte_mbuf *m) {
    if (rte_pktmbuf_pkt_len(m) < sizeof(struct udphdr) + sizeof(struct quic_lite_hdr)) {
        rte_pktmbuf_free(m); return -1;
    }

    struct quic_lite_hdr hdr;
    uint8_t *raw_hdr = (uint8_t *)mbuf_udp_hdr(m) + sizeof(struct udphdr);
    memcpy(&hdr, raw_hdr, sizeof(hdr));
    /* ========================================================== */
    /* [新增] 硬件 RSS 漂移修正：基于 CID 将数据包无锁分发到正确核心 */
    /* ========================================================== */
    // if (hdr.conn_id != 0) {
    //     /* 提取高 16 位作为目标核心 ID */
    //     uint16_t target_core = (hdr.conn_id >> 48) & 0xFFFF;

    //     if (!g_config.server && target_core != ws->id && target_core < g_config.cpu_num) {
    //         struct rte_ring *ring = g_quic_rx_rings[target_core];
    //         if (ring) {
    //             if (rte_ring_enqueue(ring, m) == 0) {
    //                 return 0; 
    //             } else {
    //                 // [新增] 环形队列满了导致丢包，打印警告
    //                 printf("WARN: Worker %d Rx Ring FULL! Dropping packet.\n", target_core);
    //             }
    //         }
    //         net_stats_udp_drop();
    //         rte_pktmbuf_free(m);
    //         return 0;
    //     }
    // }
    /* [核心修复] 修改为以下严谨逻辑：禁止客户端盲目创建连接 */
    int create = 0;
    if (g_config.server && QUIC_IS_INITIAL(hdr.flags)) {
        create = 1; /* 只有服务端才允许在收到包时开辟新连接 */
    }
    
    struct quic_lite_conn *c = quic_lite_get_conn(ws, hdr.conn_id, quic_mbuf_ip_src(m), quic_udp_src_port(m), create);
    if (!c) { rte_pktmbuf_free(m); return 0; }
    // 在其后紧接着加上这 3 行代码，以动态绑定正确的 RSS 端口：
    struct udphdr *udp = mbuf_udp_hdr(m);
    c->local_port = rte_be_to_cpu_16(udp->dest);
    c->peer_port = rte_be_to_cpu_16(udp->source);

    c->last_activity_tsc = work_space_tsc(ws);

    if (quic_is_ecn_ce(m)) {
        uint64_t now = work_space_tsc(ws);
        if (now - c->last_cnp_sent_tsc >= TO_TSC_US(DCQCN_CNP_INTERVAL_US)) {
#if ENABLE_QRDMA_FEATURES
            c->cnp_needed = 1; 
#else
            quic_lite_send_cnp(c); 
#endif
            c->last_cnp_sent_tsc = now;
        }
    }

    if (QUIC_IS_CNP(hdr.flags)) {
        quic_dcqcn_handle_cnp(c);
    }

    if (QUIC_IS_ACK(hdr.flags)) {
        if (c->state == QUIC_STATE_INIT_SENT) {
            c->state = QUIC_STATE_ESTABLISHED;
            g_net_stats.quic_conn_open++;
#if QUIC_BENCH_SCENARIO == 2
            /* [场景二] 记录建连成功耗时 */
            uint32_t hs_time = (work_space_tsc(ws) - c->handshake_start_tsc) * 1000000ULL / rte_get_tsc_hz();
            __sync_fetch_and_add(&g_total_handshake_time_us, hs_time);
            __sync_fetch_and_add(&g_total_handshakes, 1);
#endif
        }
        uint64_t sack_blocks[QUIC_LITE_SACK_MAX][2];
        int sack_count = 0;
        if (QUIC_HAS_SACK(hdr.flags)) {
            sack_count = hdr.u.ack.sack_count;
            if (sack_count > QUIC_LITE_SACK_MAX) sack_count = QUIC_LITE_SACK_MAX;
            memcpy(sack_blocks, hdr.u.ack.sack_blocks, sack_count * 2 * sizeof(uint64_t));
        }
        quic_lite_handle_ack_sack(c, hdr.u.ack.ack_largest, sack_blocks, sack_count);
    }
    
    /* ==================================================================== */
    /* [核心修复] 统一接收窗口管理 (彻底消灭握手死锁)                       */
    /* 所有带序列号的包都必须被确认，否则接收方 rcv_base 不推进，导致发送方阻塞 */
    /* ==================================================================== */
    int has_seq = QUIC_IS_INITIAL(hdr.flags) || QUIC_IS_HANDSHAKE(hdr.flags) || 
                  QUIC_IS_DATA(hdr.flags) || QUIC_IS_CLOSE(hdr.flags);

    if (has_seq) {
        uint64_t pkt_num = hdr.pkt_num;
        
        if (pkt_num >= c->rcv_base + QUIC_LITE_RECV_WINDOW_SIZE) {
            rte_pktmbuf_free(m);
            return 0;
        }

        if (!quic_lite_packet_received(c, pkt_num)) {
            quic_lite_mark_packet_received(c, pkt_num);
            while (quic_lite_packet_received(c, c->rcv_base)) c->rcv_base++;

            if (c->rcv_base > c->bitmap_base) {
                quic_lite_shift_recv_bitmap(c, c->rcv_base);
            }
            if (pkt_num > c->sack_pending[0][1]) {
                c->sack_pending[0][1] = pkt_num;
            }
            
            c->ack_needed = 1;
            c->ack_packet_cnt++;
            if (c->ack_packet_cnt == 1) {
                c->ack_delay_deadline = work_space_tsc(ws) + TO_TSC_MS(QUIC_LITE_ACK_DELAY_MS);
            }
            
            int is_out_of_order = (pkt_num > c->rcv_base);
            if ( c->flow_type == FLOW_TYPE_SHORT_BENCH ||
                c->ack_packet_cnt >= QUIC_LITE_ACK_FREQUENCY || 
               (is_out_of_order && c->ack_packet_cnt >= 4)) {
                quic_lite_perform_ack_send(c);
            }
        } else {
            /* 收到重复包，强制触发一次 ACK 以帮助发送端推进窗口 */
            c->ack_needed = 1;
            quic_lite_perform_ack_send(c);
            rte_pktmbuf_free(m);
            return 0; 
        }
    }

    /* ==================================================================== */
    /* 业务状态机推进                                                       */
    /* ==================================================================== */
    if (QUIC_IS_INITIAL(hdr.flags)) {
#if QUIC_BENCH_SCENARIO == 2
        /* [核心修复] 强制服务端感知短流，激活极速 ACK 响应，防止 AHT 被延迟拉高 */
        if (g_config.server) {
            c->flow_type = FLOW_TYPE_SHORT_BENCH;
            c->app_msg_size = QUIC_SCENE2_MSG_SIZE;
        }
#endif
        if (c->state <= QUIC_STATE_HANDSHAKE) { 
            quic_lite_send_handshake(c, 0, 1024*1024, 100);
            if (c->state < QUIC_STATE_HANDSHAKE) c->state = QUIC_STATE_HANDSHAKE;
        }
    }

    if (QUIC_IS_HANDSHAKE(hdr.flags)) {
        if (c->state < QUIC_STATE_ESTABLISHED) {
            c->state = QUIC_STATE_ESTABLISHED;
            g_net_stats.quic_conn_open++;
#if QUIC_BENCH_SCENARIO == 2
            /* 记录 AHT */
            uint32_t hs_time = (work_space_tsc(ws) - c->handshake_start_tsc) * 1000000ULL / rte_get_tsc_hz();
            __sync_fetch_and_add(&g_total_handshake_time_us, hs_time);
            __sync_fetch_and_add(&g_total_handshakes, 1);

            int cores_per_port = g_config.cpu_num / g_config.port_num;
            if (cores_per_port == 0) cores_per_port = 1;
            int port_id = ws->id / cores_per_port;
            __sync_fetch_and_add(&g_port_hs_time_us[port_id], hs_time);
            __sync_fetch_and_add(&g_port_hs_count[port_id], 1);
#endif
        }
    }

    if (QUIC_IS_DATA(hdr.flags)) {
        if (c->state == QUIC_STATE_HANDSHAKE && !QUIC_IS_INITIAL(hdr.flags)) {
            c->state = QUIC_STATE_ESTABLISHED;
            g_net_stats.quic_conn_open++;
        }
        net_stats_udp_rx();
    }

    if (QUIC_IS_CLOSE(hdr.flags)) {
        c->state = QUIC_STATE_CLOSED;
    }

    rte_pktmbuf_free(m);
    return 0;
}

/* --- 定时器：重传与发包 (终极护航版) --- */
void quic_lite_timer(struct work_space *ws, uint64_t now_tsc) {
    /* ========================================================== */
    /* [新增] 消费其他核心投递过来的漂移数据包 (排空无锁队列) */
    /* ========================================================== */
    struct rte_ring *ring = g_quic_rx_rings[ws->id];
    if (ring) {
        struct rte_mbuf *pkts[64];
        unsigned int n;
        int max_drain = 1024; /* 一次最多排空 4*64=256 个包，避免定时器过度阻塞 */
        while (max_drain-- > 0 && (n = rte_ring_dequeue_burst(ring, (void **)pkts, 64, NULL)) > 0) {
            for (unsigned int i = 0; i < n; i++) {
                /* 将快递过来的包重新送入协议栈。此时 ws->id 已经绝对匹配包的归属，直接走本地处理 */
                quic_lite_input(ws, pkts[i]); 
            }
        }
    }
    static uint64_t init_tsc[THREAD_NUM_MAX] = {0};
    static uint64_t last_table_print_tsc[THREAD_NUM_MAX] = {0};

    if (init_tsc[ws->id] == 0) {
        init_tsc[ws->id] = now_tsc;
        last_table_print_tsc[ws->id] = now_tsc; 
#if QUIC_BENCH_SCENARIO == 2
        g_last_aht_print_tsc[ws->id] = now_tsc; 
#endif
    }

    if (now_tsc - last_table_print_tsc[ws->id] > rte_get_tsc_hz() * 3) {
        uint64_t elapsed_s = (now_tsc - init_tsc[ws->id]) / rte_get_tsc_hz();
        LOGQ(ws->id, "=== Connection Table at %lu s ===", elapsed_s);
        struct quic_lite_conn *iter = g_quic_conn_list[ws->id];
        int cnt = 0;
        while (iter) {
            uint32_t lip = ntohl(iter->local_ip), pip = ntohl(iter->peer_ip);
            const char *state_str = "UNKNOWN";
            if (iter->state == QUIC_STATE_ESTABLISHED) state_str = "ESTABLISHED";
            else if (iter->state == QUIC_STATE_INIT_SENT) state_str = "INIT_SENT (Wait)";
            else if (iter->state == QUIC_STATE_HANDSHAKE) state_str = "HANDSHAKE (Wait)";
            LOGQ(ws->id, "Conn %d: Local %u.%u.%u.%u -> Peer %u.%u.%u.%u | State: %s", 
                   ++cnt, (lip>>24)&0xFF, (lip>>16)&0xFF, (lip>>8)&0xFF, lip&0xFF,
                   (pip>>24)&0xFF, (pip>>16)&0xFF, (pip>>8)&0xFF, pip&0xFF, state_str);
            iter = iter->next;
        }
        if (cnt == 0) LOGQ(ws->id, "No connections yet...");
        LOGQ(ws->id, "================================");
        last_table_print_tsc[ws->id] = now_tsc; 
    }
    
    struct quic_lite_conn *c = g_quic_conn_list[ws->id];
    struct quic_lite_conn *prev = NULL;
    
    while (c) {
        struct quic_lite_conn *next = c->next;
        int should_close = 0;
/* ======================== 统一生命周期管理 (成功或超时) ======================== */
        uint64_t timeout_limit = TO_TSC_US(10000000); 
#if QUIC_BENCH_SCENARIO == 2
        if (c->flow_type == FLOW_TYPE_SHORT_BENCH) {
            timeout_limit = TO_TSC_MS(200); 
        }
#endif

        int is_closed_or_timeout = (c->state == QUIC_STATE_CLOSED || (now_tsc - c->last_activity_tsc) > timeout_limit);

#if QUIC_BENCH_SCENARIO == 2
        if (c->flow_type == FLOW_TYPE_SHORT_BENCH) {
            int is_success = (c->state == QUIC_STATE_ESTABLISHED && c->bytes_acked >= c->target_bytes);
            int is_hs_timeout = (c->handshake_start_tsc > 0 && now_tsc > c->handshake_start_tsc + TO_TSC_MS(200));

            /* 只要满足 成功、握手超时、活动超时、连接关闭 中任意一项，立即结算 */
            if (is_success || is_hs_timeout || is_closed_or_timeout) {
                if (c->state != QUIC_STATE_CLOSED && c->state != QUIC_STATE_CLOSING) {
                    quic_lite_send_close(c, 0, "Short Flow Finished");
                }
                should_close = 1;
                
                /* 使用 dperf_sk 作为原子锁，确保一条流只被结算一次 */
                if (c->dperf_sk) {
                    int cores_per_port = g_config.cpu_num / g_config.port_num;
                    if (cores_per_port == 0) cores_per_port = 1;
                    int port_id = c->ws->id / cores_per_port;
                    
                    /* 1. 释放并发名额和底层Socket */
                    __sync_fetch_and_sub(&g_port_active_flows[port_id], 1);
                    socket_close((struct socket *)c->dperf_sk);
                    c->dperf_sk = NULL;

                    /* 2. 累加完成数量 (无论成功还是超时，必须推进，核心防死锁) */
                    uint64_t current_total = __sync_add_and_fetch(&g_port_total_bytes[port_id], c->bytes_acked);
                    uint32_t completed = __sync_add_and_fetch(&g_port_completed_flows[port_id], 1);

                    /* [修改] 打印每轮统计 */
                    if (completed % QUIC_SCENE2_CONCURRENCY == 0) {
                        /* 核心修复：按当前 Worker 线程 ID 隔离快照，防止多核互相踩踏数据 */
                        static uint64_t last_hs_time[THREAD_NUM_MAX] = {0};
                        static uint32_t last_hs_count[THREAD_NUM_MAX] = {0};

                        uint64_t current_hs_time = g_port_hs_time_us[port_id];
                        uint32_t current_hs_count = g_port_hs_count[port_id];

                        uint64_t round_hs_time = current_hs_time - last_hs_time[ws->id];
                        uint32_t round_hs_count = current_hs_count - last_hs_count[ws->id];

                        double round_aht_ms = 0;
                        if (round_hs_count > 0 && current_hs_time >= last_hs_time[ws->id]) {
                            round_aht_ms = (double)round_hs_time / round_hs_count / 1000.0;
                        }

                        uint32_t round_num = completed / QUIC_SCENE2_CONCURRENCY;
                        LOGQ(c->ws->id, "--- [PORT %d] Round %u Completed ---", port_id, round_num);
                        LOGQ(c->ws->id, "Normal Handshakes: %u", g_port_normal_hs_count[port_id]);
                        LOGQ(c->ws->id, "Fast Handshakes (0-RTT): %u", g_port_fast_hs_count[port_id]);
                        LOGQ(c->ws->id, "Round AHT (ms): %.4f", round_aht_ms);

                        /* 更新当前 Worker 的专属快照 */
                        last_hs_time[ws->id] = current_hs_time;
                        last_hs_count[ws->id] = current_hs_count;
                    }

                    /* 4. 打印最终大盘统计 */
                    uint32_t target_total_flows = QUIC_SCENE2_TOTAL_ROUNDS * QUIC_SCENE2_CONCURRENCY;
                    if (completed == target_total_flows && !g_port_stats_printed[port_id]) {
                        g_port_stats_printed[port_id] = 1;
                        g_port_end_tsc[port_id] = now_tsc;
                        
                        double total_time_s = (g_port_end_tsc[port_id] - g_port_start_tsc[port_id]) / (double)rte_get_tsc_hz();
                        double avg_aht_ms = (g_total_handshakes > 0) ? ((double)g_total_handshake_time_us / g_total_handshakes / 1000.0) : 0;
                        double goodput_MBps = (current_total / 1024.0 / 1024.0) / total_time_s;
                        double msgrate_mpps = (completed / 1000000.0) / total_time_s;
                        
                        LOGQ(c->ws->id, "============================================================");
                        LOGQ(c->ws->id, "[PORT %d RESULT] size (B): %d | 轮数: %d", port_id, QUIC_SCENE2_MSG_SIZE, QUIC_SCENE2_TOTAL_ROUNDS);
                        LOGQ(c->ws->id, "AHT (ms)     : %.4f", avg_aht_ms);
                        LOGQ(c->ws->id, "Goodput(MB/s): %.6f", goodput_MBps);
                        LOGQ(c->ws->id, "MsgRate(Mpps): %.6f", msgrate_mpps);
                        LOGQ(c->ws->id, "============================================================");
                    }
                }
                goto process_close;
            }
        }
#endif

        if (is_closed_or_timeout) {
            should_close = 1;
            goto process_close;
        }

        /* ======================== 替换结束 ======================== */
        if (now_tsc - c->last_increase_tsc > TO_TSC_US(DCQCN_TIMER_PERIOD_US)) {
            quic_dcqcn_increase_rate(c);
            c->last_increase_tsc = now_tsc;
        }

        if (c->last_print_tsc == 0) c->last_print_tsc = now_tsc;

        /* ========================================================== */
        /* 1. 发包引擎 */
        /* ========================================================== */
        if (c->state == QUIC_STATE_ESTABLISHED) {
            
            /* 长流逻辑：达到目标发送量后自动 Close 停止 */
            if (c->flow_type == FLOW_TYPE_LONG_BENCH && c->target_bytes > 0 && c->bytes_acked >= c->target_bytes) {
                /* 按照 dperf 连续分配逻辑，计算真实的所属端口 ID */
                int cores_per_port = g_config.cpu_num / g_config.port_num;
                int port_id = c->ws->id / cores_per_port;
                    
                /* 多核安全的累加：字节数与完成流数量 */
                __sync_fetch_and_add(&g_port_total_bytes[port_id], c->target_bytes);
                uint32_t completed = __sync_add_and_fetch(&g_port_completed_flows[port_id], 1);
                /* [新增] 实时进度排错日志：让你清楚地看到跑到第几条了！ */
                /* [新增] 实时进度排错日志：让你清楚地看到跑到第几条了！ */
                LOGQ(c->ws->id, "[PORT %d] Long flow %lu finished! Progress: %u / %d", 
                     port_id, c->conn_id, completed, QUIC_LITE_TOTAL_LONG_FLOWS);
                
                /* [新增安全锁] 强制清零目标字节数，防止底层定时器重复触发导致重复计数 */
                c->target_bytes = 0;
                /* 核心判定：仅当所有长流全部跑完时，输出唯一一次总吞吐量 */
                if (completed == QUIC_LITE_TOTAL_LONG_FLOWS && !g_port_stats_printed[port_id]) {
                    g_port_stats_printed[port_id] = 1; /* 防止重复打印 */
                    
                    /* 【修改点】：在最终完成时才记录整体结束时间，绝对多核安全 */
                    g_port_end_tsc[port_id] = now_tsc; 
                    
                    double total_time_s = (g_port_end_tsc[port_id] - g_port_start_tsc[port_id]) / (double)rte_get_tsc_hz();
                    uint64_t total_bytes = g_port_total_bytes[port_id];
                    double goodput_gbps = (total_bytes * 8.0) / 1000000000.0 / total_time_s;
                    double goodput_MBps = (total_bytes / 1048576.0) / total_time_s;
                    
                    /* 2. [新增] 计算 MsgRate (Mpps: 百万次/秒) */
                    uint32_t msg_size = c->app_msg_size > 0 ? c->app_msg_size : 4096;
                    uint64_t total_messages = total_bytes / msg_size;
                    double msgrate_mpps = (total_messages / 1000000.0) / total_time_s;
                    
                    LOGQ(c->ws->id, "==================================================");
                    LOGQ(c->ws->id, "[PORT %d AGGREGATE] All 23 Long Flows Completed!", port_id);
                    LOGQ(c->ws->id, "[PORT %d AGGREGATE] Total Time: %.4f s, Total Data: %lu Bytes", port_id, total_time_s, total_bytes);
                    LOGQ(c->ws->id, "[PORT %d AGGREGATE] FINAL GOODPUT: %.2f MB/s (%.2f Gbps) | MsgRate: %.3f Mpps", port_id, goodput_MBps, goodput_gbps, msgrate_mpps);
                    LOGQ(c->ws->id, "==================================================");
                }
                quic_lite_send_close(c, 0, "Finished");
                should_close = 1;
                /* [核心修复] 跳过下方所有发包和重传逻辑，直接去循环尾部销毁该连接 */
                goto process_close;
            }

            if (c->flow_type == FLOW_TYPE_SHORT_BENCH) {
#if QUIC_BENCH_SCENARIO == 1
                /* [场景一] 模拟连续 RPC：复用连接 */
                if (c->bytes_acked >= c->target_bytes) {
                    c->target_bytes += (5 * 16); 
                }

                if (c->bytes_sent < c->target_bytes) {
                    int inflight = c->unacked_tail - c->unacked_head;
                    if (inflight == 0) { 
                        uint8_t dummy_buf[16] = {0}; 
                        if (quic_lite_send_data(c, dummy_buf, 16, 0) == 0) {
                            c->bytes_sent += 16;
                        }
                    }
                }
#elif QUIC_BENCH_SCENARIO == 2
                /* 仅保留核心发流机制，结算已统一提取到顶层 */
                if (c->state == QUIC_STATE_ESTABLISHED && c->bytes_sent < c->target_bytes) {
                    int inflight = c->unacked_tail - c->unacked_head;
                    if (inflight == 0) { 
                        uint8_t dummy_buf[QUIC_SCENE2_MSG_SIZE] = {0};  
                        if (quic_lite_send_data(c, dummy_buf, QUIC_SCENE2_MSG_SIZE, 0) == 0) {
                            c->bytes_sent += QUIC_SCENE2_MSG_SIZE;
                        }
                    }
                }
#endif
            } else if (c->flow_type == FLOW_TYPE_LONG_BENCH) {
                int burst = 32; /* 打散微突发 */
                uint8_t dummy_buf[1024] = {0}; 
                while (burst-- > 0) {
                    if (c->target_bytes > 0 && c->bytes_sent >= c->target_bytes) break;

                    int inflight = c->unacked_tail - c->unacked_head;
                    /* [关键修正] 不要用 128，也不要用无限大。1024 是 100G 纯软件协议栈比较好的平衡点 */
                    if (inflight >= QUIC_LITE_WINDOW_SIZE) {
                        //  LOGQ(c->ws->id, "DEBUG: Window Full! CID: %lu, Next: %lu, Base: %lu, Inflight: %d", 
                        //       c->conn_id, c->send_next, c->send_base, inflight);
                         break;
                    }
                    if (now_tsc < c->next_pacing_tsc) break;

                    if (quic_lite_send_data(c, dummy_buf, 1024, 0) == 0) {
                        c->bytes_sent += 1024;
                        
                        /* ========================================================== */
                        /* [方案三：流量平滑] 强制节流                                  */
                        /* 每发送 64KB 数据，强制引入 1us 的延迟，彻底打平流量脉冲       */
                        /* ========================================================== */
                        // if ((c->bytes_sent % (64 * 1024)) == 0) {
                        //     rte_delay_us(1); 
                        // }
                    } else {
                        break; 
                    }
                }
            }
        }

        /* ========================================================== */
        /* 2. 实时状态打印 */
        /* ========================================================== */
        if (now_tsc - c->last_print_tsc > rte_get_tsc_hz()) {
            if (c->flow_type == FLOW_TYPE_LONG_BENCH) {
                uint64_t bytes_this_sec = c->bytes_acked - c->last_bytes_acked;
                double current_goodput_gbps = (bytes_this_sec * 8.0) / 1000000000.0; 
                /* [修改] 严格基于论文 L_App (4096B) 计算真实的 MsgRate */
                double msg_rate_mpps = c->msg_completed_this_sec / 1000000.0;
                
                LOGQ(c->ws->id, "[Long Flow %lu] Goodput = %.2f Gbps, MsgRate = %.3f Mpps, Inflight = %d", 
                     c->conn_id, current_goodput_gbps, msg_rate_mpps, (c->unacked_tail - c->unacked_head));
                c->last_bytes_acked = c->bytes_acked;
                c->msg_completed_this_sec = 0; /* 清零供下一秒使用 */
            } 
            else if (c->flow_type == FLOW_TYPE_SHORT_BENCH) {
                if (c->short_msg_completed > 0) {
                    double avg_rtt_us = ((double)c->short_msg_rtt_sum / c->short_msg_completed) / (rte_get_tsc_hz() / 1000000.0);
                    LOGQ(c->ws->id, "[Short Flow %lu] ARTT = %.2f us (Samples: %u)", 
                         c->conn_id, avg_rtt_us, c->short_msg_completed);
                } else {
                    LOGQ(c->ws->id, "[Short Flow %lu] ARTT = N/A (Congestion Starvation)", c->conn_id);
                }
                c->short_msg_rtt_sum = 0;
                c->short_msg_completed = 0;
            }
            c->last_print_tsc = now_tsc;
        }

        if (c->ack_needed && now_tsc >= c->ack_delay_deadline) quic_lite_perform_ack_send(c);
#if ENABLE_QRDMA_FEATURES
        if (c->cnp_needed && (now_tsc - c->last_cnp_sent_tsc > TO_TSC_US(DCQCN_CNP_INTERVAL_US * 2))) {
            quic_lite_send_cnp(c); c->cnp_needed = 0;
        }
#endif

        /* ========================================================== */
        /* 3. 护航重传机制与全局免死金牌 */
        /* ========================================================== */
        if (!should_close) {
            int eln_burst = 16; 
            uint32_t curr = c->unacked_head;
            while (curr != c->unacked_tail && eln_burst > 0) {
                uint32_t idx = curr & c->unacked_mask;
                struct quic_lite_packet *p = &c->unacked[idx];

                if (p->need_retrans && p->m && !p->acked) {
                    rte_pktmbuf_refcnt_update(p->m, 1);
                    work_space_tx_send_udp(c->ws, p->m);
                    p->last_send_tsc = now_tsc;
                    p->retrans_count++;
                    p->need_retrans = 0; 
                    g_net_stats.quic_retrans++;
                    net_stats_udp_rt();
                    eln_burst--;
                }
                curr++;
            }

            /* --- 模拟 Q-RDMA 硬件队列的优先级保护 --- */
            uint64_t current_rto_cycles;
            int inflight_pkts = c->unacked_tail - c->unacked_head;
            
            if (c->flow_type == FLOW_TYPE_SHORT_BENCH) {
#if ENABLE_QRDMA_FEATURES
                current_rto_cycles = TO_TSC_US(10000); /* Q-RDMA 模式：极速穿透拥塞 */
#else
                current_rto_cycles = TO_TSC_US(QUIC_LITE_RTO_LOW_US); /* Baseline：传统慢速重传 */
#endif
            } else {
                current_rto_cycles = (inflight_pkts < QUIC_LITE_RTO_THRESHOLD) ? TO_TSC_US(QUIC_LITE_RTO_LOW_US) : TO_TSC_US(QUIC_LITE_RTO_HIGH_US);
            }
            /* ========================================================== */
            /* 2. 重传定时器扫描引擎 */
            /* ========================================================== */
            
            /* [核心修复 1]：移除死板的 64 限制，允许一次性扫描整个发送窗口，防止深层丢包被永远饿死 */
            int scan_limit = QUIC_LITE_MAX_UNACKED;
            curr = c->unacked_head;
            while (curr != c->unacked_tail && scan_limit > 0) {
                uint32_t idx = curr & c->unacked_mask;
                struct quic_lite_packet *p = &c->unacked[idx];
                
                if (p->acked || !p->m) { curr++; continue; }
                scan_limit--;
                /* [核心修复 2]：强制封顶最大 RTO 时间！ */
                /* 原始代码中随着重传次数翻倍，时间会放大到几十秒。这里强制最高只等 200ms，快速打破死锁 */
                /* [核心修复 2]：强制封顶最大 RTO 时间！ */
                /* 使用我们之前在 .h 文件里设置的基础 RTO (QUIC_LITE_RTO_LOW_US) */
                uint64_t base_rto_tsc = TO_TSC_US(QUIC_LITE_RTO_LOW_US);
                uint64_t current_rto_cycles = base_rto_tsc * (1 << p->retrans_count);
                
                if (current_rto_cycles > TO_TSC_MS(200)) {
                    current_rto_cycles = TO_TSC_MS(200); 
                }
                if ((now_tsc - p->last_send_tsc) > current_rto_cycles) {
                    // LOGQ(c->ws->id, "DEBUG: RTO Triggered! Pkt: %lu, Age: %lu, RTO: %lu", 
                    //     p->pkt_num, (now_tsc - p->last_send_tsc), current_rto_cycles);
                    if (c->state == QUIC_STATE_INIT_SENT) {
                        if ((now_tsc - p->last_send_tsc) < rte_get_tsc_hz() / 2) { curr++; continue; }
                    } 
                    /* 【修复核心】：全局无条件免死，彻底解决 Server 断开卡死问题 */
                    if (p->retrans_count >= QUIC_LITE_MAX_RETRANS) {
                        p->retrans_count = 1; 
                    }
                    
                    rte_pktmbuf_refcnt_update(p->m, 1);
                    work_space_tx_send_udp(c->ws, p->m);
                    p->last_send_tsc = now_tsc;
                    p->retrans_count++;
                    
                    if (!c->in_recovery) {
                        c->in_recovery = 1;
                        quic_dcqcn_handle_cnp(c); 
                    }
                    g_net_stats.quic_retrans++;
                    net_stats_udp_rt();
                }
                curr++;
            }
        }

process_close:
        if (should_close) {
            if (prev) prev->next = next;
            else g_quic_conn_list[ws->id] = next;
            quic_lite_close_conn(c);
        } else {
            prev = c;
        }
        c = next;
    }
}