/* quic_lite.h - optimized for 100Gbps with DCQCN */
#ifndef QUIC_LITE_H
#define QUIC_LITE_H

#include <stdint.h>
#include <rte_mbuf.h>
#include "config.h"

/* ========================================================= */
/* [实验开关] 1 开启Q-RDMA特性，0 退化为传统 Baseline */
/* ========================================================= */
#define ENABLE_QRDMA_FEATURES 1
/* ========================================================= */
/* [实验场景切换] 
 * 1: 混合应用场景 (23长流 + 13短流)
 * 2: 海量短流场景 (100并发短流，测握手)
 * 3: 丢包网络场景 (纯长流，需配合Linux TC设置丢包率) 
 * ========================================================= */
#define QUIC_BENCH_SCENARIO 3
/* [新增] 统一定义长流的并发数量，彻底替换硬编码的 23 */
#define QUIC_LITE_TOTAL_LONG_FLOWS 23

/* [新增] 场景二（海量短流场景）的表格对应测试参数 */
#define QUIC_SCENE2_MSG_SIZE 16          /* 对应表格中的 size (B): 16, 32, 64, 128, 512, 1024, 2048 */
#define QUIC_SCENE2_TOTAL_ROUNDS 130  /* 对应表格中的 轮数: 130 或 130000 */
#define QUIC_SCENE2_CONCURRENCY 100      /* [新增] 严格控制并发流数量 (对应论文 Ten 10-QP S_Apps) */

/* [新增] 跨文件共享统计变量（供 udp.c 控制发流数量使用） */
extern uint32_t g_port_completed_flows[8];
extern uint32_t g_port_initiated_flows[8];
extern uint32_t g_port_active_flows[8];  /* [新增] 记录当前存活的活跃并发流数量 */

extern uint32_t g_port_fast_hs_count[8];
extern uint32_t g_port_normal_hs_count[8];

/* QUIC-LITE 标志位定义 */
#define QUIC_LITE_FLAG_DATA       0x01
#define QUIC_LITE_FLAG_ACK        0x02
#define QUIC_LITE_FLAG_INITIAL    0x04
#define QUIC_LITE_FLAG_HANDSHAKE  0x08
#define QUIC_LITE_FLAG_SACK       0x10
#define QUIC_LITE_FLAG_FIN        0x20
#define QUIC_LITE_FLAG_CLOSE      0x40
#define QUIC_LITE_FLAG_ELN        0x80  
#define QUIC_LITE_FLAG_CNP        0x100 

#define QUIC_IS_CNP(flags)       ((flags) & QUIC_LITE_FLAG_CNP)
#define QUIC_IS_DATA(flags)      ((flags) & QUIC_LITE_FLAG_DATA)
#define QUIC_IS_ACK(flags)       ((flags) & QUIC_LITE_FLAG_ACK)
#define QUIC_IS_INITIAL(flags)   ((flags) & QUIC_LITE_FLAG_INITIAL)
#define QUIC_IS_HANDSHAKE(flags) ((flags) & QUIC_LITE_FLAG_HANDSHAKE)
#define QUIC_HAS_SACK(flags)     ((flags) & QUIC_LITE_FLAG_SACK)
#define QUIC_IS_CLOSE(flags)     ((flags) & QUIC_LITE_FLAG_CLOSE)

/* 连接状态 */
#define QUIC_STATE_CLOSED       0
#define QUIC_STATE_INIT_SENT    1
#define QUIC_STATE_HANDSHAKE    2
#define QUIC_STATE_ESTABLISHED  3
#define QUIC_STATE_CLOSING      4

/* [DCQCN] 核心参数定义 */
#define DCQCN_TIMER_PERIOD_US    55       
#define DCQCN_CNP_INTERVAL_US    50       
#define DCQCN_BYTE_COUNTER_LIMIT (10 * 1024 * 1024) 
#define DCQCN_RAI_MBPS           40       
#define DCQCN_F_STEPS            5        
#define DCQCN_MIN_RATE_MBPS      100
#define DCQCN_LINE_RATE_MBPS     200000   
#define DCQCN_G_SHIFT            8        

/* IRN Dual Timeout Parameters  */
#define QUIC_LITE_RTO_LOW_US    50000   
#define QUIC_LITE_RTO_HIGH_US   100000   
#define QUIC_LITE_RTO_THRESHOLD 3     
#define QUIC_LITE_REORDER_THRESHOLD 300

/* 性能调优参数 */
#define QUIC_LITE_SACK_MAX 8
#define QUIC_LITE_MAX_UNACKED (256) 
#define QUIC_LITE_WINDOW_SIZE (256)
#define QUIC_LITE_RECV_WINDOW_SIZE (256)

#define QUIC_LITE_DEFAULT_RTO_MS 10000
#define QUIC_LITE_MAX_RETRANS 10
#define QUIC_LITE_MAX_TOKEN_LEN 128
#define QUIC_LITE_PROTOCOL_VERSION 0x00000001

/* ACK 策略 */
#define QUIC_LITE_ACK_FREQUENCY 32 
#define QUIC_LITE_ACK_DELAY_MS 2

/* [新增] 流类型枚举，用于复现论文中的混合应用场景 */
enum quic_flow_type {
    FLOW_TYPE_LONG_BENCH   = 1, /* 论文实验：长流 (L_Apps，测带宽) */
    FLOW_TYPE_SHORT_BENCH  = 2  /* 论文实验：短流 (S_Apps，测延迟) */
};

#pragma pack(push,1)
struct quic_lite_hdr {
    uint64_t conn_id;
    uint64_t pkt_num;
    uint16_t flags; 
    uint8_t  stream_id;
    uint8_t  reserved; 
    uint16_t payload_len;
    uint16_t len;
    union {
        struct {
            uint32_t version;
            uint8_t  token_len;
            uint8_t  token[QUIC_LITE_MAX_TOKEN_LEN];
        } initial;
        
        struct {
            uint32_t parameters;
            uint32_t max_data;
            uint16_t max_streams;
        } handshake;
        
        struct {
            uint64_t ack_largest;
            uint64_t ack_delay;
            uint8_t  sack_count;
            uint64_t sack_blocks[QUIC_LITE_SACK_MAX][2];
        } ack;
        
        struct {
            uint32_t error_code;
            uint16_t reason_len;
            char     reason[256];
        } close;
    } u;
};
#pragma pack(pop)

struct quic_lite_packet {
    uint64_t pkt_num;
    struct rte_mbuf *m; 
    uint64_t last_send_tsc;
    uint32_t retrans_count;
    uint16_t len;
    uint8_t acked;
    uint8_t in_flight;
    uint8_t need_retrans;
    uint8_t sack_reported;
};

struct quic_lite_conn {
    uint64_t conn_id;
    uint32_t peer_ip;
    uint16_t peer_port;
    uint32_t local_ip;
    uint16_t local_port;
    /* [新增] 保存底层的 dperf socket 槽位 */
    void *dperf_sk;
    int state;
    uint32_t version;
    uint8_t token[QUIC_LITE_MAX_TOKEN_LEN];
    uint8_t token_len;
    
    /* 发送方状态 */
    uint64_t next_pkt_num;
    uint64_t send_base;
    uint64_t send_next;
    uint64_t peer_rcv_window;
    
    /* 接收方状态 */
    uint64_t rcv_base;
    uint8_t recv_bitmap[QUIC_LITE_RECV_WINDOW_SIZE / 8];
    uint64_t bitmap_base;
    
    /* 计时器与超时 */
    uint64_t rto_cycles;
    uint64_t last_activity_tsc;
    uint64_t last_send_tsc;

    /* [新增这行] 用于记录握手开始时间，供场景二计算 AHT */
    uint64_t handshake_start_tsc;

    /* 数据包管理 (Ring Buffer) */
    struct quic_lite_packet *unacked;
    uint32_t unacked_capacity; 
    uint32_t unacked_mask;     
    uint32_t unacked_head;     
    uint32_t unacked_tail;     

    /* --- 核心拥塞控制状态 (DCQCN) --- */
    uint64_t cur_rate_bps;      
    uint64_t target_rate_bps;   
    uint32_t alpha;             
    uint64_t byte_counter;      
    uint64_t last_increase_tsc; 
    int      recovery_steps;    
    uint64_t pacing_rate_tsc;   
    uint64_t next_pacing_tsc;   
    uint64_t last_cnp_sent_tsc; 
    uint8_t  in_recovery;       
    uint64_t recovery_seq;      

    /* SACK & ACK 状态 */
    uint64_t sack_pending[QUIC_LITE_SACK_MAX][2];
    int sack_pending_count;
    uint8_t ack_needed;
    uint16_t ack_packet_cnt;
    uint64_t ack_delay_deadline;
    uint8_t cnp_needed;

    uint8_t  is_fast_handshake;  /* 标识是否为0-RTT快速握手 */
    
    /* ========================================================= */
    /* [复现实验统计字段] 替代原 AI 字段，记录吞吐量和延迟 */
    /* ========================================================= */
    uint8_t  flow_type;          
    uint64_t target_bytes;       /* 目标发送字节数 */
    uint64_t bytes_sent;         /* 已经发出的字节数 */
    uint64_t bytes_acked;        /* 已经收到确认的字节数 (算 Goodput) */

    /* ---> [新增：严格按照论文指定的应用层消息大小进行统计] <--- */
    uint32_t app_msg_size;             /* 论文规定的该流单条消息大小 (Bytes) */
    uint32_t msg_completed_this_sec;   /* 本秒内完成的完整消息数量 */
    
    /* ---> [新增这两行] <--- */
    uint64_t last_bytes_acked;   /* 上一秒的确认字节数 */
    uint64_t last_print_tsc;     /* 专属打印定时器 */
    
    /* 短流 ARTT 统计 */
    uint64_t short_msg_rtt_sum;
    uint32_t short_msg_completed;

    uint32_t max_data;
    uint16_t max_streams;
    
    struct quic_lite_conn *next;
    struct work_space *ws;
};

#ifdef __cplusplus
extern "C" {
#endif

int quic_lite_init(struct work_space *ws);
int quic_lite_input(struct work_space *ws, struct rte_mbuf *m);
void quic_lite_timer(struct work_space *ws, uint64_t now_tsc);
struct quic_lite_conn *quic_lite_get_conn(struct work_space *ws, uint64_t conn_id, uint32_t peer_ip, uint16_t peer_port, int create);
void quic_lite_close_conn(struct quic_lite_conn *c);
int quic_lite_send_data(struct quic_lite_conn *c, const uint8_t *data, uint16_t len, uint8_t stream_id);
int quic_lite_send_initial(struct quic_lite_conn *c, uint32_t version, const uint8_t *token, uint8_t token_len, const uint8_t *data, uint16_t data_len);
int quic_lite_send_handshake(struct quic_lite_conn *c, uint32_t parameters, uint32_t max_data, uint16_t max_streams);
int quic_lite_send_close(struct quic_lite_conn *c, uint32_t error_code, const char *reason);
uint32_t quic_lite_get_next_hop(uint32_t my_ip);
void quic_log_init(struct work_space *ws);
int setup_quic_flow_steering(uint16_t port_id, uint16_t rx_queue_id, uint16_t dst_port);
#ifdef __cplusplus
}
#endif

#endif /* QUIC_LITE_H */