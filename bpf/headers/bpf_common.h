#ifndef __WP_LOCAL_WAF_BPF_COMMON_H__
#define __WP_LOCAL_WAF_BPF_COMMON_H__

#include <linux/bpf.h>
#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>

#ifndef NULL
#define NULL ((void *)0)
#endif

/* Minimal self-contained BPF helper macros (no external libbpf-dev required). */
#ifndef SEC
#define SEC(name) __attribute__((section(name), used))
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#ifndef __uint
#define __uint(name, val) int (*name)[val]
#endif

#ifndef __type
#define __type(name, val) typeof(val) *name
#endif

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_ntohs(x) __builtin_bswap16(x)
#define bpf_htonl(x) __builtin_bswap32(x)
#define bpf_ntohl(x) __builtin_bswap32(x)
#else
#define bpf_htons(x) (x)
#define bpf_ntohs(x) (x)
#define bpf_htonl(x) (x)
#define bpf_ntohl(x) (x)
#endif

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;

#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif
#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif

#define MAX_PROTECTED_PORTS 8
#define MAX_COUNTRIES 256

#define GEO_MODE_BLOCKLIST 0
#define GEO_MODE_ALLOWLIST 1

#define GEO_ACTION_PASS 0
#define GEO_ACTION_DROP 1

/* Stats indices */
#define STAT_PASSED       0
#define STAT_DROP_GEO     1
#define STAT_DROP_BAN     2
#define STAT_DROP_RATE    3
#define STAT_DROP_ORIGIN  4
#define STAT_ALLOWLIST    5
#define STAT_MAX          6

/* Drop reason IDs for RingBuf telemetry */
#define REASON_GEO_BLOCK    1
#define REASON_IP_BAN       2
#define REASON_L4_RATELIMIT 3
#define REASON_ORIGIN_LOCK  4

struct vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct waf_config {
    __u8  enabled;
    __u8  geo_mode;         /* 0 = blocklist, 1 = allowlist */
    __u8  origin_lock_only; /* 1 = behind CDN: only allowlist IPs may hit web ports */
    __u8  rl_enabled;
    __u32 active_geo_slot;  /* 0 or 1: double-buffered atomic geo LPM trie selector */
    __u32 rl_pps;           /* tokens refilled per second */
    __u32 rl_burst;         /* max burst tokens */
    __u16 protected_ports[MAX_PROTECTED_PORTS]; /* network byte order! */
    __u32 num_ports;
    __u8  block_all_ports;  /* 0 = protected_ports only, 1 = all incoming traffic */
    __u8  exempt_ssh;       /* 1 = keep TCP port 22 exempt even when block_all_ports=1 */
    __u16 _pad2;
};

struct lpm_key_v4 {
    __u32 prefixlen;
    __u32 addr; /* network byte order */
};

struct lpm_key_v6 {
    __u32 prefixlen;
    __u8  addr[16];
};

struct ban_entry {
    __u64 expires_ns; /* monotonic bpf_ktime_get_ns(); 0 = permanent */
    __u32 reason_id;
    __u32 _pad;
};

struct ratelimit_state {
    __u64 last_ns;
    __u64 tokens; /* fixed-point scaled by 1024 */
};

struct stats_counter {
    __u64 packets;
    __u64 bytes;
};

struct drop_event {
    __u8  is_v6;
    __u8  reason;
    __u16 dst_port;   /* host byte order */
    __u16 country_id;
    __u16 _pad;
    __u8  src_ip[16]; /* IPv4 uses first 4 bytes */
};

#endif /* __WP_LOCAL_WAF_BPF_COMMON_H__ */
