//go:build ignore

#include "bpf_common.h"

char __license[] SEC("license") = "Dual MIT/GPL";

/* ---- BPF Maps ---- */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct waf_config);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v4);
    __type(value, __u8);
} allow_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v6);
    __type(value, __u8);
} allow_v6 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct ban_entry);
} ban_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u8[16]);
    __type(value, struct ban_entry);
} ban_v6 SEC(".maps");

/* Double-buffered Country IP LPM Tries for atomic zero-downtime feed swaps */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 131072);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v4);
    __type(value, __u16);
} geo_v4_0 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 131072);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v4);
    __type(value, __u16);
} geo_v4_1 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 131072);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v6);
    __type(value, __u16);
} geo_v6_0 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 131072);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v6);
    __type(value, __u16);
} geo_v6_1 SEC(".maps");

/* O(1) Country action table indexed by CountryID (0..255): 0 = PASS, 1 = DROP */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_COUNTRIES);
    __type(key, __u32);
    __type(value, __u8);
} geo_action_map SEC(".maps");

/* Per-IPv4 token bucket rate limiter */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct ratelimit_state);
} ratelimit_v4 SEC(".maps");

/* Lock-free per-CPU packet and byte counters */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, struct stats_counter);
} stats_map SEC(".maps");

/* Sampled RingBuf telemetry for dropped packets */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} drop_events SEC(".maps");

/* Preserve BTF type info for bpf2go code generation */
const struct drop_event *unused_drop_event __attribute__((unused));

/* ---- Inline Helpers ---- */

static __always_inline void record_stat(__u32 idx, __u64 pkt_len) {
    struct stats_counter *c = bpf_map_lookup_elem(&stats_map, &idx);
    if (c) {
        c->packets += 1;
        c->bytes += pkt_len;
    }
}

static __always_inline void emit_drop_v4(__u32 src_ip, __u16 dst_port_host, __u16 country_id, __u8 reason) {
    struct drop_event *ev = bpf_ringbuf_reserve(&drop_events, sizeof(*ev), 0);
    if (!ev) {
        return;
    }
    ev->is_v6 = 0;
    ev->reason = reason;
    ev->dst_port = dst_port_host;
    ev->country_id = country_id;
    ev->_pad = 0;
    __builtin_memcpy(ev->src_ip, &src_ip, 4);
    __builtin_memset(ev->src_ip + 4, 0, 12);
    bpf_ringbuf_submit(ev, 0);
}

static __always_inline void emit_drop_v6(const __u8 src_ip[16], __u16 dst_port_host, __u16 country_id, __u8 reason) {
    struct drop_event *ev = bpf_ringbuf_reserve(&drop_events, sizeof(*ev), 0);
    if (!ev) {
        return;
    }
    ev->is_v6 = 1;
    ev->reason = reason;
    ev->dst_port = dst_port_host;
    ev->country_id = country_id;
    ev->_pad = 0;
    __builtin_memcpy(ev->src_ip, src_ip, 16);
    bpf_ringbuf_submit(ev, 0);
}

static __always_inline int is_protected_port(const struct waf_config *cfg, __be16 dst_port) {
    __u32 n = cfg->num_ports;
    if (n > MAX_PROTECTED_PORTS) {
        n = MAX_PROTECTED_PORTS;
    }
#pragma unroll
    for (int i = 0; i < MAX_PROTECTED_PORTS; i++) {
        if ((__u32)i < n && cfg->protected_ports[i] == dst_port) {
            return 1;
        }
    }
    return 0;
}

static __always_inline int check_ratelimit_v4(const struct waf_config *cfg, __u32 src_ip) {
    if (!cfg->rl_enabled || cfg->rl_pps == 0) {
        return 0; /* allowed */
    }
    __u64 now = bpf_ktime_get_ns();
    __u64 burst_scaled = ((__u64)cfg->rl_burst) << 10;
    if (burst_scaled == 0) {
        burst_scaled = ((__u64)cfg->rl_pps) << 10;
    }

    struct ratelimit_state *st = bpf_map_lookup_elem(&ratelimit_v4, &src_ip);
    if (!st) {
        struct ratelimit_state init_st = {
            .last_ns = now,
            .tokens = burst_scaled > 1024 ? burst_scaled - 1024 : 0,
        };
        bpf_map_update_elem(&ratelimit_v4, &src_ip, &init_st, BPF_ANY);
        return 0;
    }

    __u64 elapsed_ns = now > st->last_ns ? (now - st->last_ns) : 0;
    /* Cap elapsed to 4 seconds to avoid u64 overflow */
    if (elapsed_ns > 4000000000ULL) {
        elapsed_ns = 4000000000ULL;
    }
    __u64 added = (elapsed_ns * ((__u64)cfg->rl_pps << 10)) / 1000000000ULL;
    __u64 tokens = st->tokens + added;
    if (tokens > burst_scaled) {
        tokens = burst_scaled;
    }
    st->last_ns = now;
    if (tokens < 1024) {
        st->tokens = tokens;
        return 1; /* drop: rate limit exceeded */
    }
    st->tokens = tokens - 1024;
    return 0;
}

/* Returns 1 to DROP packet, 0 to PASS packet. */
static __always_inline int evaluate_packet(void *data, void *data_end) {
    __u32 zero = 0;
    struct waf_config *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!cfg || !cfg->enabled) {
        return 0;
    }

    __u64 pkt_len = (__u64)((__u8 *)data_end - (__u8 *)data);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return 0;
    }

    __be16 proto = eth->h_proto;
    void *cursor = (void *)(eth + 1);

    /* Unwrap up to 2 802.1Q / 802.1ad VLAN tags */
#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
            struct vlan_hdr *vh = cursor;
            if ((void *)(vh + 1) > data_end) {
                return 0;
            }
            proto = vh->h_vlan_encapsulated_proto;
            cursor = (void *)(vh + 1);
        }
    }

    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = cursor;
        if ((void *)(ip + 1) > data_end) {
            return 0;
        }
        if (ip->ihl < 5) {
            return 0;
        }
        void *l4 = (void *)ip + ((__u32)ip->ihl * 4);
        __be16 dst_port = 0;

        if (ip->protocol == IPPROTO_TCP) {
            struct tcphdr *tcp = l4;
            if ((void *)(tcp + 1) > data_end) {
                return 0;
            }
            dst_port = tcp->dest;
            if (cfg->block_all_ports) {
                if (cfg->exempt_ssh && dst_port == bpf_htons(22)) {
                    return 0;
                }
                /* Never drop return traffic to Linux ephemeral ports for host's own outbound connections */
                if (bpf_ntohs(dst_port) >= 32768 && !(tcp->syn && !tcp->ack)) {
                    return 0;
                }
            } else if (!is_protected_port(cfg, dst_port)) {
                return 0;
            }
        } else if (ip->protocol == IPPROTO_UDP) {
            struct udphdr *udp = l4;
            if ((void *)(udp + 1) > data_end) {
                return 0;
            }
            dst_port = udp->dest;
            if (cfg->block_all_ports) {
                /* Never drop DNS/NTP replies to host ephemeral ports */
                if (bpf_ntohs(dst_port) >= 32768 && (udp->source == bpf_htons(53) || udp->source == bpf_htons(123))) {
                    return 0;
                }
            } else if (!is_protected_port(cfg, dst_port)) {
                return 0;
            }
        } else {
            /* In block_all_ports mode, also filter ICMP & other IPv4 protocols from blocked countries/banned IPs */
            if (!cfg->block_all_ports) {
                return 0;
            }
        }

        __u32 src_ip = ip->saddr;
        __u16 dst_port_host = bpf_ntohs(dst_port);

        /* 1. Allowlist check (highest priority) */
        struct lpm_key_v4 akey = { .prefixlen = 32, .addr = src_ip };
        __u8 *allowed = bpf_map_lookup_elem(&allow_v4, &akey);
        if (cfg->origin_lock_only) {
            if (!allowed) {
                record_stat(STAT_DROP_ORIGIN, pkt_len);
                emit_drop_v4(src_ip, dst_port_host, 0, REASON_ORIGIN_LOCK);
                return 1;
            }
            record_stat(STAT_ALLOWLIST, pkt_len);
            return 0;
        }
        if (allowed) {
            record_stat(STAT_ALLOWLIST, pkt_len);
            return 0;
        }

        /* 2. Dynamic L7 Auto-Ban / Threat Feed Banlist check */
        struct ban_entry *ban = bpf_map_lookup_elem(&ban_v4, &src_ip);
        if (ban) {
            if (ban->expires_ns == 0 || ban->expires_ns > bpf_ktime_get_ns()) {
                record_stat(STAT_DROP_BAN, pkt_len);
                emit_drop_v4(src_ip, dst_port_host, 0, REASON_IP_BAN);
                return 1;
            }
        }

        /* 3. Double-buffered Country IP LPM Trie lookup */
        __u16 *cc_ptr = NULL;
        if (cfg->active_geo_slot == 0) {
            cc_ptr = bpf_map_lookup_elem(&geo_v4_0, &akey);
        } else {
            cc_ptr = bpf_map_lookup_elem(&geo_v4_1, &akey);
        }

        if (cfg->geo_mode == GEO_MODE_ALLOWLIST) {
            __u16 cc = cc_ptr ? *cc_ptr : 0;
            __u32 cc_idx = (__u32)cc & 0xFF;
            __u8 *act = bpf_map_lookup_elem(&geo_action_map, &cc_idx);
            if (!cc_ptr || !act || *act != GEO_ACTION_PASS) {
                record_stat(STAT_DROP_GEO, pkt_len);
                emit_drop_v4(src_ip, dst_port_host, cc, REASON_GEO_BLOCK);
                return 1;
            }
        } else if (cc_ptr) {
            __u16 cc = *cc_ptr;
            __u32 cc_idx = (__u32)cc & 0xFF;
            __u8 *act = bpf_map_lookup_elem(&geo_action_map, &cc_idx);
            if (act && *act == GEO_ACTION_DROP) {
                record_stat(STAT_DROP_GEO, pkt_len);
                emit_drop_v4(src_ip, dst_port_host, cc, REASON_GEO_BLOCK);
                return 1;
            }
        }

        /* 4. L3/L4 Per-IP Packet/SYN Flood Rate Limiter */
        if (check_ratelimit_v4(cfg, src_ip)) {
            record_stat(STAT_DROP_RATE, pkt_len);
            emit_drop_v4(src_ip, dst_port_host, 0, REASON_L4_RATELIMIT);
            return 1;
        }

        record_stat(STAT_PASSED, pkt_len);
        return 0;
    }

    if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = cursor;
        if ((void *)(ip6 + 1) > data_end) {
            return 0;
        }
        void *l4 = (void *)(ip6 + 1);
        __be16 dst_port = 0;

        if (ip6->nexthdr == IPPROTO_TCP) {
            struct tcphdr *tcp = l4;
            if ((void *)(tcp + 1) > data_end) {
                return 0;
            }
            dst_port = tcp->dest;
            if (cfg->block_all_ports) {
                if (cfg->exempt_ssh && dst_port == bpf_htons(22)) {
                    return 0;
                }
                if (bpf_ntohs(dst_port) >= 32768 && !(tcp->syn && !tcp->ack)) {
                    return 0;
                }
            } else if (!is_protected_port(cfg, dst_port)) {
                return 0;
            }
        } else if (ip6->nexthdr == IPPROTO_UDP) {
            struct udphdr *udp = l4;
            if ((void *)(udp + 1) > data_end) {
                return 0;
            }
            dst_port = udp->dest;
            if (cfg->block_all_ports) {
                if (bpf_ntohs(dst_port) >= 32768 && (udp->source == bpf_htons(53) || udp->source == bpf_htons(123))) {
                    return 0;
                }
            } else if (!is_protected_port(cfg, dst_port)) {
                return 0;
            }
        } else {
            /* Always pass ICMPv6 (Neighbor Discovery / Router Advertisements) */
            return 0;
        }

        __u16 dst_port_host = bpf_ntohs(dst_port);
        struct lpm_key_v6 akey6 = { .prefixlen = 128 };
        __builtin_memcpy(akey6.addr, &ip6->saddr, 16);

        __u8 *allowed = bpf_map_lookup_elem(&allow_v6, &akey6);
        if (cfg->origin_lock_only) {
            if (!allowed) {
                record_stat(STAT_DROP_ORIGIN, pkt_len);
                emit_drop_v6(akey6.addr, dst_port_host, 0, REASON_ORIGIN_LOCK);
                return 1;
            }
            record_stat(STAT_ALLOWLIST, pkt_len);
            return 0;
        }
        if (allowed) {
            record_stat(STAT_ALLOWLIST, pkt_len);
            return 0;
        }

        struct ban_entry *ban = bpf_map_lookup_elem(&ban_v6, akey6.addr);
        if (ban) {
            if (ban->expires_ns == 0 || ban->expires_ns > bpf_ktime_get_ns()) {
                record_stat(STAT_DROP_BAN, pkt_len);
                emit_drop_v6(akey6.addr, dst_port_host, 0, REASON_IP_BAN);
                return 1;
            }
        }

        __u16 *cc_ptr = NULL;
        if (cfg->active_geo_slot == 0) {
            cc_ptr = bpf_map_lookup_elem(&geo_v6_0, &akey6);
        } else {
            cc_ptr = bpf_map_lookup_elem(&geo_v6_1, &akey6);
        }

        if (cfg->geo_mode == GEO_MODE_ALLOWLIST) {
            __u16 cc = cc_ptr ? *cc_ptr : 0;
            __u32 cc_idx = (__u32)cc & 0xFF;
            __u8 *act = bpf_map_lookup_elem(&geo_action_map, &cc_idx);
            if (!cc_ptr || !act || *act != GEO_ACTION_PASS) {
                record_stat(STAT_DROP_GEO, pkt_len);
                emit_drop_v6(akey6.addr, dst_port_host, cc, REASON_GEO_BLOCK);
                return 1;
            }
        } else if (cc_ptr) {
            __u16 cc = *cc_ptr;
            __u32 cc_idx = (__u32)cc & 0xFF;
            __u8 *act = bpf_map_lookup_elem(&geo_action_map, &cc_idx);
            if (act && *act == GEO_ACTION_DROP) {
                record_stat(STAT_DROP_GEO, pkt_len);
                emit_drop_v6(akey6.addr, dst_port_host, cc, REASON_GEO_BLOCK);
                return 1;
            }
        }

        record_stat(STAT_PASSED, pkt_len);
        return 0;
    }

    return 0;
}

/* ---- XDP Hook (Tier 1 Native / Tier 2 Generic) ---- */
SEC("xdp")
int xdp_wp_waf(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (evaluate_packet(data, data_end)) {
        return XDP_DROP;
    }
    return XDP_PASS;
}

/* ---- TC Ingress Hook (Tier 2 Fallback on Interfaces without XDP) ---- */
SEC("tc")
int tc_wp_waf(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (evaluate_packet(data, data_end)) {
        return TC_ACT_SHOT;
    }
    return TC_ACT_OK;
}
