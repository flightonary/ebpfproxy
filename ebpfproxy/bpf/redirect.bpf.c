// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * cgroup/connect{4,6}: redirect selected TCP connects to the local relay and
 * record the original destination keyed by socket cookie.
 *
 * cgroup/sock_ops: on active established, if the peer is the relay, promote
 * cookie->orig into a tuple map keyed by (local_ip, local_port) so userspace
 * accept() can recover the original destination via getpeername().
 */

#include "bpf_helpers_mini.h"

#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6

#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_LPM_TRIE 11

#define BPF_ANY 0
#define BPF_NOEXIST 1
#define BPF_F_NO_PREALLOC 1

#define BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB 4
#define BPF_SOCK_OPS_STATE_CB 13
#define BPF_TCP_CLOSE 6

/* cgroup/connect* programs return 1 to allow the syscall (see kernel selftests). */
#define ALLOW 1

/* --- Kernel context layouts (uapi/linux/bpf.h), pointers as __u64 --- */
struct bpf_sock_addr {
	__u32 user_family;
	__u32 user_ip4;
	__u32 user_ip6[4];
	__u32 user_port;
	__u32 family;
	__u32 type;
	__u32 protocol;
	__u32 msg_src_ip4;
	__u32 msg_src_ip6[4];
	__u64 sk;
};

struct bpf_sock_ops {
	__u32 op;
	union {
		__u32 args[4];
		__u32 reply;
		__u32 replylong[4];
	};
	__u32 family;
	__u32 remote_ip4;
	__u32 local_ip4;
	__u32 remote_ip6[4];
	__u32 local_ip6[4];
	__u32 remote_port;
	__u32 local_port;
	__u32 is_fullsock;
	__u32 snd_cwnd;
	__u32 srtt_us;
	__u32 bpf_sock_ops_cb_flags;
	__u32 state;
	__u32 rtt_min;
	__u32 snd_ssthresh;
	__u32 rcv_nxt;
	__u32 snd_nxt;
	__u32 snd_una;
	__u32 mss_cache;
	__u32 ecn_flags;
	__u32 rate_delivered;
	__u32 rate_interval_us;
	__u32 packets_out;
	__u32 retrans_out;
	__u32 total_retrans;
	__u32 segs_in;
	__u32 data_segs_in;
	__u32 segs_out;
	__u32 data_segs_out;
	__u32 lost_out;
	__u32 sacked_out;
	__u32 sk_txhash;
	__u64 bytes_received;
	__u64 bytes_acked;
	__u64 sk;
	__u64 skb_data;
	__u64 skb_data_end;
	__u32 skb_len;
	__u32 skb_tcp_flags;
	__u64 skb_hwtstamp;
};

struct proxy_cfg {
	__u32 proxy_tgid;
	__u32 relay_ip4;
	__u32 relay_port_u32;
	__u32 relay_ip6[4];
	__u32 n_targets;
	__u32 relay_is_ipv6;
	__u32 _pad;
	__u32 target_ports[16];
};

struct orig_dst {
	__u32 af;
	__be32 daddr4;
	__be32 daddr6[4];
	__be16 dport;
	__u16 _pad;
};

struct tuple4 {
	__be32 cip;
	__be16 cport;
	__u16 _pad;
};

struct tuple6 {
	__be32 cip6[4];
	__be16 cport;
	__u16 _pad;
};

struct lpm4 {
	__u32 prefixlen;
	__u8 addr[4];
};

struct lpm6 {
	__u32 prefixlen;
	__u8 addr[16];
};

struct ep4_key {
	__be32 addr;
	__be16 port;
	__u16 _pad;
};

struct ep6_key {
	__be32 addr[4];
	__be16 port;
	__u16 _pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct proxy_cfg);
} cfg_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct orig_dst);
} cookie_orig SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct tuple4);
	__type(value, struct orig_dst);
} tuple4_orig SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct tuple6);
	__type(value, struct orig_dst);
} tuple6_orig SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 256);
	__type(key, struct lpm4);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} exclude4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 256);
	__type(key, struct lpm6);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} exclude6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, struct ep4_key);
	__type(value, __u8);
} explicit4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, struct ep6_key);
	__type(value, __u8);
} explicit6 SEC(".maps");

char LICENSE[] SEC("license") = "Dual BSD/GPL";

static __always_inline struct proxy_cfg *cfg_get(void)
{
	__u32 k = 0;
	return bpf_map_lookup_elem(&cfg_map, &k);
}

static __always_inline int port_matches(__u32 user_port, struct proxy_cfg *c)
{
	__u32 i;

#pragma unroll
	for (i = 0; i < 16; i++) {
		if (i >= c->n_targets)
			break;
		if (user_port == c->target_ports[i])
			return 1;
	}
	return 0;
}

static __always_inline int excluded4(__be32 daddr)
{
	struct lpm4 k = { .prefixlen = 32 };

	__builtin_memcpy(k.addr, &daddr, sizeof(k.addr));
	return bpf_map_lookup_elem(&exclude4, &k) != NULL;
}

static __always_inline int excluded6(__be32 daddr6[4])
{
	struct lpm6 k = { .prefixlen = 128 };

	__builtin_memcpy(k.addr, daddr6, sizeof(k.addr));
	return bpf_map_lookup_elem(&exclude6, &k) != NULL;
}

static __always_inline int explicit4_hit(__be32 a, __be16 p)
{
	struct ep4_key k = {};
	struct ep4_key wild = {};

	k.addr = a;
	k.port = p;
	if (bpf_map_lookup_elem(&explicit4, &k))
		return 1;
	wild.addr = a;
	wild.port = 0;
	if (bpf_map_lookup_elem(&explicit4, &wild))
		return 1;
	return 0;
}

static __always_inline int explicit6_hit(const __u32 addr6[4], __be16 p)
{
	struct ep6_key k = {};
	struct ep6_key wild = {};

	__builtin_memcpy(k.addr, addr6, sizeof(k.addr));
	k.port = p;
	if (bpf_map_lookup_elem(&explicit6, &k))
		return 1;
	__builtin_memcpy(wild.addr, addr6, sizeof(wild.addr));
	wild.port = 0;
	if (bpf_map_lookup_elem(&explicit6, &wild))
		return 1;
	return 0;
}

static __always_inline int relay_remote4(struct bpf_sock_ops *sk, struct proxy_cfg *c)
{
	if (sk->remote_ip4 != c->relay_ip4)
		return 0;
	/* Match relay port across common kernel encodings of bpf_sock_ops.remote_port. */
	if (sk->remote_port == c->relay_port_u32)
		return 1;
	if ((__u16)sk->remote_port == (__u16)c->relay_port_u32)
		return 1;
	if ((__u16)(sk->remote_port >> 16) == (__u16)c->relay_port_u32)
		return 1;
	if ((__u16)(sk->remote_port >> 16) == (__u16)(c->relay_port_u32 >> 16))
		return 1;
	return 0;
}

static __always_inline int relay_remote6(struct bpf_sock_ops *sk, struct proxy_cfg *c)
{
	if (sk->remote_ip6[0] != c->relay_ip6[0] || sk->remote_ip6[1] != c->relay_ip6[1] ||
	    sk->remote_ip6[2] != c->relay_ip6[2] || sk->remote_ip6[3] != c->relay_ip6[3])
		return 0;
	if (sk->remote_port == c->relay_port_u32)
		return 1;
	if ((__u16)sk->remote_port == (__u16)c->relay_port_u32)
		return 1;
	if ((__u16)(sk->remote_port >> 16) == (__u16)c->relay_port_u32)
		return 1;
	if ((__u16)(sk->remote_port >> 16) == (__u16)(c->relay_port_u32 >> 16))
		return 1;
	return 0;
}

SEC("cgroup/connect4")
int ebpfproxy_connect4(struct bpf_sock_addr *ctx)
{
	struct proxy_cfg *cfg = cfg_get();
	__u32 pid;
	__u64 cookie;
	struct orig_dst orig = {};

	if (!cfg || ctx->protocol != IPPROTO_TCP)
		return ALLOW;

	pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	if (pid == cfg->proxy_tgid)
		return ALLOW;

	if (!port_matches(ctx->user_port, cfg))
		return ALLOW;

	if (excluded4(ctx->user_ip4))
		return ALLOW;

	if (explicit4_hit(ctx->user_ip4, (__be16)ctx->user_port))
		return ALLOW;

	cookie = bpf_get_socket_cookie(ctx);
	orig.af = AF_INET;
	orig.daddr4 = ctx->user_ip4;
	orig.dport = (__be16)ctx->user_port;

	if (bpf_map_update_elem(&cookie_orig, &cookie, &orig, BPF_NOEXIST))
		return ALLOW;

	ctx->user_ip4 = cfg->relay_ip4;
	ctx->user_port = cfg->relay_port_u32;
	return ALLOW;
}

SEC("cgroup/connect6")
int ebpfproxy_connect6(struct bpf_sock_addr *ctx)
{
	struct proxy_cfg *cfg = cfg_get();
	__u32 pid;
	__u64 cookie;
	struct orig_dst orig = {};

	if (!cfg || ctx->protocol != IPPROTO_TCP)
		return ALLOW;

	pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	if (pid == cfg->proxy_tgid)
		return ALLOW;

	if (!port_matches(ctx->user_port, cfg))
		return ALLOW;

	if (excluded6(ctx->user_ip6))
		return ALLOW;

	if (explicit6_hit(ctx->user_ip6, (__be16)ctx->user_port))
		return ALLOW;

	cookie = bpf_get_socket_cookie(ctx);
	orig.af = AF_INET6;
	__builtin_memcpy(orig.daddr6, ctx->user_ip6, sizeof(orig.daddr6));
	orig.dport = (__be16)ctx->user_port;

	if (bpf_map_update_elem(&cookie_orig, &cookie, &orig, BPF_NOEXIST))
		return ALLOW;

	__builtin_memcpy(ctx->user_ip6, cfg->relay_ip6, sizeof(ctx->user_ip6));
	ctx->user_port = cfg->relay_port_u32;
	return ALLOW;
}

SEC("cgroup/sock_ops")
int ebpfproxy_sockops(struct bpf_sock_ops *skops)
{
	struct proxy_cfg *cfg = cfg_get();
	__u64 cookie;
	struct orig_dst *orig;
	struct orig_dst copy;
	struct tuple4 k4;
	struct tuple6 k6;

	if (!cfg)
		return 0;

	if (skops->op == BPF_SOCK_OPS_STATE_CB) {
		if (skops->args[1] != BPF_TCP_CLOSE)
			return 0;
		if (skops->family == AF_INET) {
			k4.cip = skops->local_ip4;
			k4.cport = __bpf_htons((__u16)skops->local_port);
			bpf_map_delete_elem(&tuple4_orig, &k4);
		} else if (skops->family == AF_INET6) {
			__builtin_memcpy(k6.cip6, skops->local_ip6, sizeof(k6.cip6));
			k6.cport = __bpf_htons((__u16)skops->local_port);
			bpf_map_delete_elem(&tuple6_orig, &k6);
		}
		return 0;
	}

	if (skops->op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB)
		return 0;

	if ((__u32)(bpf_get_current_pid_tgid() >> 32) == cfg->proxy_tgid)
		return 0;

	if (skops->family == AF_INET) {
		if (!relay_remote4(skops, cfg))
			return 0;
	} else if (skops->family == AF_INET6) {
		if (!relay_remote6(skops, cfg))
			return 0;
	} else {
		return 0;
	}

	cookie = bpf_get_socket_cookie(skops);
	orig = bpf_map_lookup_elem(&cookie_orig, &cookie);
	if (!orig)
		return 0;

	__builtin_memcpy(&copy, orig, sizeof(copy));
	bpf_map_delete_elem(&cookie_orig, &cookie);

	if (copy.af == AF_INET) {
		k4.cip = skops->local_ip4;
		k4.cport = __bpf_htons((__u16)skops->local_port);
		if (bpf_map_update_elem(&tuple4_orig, &k4, &copy, BPF_ANY))
			return 0;
	} else if (copy.af == AF_INET6) {
		__builtin_memcpy(k6.cip6, skops->local_ip6, sizeof(k6.cip6));
		k6.cport = __bpf_htons((__u16)skops->local_port);
		if (bpf_map_update_elem(&tuple6_orig, &k6, &copy, BPF_ANY))
			return 0;
	}
	return 0;
}
