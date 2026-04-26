/* Minimal BPF helper declarations for ebpfproxy (subset of libbpf bpf_helper_defs.h). */
#ifndef __EBPFPROXY_BPF_HELPER_DEFS_H
#define __EBPFPROXY_BPF_HELPER_DEFS_H

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

typedef __u16 __be16;
typedef __u32 __be32;

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define __bpf_htons(x) ((__be16)__builtin_bswap16((__u16)(x)))
#define __bpf_ntohs(x) ((__u16)__builtin_bswap16((__u16)(x))))
#define __bpf_htonl(x) ((__be32)__builtin_bswap32((__u32)(x))))
#define __bpf_ntohl(x) ((__u32)__builtin_bswap32((__u32)(x))))
#else
#define __bpf_htons(x) ((__be16)(x))
#define __bpf_ntohs(x) ((__u16)(x))
#define __bpf_htonl(x) ((__be32)(x))
#define __bpf_ntohl(x) ((__u32)(x))
#endif

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value,
				    __u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_socket_cookie)(void *ctx) = (void *)46;

#endif /* __EBPFPROXY_BPF_HELPER_DEFS_H */
