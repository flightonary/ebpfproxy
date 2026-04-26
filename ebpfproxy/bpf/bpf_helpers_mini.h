#ifndef __EBPFPROXY_BPF_HELPERS_MINI_H
#define __EBPFPROXY_BPF_HELPERS_MINI_H

#include "bpf_helper_defs.h"

#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#if __GNUC__ && !__clang__
#define SEC(name) __attribute__((section(name), used))
#else
#define SEC(name)							       \
	_Pragma("GCC diagnostic push")				       \
		_Pragma("GCC diagnostic ignored \"-Wignored-attributes\"") \
			__attribute__((section(name), used))		       \
				_Pragma("GCC diagnostic pop")
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#ifndef NULL
#define NULL ((void *)0)
#endif

#endif /* __EBPFPROXY_BPF_HELPERS_MINI_H */
