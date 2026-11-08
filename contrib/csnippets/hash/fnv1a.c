/* fnv - Fowler/Noll/Vo- hash code; Author: chongo (Landon Curt Noll) /\oo/\
 * This is free and unencumbered software released into the public domain. */

/* csnippets: The following implementations are modified to conform to the ISO C standard. */

#include "fnv1a.h"

#include <stddef.h>
#include <stdint.h>

/* fnv1a_32 - perform a 32 bit Fowler/Noll/Vo FNV-1a hash on a buffer */
uint_fast32_t
fnv1a_32(const void *restrict ptr, const size_t len, const uint_fast32_t seed)
{
	const unsigned char *buf = ptr;
	unsigned long h = seed;
	for (size_t i = 0; i < len; i++) {
		h ^= buf[i] & 0xffu;
		h *= 0x01000193ul;
	}
	return h & UINT32_C(0xffffffff);
}

/* fnv1a_64 - perform a 64 bit Fowler/Noll/Vo FNV-1a hash on a buffer */
uint_fast64_t
fnv1a_64(const void *restrict ptr, const size_t len, const uint_fast64_t seed)
{
	const unsigned char *buf = ptr;
	unsigned long long h = seed;
	for (size_t i = 0; i < len; i++) {
		h ^= buf[i] & 0xffu;
		h *= 0x100000001b3ull;
	}
	return h & UINT64_C(0xffffffffffffffff);
}
